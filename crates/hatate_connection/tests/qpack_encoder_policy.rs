//! End-to-end tests of QPACK encoder policy and flow-control configuration:
//! encoder stream flow-control backpressure, zero configured capacity, and
//! custom stateful insertion policies.
mod common;

use std::collections::BTreeMap;

use common::{
    response_headers,
    spy::{
        SpyConn, SpyLayer, decode_encoder_instructions, first_headers_prefix_and_lines, make_req,
        read_spy_end, read_spy_head, run_spy, settle_spy, spy_pair,
    },
    yield_now,
};
use hatate_connection::{
    ConnectionConfig, DynamicTablePolicy, InsertCandidate, LayerChoices, NameListPolicy,
    QpackConfig, quic::BidirectionalStream, test_support::memory_layers,
};
use hatate_qpack::{
    encoder_instruction::EncoderInstruction,
    field_line::{FieldLine as WireFieldLine, TableIndex},
    section::SectionPrefix,
    string_literal::LiteralBytes,
};
use hatate_wire::Role;
use iku_semantics::field::FieldIndexing;
use sakuya_var_int::VarInt;

#[test]
fn encoder_stream_flow_control_backpressure_degrades_and_resumes() {
    let (client_spy, _server_spy, mut client_conn, mut server_conn) = spy_pair();
    // Allow write 1 (`0x02`) and write 2 (`SetDynamicTableCapacity`), block write 3 (`Insert*`).
    client_spy.block_encoder_after_writes(Some(2));

    let client = client_conn.handle.clone();
    let server = server_conn.handle.clone();

    let reqs = [
        make_req(
            "/bp/0",
            &[("user-agent", "ua-blocked-1", FieldIndexing::Allow)],
        ),
        make_req("/bp/1", &[("accept", "text/plain", FieldIndexing::Allow)]),
        make_req(
            "/bp/2",
            &[("origin", "https://o2.example", FieldIndexing::Allow)],
        ),
        make_req(
            "/bp/3",
            &[("vary", "accept-encoding", FieldIndexing::Allow)],
        ),
        make_req(
            "/bp/4",
            &[("user-agent", "ua-blocked-1", FieldIndexing::Allow)],
        ),
        make_req(
            "/bp/5",
            &[
                ("user-agent", "ua-blocked-1", FieldIndexing::Allow),
                ("accept", "text/html", FieldIndexing::Allow),
            ],
        ),
        make_req(
            "/bp/6",
            &[
                ("user-agent", "ua-blocked-1", FieldIndexing::Allow),
                ("server", "hatate-test", FieldIndexing::Allow),
            ],
        ),
    ];
    let mut server_seen = Vec::new();
    let mut ids = Vec::new();

    run_spy(
        &mut client_conn,
        &mut server_conn,
        vec![
            Box::pin(async {
                for _ in 0..reqs.len() {
                    let BidirectionalStream {
                        receive: mut r,
                        send: mut w,
                    } = server.accept_request().await.unwrap();
                    server_seen.push(read_spy_head(&mut r).await);
                    read_spy_end(&mut r).await;
                    w.write_headers(&response_headers(200, &[])).await.unwrap();
                    w.finish().unwrap();
                }
            }),
            Box::pin(async {
                // Exchange SETTINGS & SetDynamicTableCapacity first.
                for _ in 0..8 {
                    yield_now().await;
                }
                // Req 0 emits Insert*, which blocks on write 3; req 1..3 degrade cleanly.
                for req in &reqs[0..4] {
                    let BidirectionalStream {
                        receive: mut r,
                        send: mut w,
                    } = client.open_request().await.unwrap();
                    ids.push(w.id());
                    w.write_headers(req).await.unwrap();
                    w.finish().unwrap();
                    let _ = read_spy_head(&mut r).await;
                    read_spy_end(&mut r).await;
                }
                // Unblock encoder stream and let InsertCountIncrement round-trip.
                client_spy.block_encoder_after_writes(None);
                for _ in 0..12 {
                    yield_now().await;
                }
                // Req 4 hits dynamic table (`ua-blocked-1`).
                let BidirectionalStream {
                    receive: mut r4,
                    send: mut w4,
                } = client.open_request().await.unwrap();
                ids.push(w4.id());
                w4.write_headers(&reqs[4]).await.unwrap();
                w4.finish().unwrap();
                let _ = read_spy_head(&mut r4).await;
                read_spy_end(&mut r4).await;

                // Block encoder stream again on any further write (after current 3 writes).
                client_spy.block_encoder_after_writes(Some(3));
                for req in &reqs[5..7] {
                    let BidirectionalStream {
                        receive: mut r,
                        send: mut w,
                    } = client.open_request().await.unwrap();
                    ids.push(w.id());
                    w.write_headers(req).await.unwrap();
                    w.finish().unwrap();
                    let _ = read_spy_head(&mut r).await;
                    read_spy_end(&mut r).await;
                }
                client_spy.block_encoder_after_writes(None);
            }),
        ],
    );
    settle_spy(&mut client_conn, &mut server_conn);

    assert_eq!(client_conn.end, None);
    assert_eq!(server_conn.end, None);
    assert_eq!(server_seen, reqs);

    // Req 4 (after first unblock) and Req 6 (while blocked again, reusing acked `ua-blocked-1`)
    // both referenced the dynamic table (RIC > 0).
    let (p4, _) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(ids[4]));
    assert!(p4.encoded_insert_count().value().get() > 0);
    let (p6, _) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(ids[6]));
    assert!(p6.encoded_insert_count().value().get() > 0);
    // While blocked in phase 1, req 1..3 did not pile up insertions on encoder stream.
    let enc_instrs =
        decode_encoder_instructions(&client_spy.encoder_bytes()[1..], VarInt::from_u32(4096));
    let has_text_plain = enc_instrs.iter().any(|i| {
        let val = match i {
            EncoderInstruction::InsertWithNameReference(ins) => Some(&ins.value),
            EncoderInstruction::InsertWithLiteralName(ins) => Some(&ins.value),
            _ => None,
        };
        val.is_some_and(|v| match v.value.bytes() {
            LiteralBytes::Raw(b) => b.as_ref() == b"text/plain",
            LiteralBytes::Huffman(b) => b.as_slice() == b"text/plain",
        })
    });
    assert!(
        !has_text_plain,
        "backpressure must prevent req 1..3 insertions: {enc_instrs:?}"
    );
}

#[test]
fn zero_configured_capacity_disables_dynamic_table_even_when_peer_allows_4096() {
    let (cl, sl) = memory_layers();
    let client_spy = SpyLayer::new(cl);
    let server_spy = SpyLayer::new(sl);

    let zero_cfg = ConnectionConfig {
        qpack: QpackConfig {
            encoder_table_capacity: VarInt::ZERO,
            encoder_policy: NameListPolicy::default(),
        },
    };
    let mut client_conn = SpyConn::new(client_spy.clone(), Role::Client, zero_cfg);
    let mut server_conn: SpyConn<NameListPolicy> = SpyConn::new(
        server_spy.clone(),
        Role::Server,
        ConnectionConfig::default(),
    );
    let client = client_conn.handle.clone();
    let server = server_conn.handle.clone();

    let req1 = make_req(
        "/zero-cap-1",
        &[("user-agent", "hatate/0", FieldIndexing::Allow)],
    );
    let req2 = make_req(
        "/zero-cap-2",
        &[("user-agent", "hatate/0", FieldIndexing::Allow)],
    );
    let mut ids = Vec::new();
    let mut server_seen = Vec::new();

    run_spy(
        &mut client_conn,
        &mut server_conn,
        vec![
            Box::pin(async {
                for _ in 0..2 {
                    let BidirectionalStream {
                        receive: mut r,
                        send: mut w,
                    } = server.accept_request().await.unwrap();
                    server_seen.push(read_spy_head(&mut r).await);
                    read_spy_end(&mut r).await;
                    w.write_headers(&response_headers(200, &[])).await.unwrap();
                    w.finish().unwrap();
                }
            }),
            Box::pin(async {
                for req in [&req1, &req2] {
                    let BidirectionalStream {
                        receive: mut r,
                        send: mut w,
                    } = client.open_request().await.unwrap();
                    ids.push(w.id());
                    w.write_headers(req).await.unwrap();
                    w.finish().unwrap();
                    let _ = read_spy_head(&mut r).await;
                    read_spy_end(&mut r).await;
                    for _ in 0..6 {
                        yield_now().await;
                    }
                }
            }),
        ],
    );
    settle_spy(&mut client_conn, &mut server_conn);

    assert_eq!(server_seen, [req1, req2]);
    assert_eq!(client_spy.encoder_bytes(), [0x02]);
    assert_eq!(server_spy.decoder_bytes(), [0x03]);
    for id in ids {
        let (prefix, _) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(id));
        assert_eq!(prefix, SectionPrefix::default());
    }
}

#[derive(Default)]
struct SecondHitPolicy {
    counts: BTreeMap<(Vec<u8>, Vec<u8>), usize>,
}

impl DynamicTablePolicy for SecondHitPolicy {
    fn should_insert(&mut self, candidate: InsertCandidate<'_>) -> bool {
        if candidate.name() != b"x-twice" {
            return false;
        }
        let key = (candidate.name().to_vec(), candidate.value().to_vec());
        let count = self.counts.entry(key).or_insert(0);
        *count += 1;
        *count >= 2
    }
}

#[test]
fn stateful_policy_inserts_on_second_occurrence_and_hits_on_third() {
    let (cl, sl) = memory_layers();
    let client_spy = SpyLayer::new(cl);
    let server_spy = SpyLayer::new(sl);

    let client_cfg: ConnectionConfig<LayerChoices<SpyLayer, SecondHitPolicy>> = ConnectionConfig {
        qpack: QpackConfig {
            encoder_table_capacity: VarInt::from_u32(4096),
            encoder_policy: SecondHitPolicy::default(),
        },
    };
    let mut client_conn = SpyConn::new(client_spy.clone(), Role::Client, client_cfg);
    let mut server_conn: SpyConn<NameListPolicy> =
        SpyConn::new(server_spy, Role::Server, ConnectionConfig::default());
    let client = client_conn.handle.clone();
    let server = server_conn.handle.clone();

    let make = |p| make_req(p, &[("x-twice", "hot-value", FieldIndexing::Allow)]);
    let req1 = make("/1");
    let req2 = make("/2");
    let req3 = make("/3");
    let mut ids = Vec::new();
    let mut server_seen = Vec::new();

    run_spy(
        &mut client_conn,
        &mut server_conn,
        vec![
            Box::pin(async {
                for _ in 0..3 {
                    let BidirectionalStream {
                        receive: mut r,
                        send: mut w,
                    } = server.accept_request().await.unwrap();
                    server_seen.push(read_spy_head(&mut r).await);
                    read_spy_end(&mut r).await;
                    w.write_headers(&response_headers(200, &[])).await.unwrap();
                    w.finish().unwrap();
                }
            }),
            Box::pin(async {
                // Ensure SETTINGS & SetDynamicTableCapacity are processed before req1.
                for _ in 0..8 {
                    yield_now().await;
                }
                for (idx, req) in [&req1, &req2, &req3].into_iter().enumerate() {
                    let BidirectionalStream {
                        receive: mut r,
                        send: mut w,
                    } = client.open_request().await.unwrap();
                    ids.push(w.id());
                    w.write_headers(req).await.unwrap();
                    w.finish().unwrap();
                    let _ = read_spy_head(&mut r).await;
                    read_spy_end(&mut r).await;
                    if idx == 0 {
                        for _ in 0..6 {
                            yield_now().await;
                        }
                        let instrs = decode_encoder_instructions(
                            &client_spy.encoder_bytes()[1..],
                            VarInt::from_u32(4096),
                        );
                        assert_eq!(instrs.len(), 1, "1st hit must not insert: {instrs:?}");
                    } else if idx == 1 {
                        for _ in 0..10 {
                            yield_now().await;
                        }
                    }
                }
            }),
        ],
    );
    settle_spy(&mut client_conn, &mut server_conn);

    assert_eq!(server_seen, [req1, req2, req3]);
    let enc_instrs =
        decode_encoder_instructions(&client_spy.encoder_bytes()[1..], VarInt::from_u32(4096));
    assert_eq!(
        enc_instrs.len(),
        2,
        "2nd hit must insert once: {enc_instrs:?}"
    );

    let (p1, _) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(ids[0]));
    let (p2, _) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(ids[1]));
    let (p3, lines3) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(ids[2]));
    assert_eq!(p1.encoded_insert_count().value().get(), 0);
    assert_eq!(p2.encoded_insert_count().value().get(), 0);
    assert!(p3.encoded_insert_count().value().get() > 0);
    assert!(matches!(
        lines3.last(),
        Some(WireFieldLine::Indexed {
            index: TableIndex::Relative { .. }
        })
    ));
}
