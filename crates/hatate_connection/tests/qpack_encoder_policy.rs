//! End-to-end tests of QPACK encoder policy and flow-control configuration:
//! encoder stream flow-control backpressure, zero configured capacity, and
//! custom stateful insertion policies.
mod common;

use nitori_codec::EncodeInto as _;
use std::collections::BTreeMap;

use bytes::buf::IntoIter;
use common::{
    counting, response_headers,
    spy::{
        SpyConn, SpyLayer, decode_encoder_instructions, first_headers_prefix_and_lines, make_req,
        read_spy_end, read_spy_head, run_spy, settle_spy, spy_pair,
    },
    woken, yield_now,
};
use hatate_connection::{
    ConnectionConfig, DynamicTablePolicy, HeadersFrame, InsertCandidate, LayerChoices,
    NameListPolicy, QpackConfig, ReferenceCandidate, ReferenceKind, quic::BidirectionalStream,
    test_support::memory_layers,
};
use hatate_qpack::{
    encoder_instruction::EncoderInstruction,
    field_line::{FieldLine as WireFieldLine, TableIndex},
    section::SectionPrefix,
    string_literal::LiteralBytes,
};
use hatate_wire::Role;
use iku_semantics::field::FieldIndexing;
use nitori_bytes::AsBuf;
use sakuya_var_int::VarInt;

#[test]
fn partial_capacity_instruction_resumes_while_decoder_is_blocked() {
    let (spy, _, mut client, mut server) = spy_pair();
    // Allow the encoder stream type and one byte of Set Dynamic Table Capacity.
    // The decoder cannot even write its stream type yet.
    spy.limit_qpack_writes(2, 0);
    let (counter, waker) = counting();
    let mut settle = || {
        for _ in 0..30 {
            client.poll_step_with(&waker);
            server.poll_step();
        }
    };
    settle();
    assert_eq!(spy.encoder_bytes(), [0x02, 0x3f]);
    assert!(spy.decoder_bytes().is_empty());
    assert!(spy.decoder_write_pending());

    let before = woken(&counter);
    spy.resume_encoder();
    assert!(woken(&counter) > before, "encoder wakes the driver");
    settle();
    // Capacity 4096, without repeating the prefix after the short write.
    assert_eq!(spy.encoder_bytes(), [0x02, 0x3f, 0xe1, 0x1f]);
    assert!(spy.decoder_bytes().is_empty());

    let before = woken(&counter);
    spy.resume_decoder();
    assert!(woken(&counter) > before, "decoder wakes the driver");
    settle();
    assert_eq!(spy.decoder_bytes(), [0x03]);
    assert_eq!(spy.encoder_bytes(), [0x02, 0x3f, 0xe1, 0x1f]);
    assert_eq!(client.end, None);
    assert_eq!(server.end, None);
}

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
                    HeadersFrame(&response_headers(200, &[]))
                        .encode_into(w.part_mut::<hatate_connection::Http>())
                        .await
                        .unwrap();
                    w.take::<hatate_connection::Http>().value.finish().unwrap();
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
                    HeadersFrame(req)
                        .encode_into(w.part_mut::<hatate_connection::Http>())
                        .await
                        .unwrap();
                    w.take::<hatate_connection::Http>().value.finish().unwrap();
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
                HeadersFrame(&reqs[4])
                    .encode_into(w4.part_mut::<hatate_connection::Http>())
                    .await
                    .unwrap();
                w4.take::<hatate_connection::Http>().value.finish().unwrap();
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
                    HeadersFrame(req)
                        .encode_into(w.part_mut::<hatate_connection::Http>())
                        .await
                        .unwrap();
                    w.take::<hatate_connection::Http>().value.finish().unwrap();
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
            decoder_origins: (),
        },
        reserved_values: Default::default(),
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
                    HeadersFrame(&response_headers(200, &[]))
                        .encode_into(w.part_mut::<hatate_connection::Http>())
                        .await
                        .unwrap();
                    w.take::<hatate_connection::Http>().value.finish().unwrap();
                }
            }),
            Box::pin(async {
                for req in [&req1, &req2] {
                    let BidirectionalStream {
                        receive: mut r,
                        send: mut w,
                    } = client.open_request().await.unwrap();
                    ids.push(w.id());
                    HeadersFrame(req)
                        .encode_into(w.part_mut::<hatate_connection::Http>())
                        .await
                        .unwrap();
                    w.take::<hatate_connection::Http>().value.finish().unwrap();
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
    fn should_insert<N: AsBuf + ?Sized, V: AsBuf + ?Sized>(
        &mut self,
        candidate: InsertCandidate<'_, N, V>,
    ) -> bool {
        const NAME: &[u8] = b"x-twice";
        let name = IntoIter::new(candidate.name().as_buf());
        if !name.eq(NAME.iter().copied()) {
            return false;
        }
        let key = (
            NAME.to_vec(),
            IntoIter::new(candidate.value().as_buf()).collect(),
        );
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
            decoder_origins: (),
        },
        reserved_values: Default::default(),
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
                    HeadersFrame(&response_headers(200, &[]))
                        .encode_into(w.part_mut::<hatate_connection::Http>())
                        .await
                        .unwrap();
                    w.take::<hatate_connection::Http>().value.finish().unwrap();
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
                    HeadersFrame(req)
                        .encode_into(w.part_mut::<hatate_connection::Http>())
                        .await
                        .unwrap();
                    w.take::<hatate_connection::Http>().value.finish().unwrap();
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

/// Inserts everything, and refers to entries for their names only.
#[derive(Default)]
struct NamesOnlyPolicy;

impl DynamicTablePolicy for NamesOnlyPolicy {
    fn should_insert<N: AsBuf + ?Sized, V: AsBuf + ?Sized>(
        &mut self,
        _candidate: InsertCandidate<'_, N, V>,
    ) -> bool {
        true
    }

    fn should_reference<N: AsBuf + ?Sized, V: AsBuf + ?Sized>(
        &mut self,
        candidate: ReferenceCandidate<'_, N, V>,
    ) -> bool {
        candidate.kind() == ReferenceKind::Name
    }
}

#[test]
fn a_policy_chosen_by_the_host_declines_references() {
    let (cl, sl) = memory_layers();
    let client_spy = SpyLayer::new(cl);
    let config: ConnectionConfig<LayerChoices<SpyLayer, NamesOnlyPolicy>> =
        ConnectionConfig::default();
    let mut client_conn = SpyConn::new(client_spy.clone(), Role::Client, config);
    let mut server_conn: SpyConn<NameListPolicy> =
        SpyConn::new(SpyLayer::new(sl), Role::Server, ConnectionConfig::default());
    let client = client_conn.handle.clone();
    let server = server_conn.handle.clone();

    let requests =
        ["/1", "/2"].map(|path| make_req(path, &[("x-kept", "value", FieldIndexing::Allow)]));
    let mut ids = Vec::new();
    let mut seen = Vec::new();
    run_spy(
        &mut client_conn,
        &mut server_conn,
        vec![
            Box::pin(async {
                for _ in 0..requests.len() {
                    let BidirectionalStream {
                        receive: mut r,
                        send: mut w,
                    } = server.accept_request().await.unwrap();
                    seen.push(read_spy_head(&mut r).await);
                    read_spy_end(&mut r).await;
                    HeadersFrame(&response_headers(200, &[]))
                        .encode_into(w.part_mut::<hatate_connection::Http>())
                        .await
                        .unwrap();
                    w.take::<hatate_connection::Http>().value.finish().unwrap();
                }
            }),
            Box::pin(async {
                // The encoder uses no table before the server's SETTINGS.
                client.peer_settings(|_| ()).await.unwrap();
                for request in &requests {
                    let BidirectionalStream {
                        receive: mut r,
                        send: mut w,
                    } = client.open_request().await.unwrap();
                    ids.push(w.id());
                    HeadersFrame(request)
                        .encode_into(w.part_mut::<hatate_connection::Http>())
                        .await
                        .unwrap();
                    w.take::<hatate_connection::Http>().value.finish().unwrap();
                    let _ = read_spy_head(&mut r).await;
                    read_spy_end(&mut r).await;
                    // The insertions are acknowledged before the next request.
                    for _ in 0..10 {
                        yield_now().await;
                    }
                }
            }),
        ],
    );
    settle_spy(&mut client_conn, &mut server_conn);

    assert_eq!(seen, requests);
    let (_, lines) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(ids[1]));
    assert!(matches!(
        lines.last(),
        Some(WireFieldLine::LiteralWithNameReference {
            name: TableIndex::Relative { .. },
            ..
        })
    ));
    assert!(!lines.iter().any(|line| matches!(
        line,
        WireFieldLine::Indexed {
            index: TableIndex::Relative { .. }
        }
    )));
}
