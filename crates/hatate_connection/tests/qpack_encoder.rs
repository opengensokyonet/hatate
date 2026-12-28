//! End-to-end tests of the QPACK encoder on a connection (`RFC 9204`):
//! dynamic table insertions with `InsertCountIncrement` / `SectionAcknowledgment`,
//! zero-blocking operation under `SETTINGS_QPACK_BLOCKED_STREAMS = 0`, and
//! `FieldIndexing::{Allow, NoInsert, Never}` semantics.
mod common;

use nitori_codec::EncodeInto as _;
use std::{
    cell::RefCell,
    future::{Future, poll_fn},
    pin::Pin,
    rc::Rc,
    task::Poll,
};

use bytes::Bytes;
use common::{
    marked, response_headers,
    spy::{
        SpyConn, SpyLayer, decode_decoder_instructions, decode_encoder_instructions,
        first_headers_prefix_and_lines, make_req, read_spy_end, read_spy_head, run_spy, settle_spy,
        spy_pair,
    },
    yield_now,
};
use hatate_connection::{
    ConnectionConfig, Headers, HeadersFrame, NameListPolicy, PseudoHeaders, QpackConfig,
    RequestPseudoHeaders, quic::BidirectionalStream, test_support::memory_layers,
};
use hatate_qpack::{
    decoder_instruction::DecoderInstruction,
    encoder_instruction::EncoderInstruction,
    field_line::{FieldLine as WireFieldLine, TableIndex},
    string_literal::LiteralBytes,
};
use hatate_wire::Role;
use iku_semantics::{
    field::{FieldIndexing, FieldLine as HttpFieldLine, FieldName, FieldSection, FieldValue},
    method::Method,
    status::StatusCode,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use sakuya_var_int::VarInt;

#[test]
fn first_insert_then_increment_then_dynamic_hit_and_section_ack() {
    let (client_spy, server_spy, mut client_conn, mut server_conn) = spy_pair();
    let client = client_conn.handle.clone();
    let server = server_conn.handle.clone();

    let req1 = make_req(
        "/first",
        &[("user-agent", "hatate-e2e/1.0", FieldIndexing::Allow)],
    );
    let req2 = make_req(
        "/second",
        &[("user-agent", "hatate-e2e/1.0", FieldIndexing::Allow)],
    );
    let mut received = Vec::new();
    let mut stream_ids = Vec::new();

    run_spy(
        &mut client_conn,
        &mut server_conn,
        vec![
            Box::pin(async {
                for _ in 0..2 {
                    let BidirectionalStream {
                        receive: mut reader,
                        send: mut writer,
                    } = server.accept_request().await.unwrap();
                    received.push(read_spy_head(&mut reader).await);
                    read_spy_end(&mut reader).await;
                    HeadersFrame(&response_headers(200, &[]))
                        .encode_into(writer.part_mut::<hatate_connection::Http>())
                        .await
                        .unwrap();
                    writer
                        .take::<hatate_connection::Http>()
                        .value
                        .finish()
                        .unwrap();
                }
            }),
            Box::pin(async {
                // Let initial SETTINGS exchange complete before the first request.
                for _ in 0..8 {
                    yield_now().await;
                }
                let BidirectionalStream {
                    receive: mut r1,
                    send: mut w1,
                } = client.open_request().await.unwrap();
                stream_ids.push(w1.id());
                HeadersFrame(&req1)
                    .encode_into(w1.part_mut::<hatate_connection::Http>())
                    .await
                    .unwrap();
                w1.take::<hatate_connection::Http>().value.finish().unwrap();
                let _ = read_spy_head(&mut r1).await;
                read_spy_end(&mut r1).await;

                for _ in 0..10 {
                    yield_now().await;
                }

                let BidirectionalStream {
                    receive: mut r2,
                    send: mut w2,
                } = client.open_request().await.unwrap();
                stream_ids.push(w2.id());
                HeadersFrame(&req2)
                    .encode_into(w2.part_mut::<hatate_connection::Http>())
                    .await
                    .unwrap();
                w2.take::<hatate_connection::Http>().value.finish().unwrap();
                let _ = read_spy_head(&mut r2).await;
                read_spy_end(&mut r2).await;
            }),
        ],
    );
    settle_spy(&mut client_conn, &mut server_conn);

    assert_eq!(received, [req1, req2]);

    // Client encoder stream: 0x02, SetDynamicTableCapacity(4096), Insert*(user-agent, :authority).
    let enc_raw = client_spy.encoder_bytes();
    assert_eq!(enc_raw.first(), Some(&0x02));
    let enc_instrs = decode_encoder_instructions(&enc_raw[1..], VarInt::from_u32(4096));
    assert!(matches!(
        enc_instrs.first(),
        Some(EncoderInstruction::SetDynamicTableCapacity(_))
    ));
    assert!(
        enc_instrs
            .iter()
            .filter(|i| matches!(
                i,
                EncoderInstruction::InsertWithNameReference(_)
                    | EncoderInstruction::InsertWithLiteralName(_)
            ))
            .count()
            >= 2,
        "expected >=2 insertions on encoder stream: {enc_instrs:?}"
    );

    // Request 1 had RIC == 0; Request 2 had RIC > 0 with dynamic relative indices.
    let (p1, _) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(stream_ids[0]));
    assert_eq!(p1.encoded_insert_count().value().get(), 0);

    let (p2, lines2) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(stream_ids[1]));
    assert!(p2.encoded_insert_count().value().get() > 0);
    assert!(
        lines2.iter().any(|l| matches!(
            l,
            WireFieldLine::Indexed {
                index: TableIndex::Relative { .. }
            }
        )),
        "req2 must reference dynamic table: {lines2:?}"
    );

    // Server decoder stream: 0x03, InsertCountIncrement, and SectionAcknowledgment(stream 4).
    let dec_raw = server_spy.decoder_bytes();
    assert_eq!(dec_raw.first(), Some(&0x03));
    let dec_instrs = decode_decoder_instructions(&dec_raw[1..]);
    assert!(
        dec_instrs
            .iter()
            .any(|i| matches!(i, DecoderInstruction::InsertCountIncrement(_))),
        "expected InsertCountIncrement: {dec_instrs:?}"
    );
    assert!(
        dec_instrs.iter().any(|i| matches!(
            i,
            DecoderInstruction::SectionAcknowledgment(ack)
                if ack.stream_id.value.value().get() == stream_ids[1].get()
        )),
        "expected SectionAcknowledgment for stream {:?}: {dec_instrs:?}",
        stream_ids[1]
    );
}

#[test]
fn section_acknowledgment_releases_reference_so_subsequent_insert_can_evict() {
    let (cl, sl) = memory_layers();
    let client_spy = SpyLayer::new(cl);
    let server_spy = SpyLayer::new(sl);

    // Entry sizes: `x-a: 111111` = 41 B, `x-b: 222222` = 41 B, `x-c: 333333` = 41 B.
    // Capacity 82 (divisor 2 -> max entry 41 B) holds two entries; inserting `x-c`
    // must evict `x-a` (only possible after SectionAcknowledgment releases req2's ref).
    let policy = NameListPolicy::new([
        Bytes::from_static(b"x-a"),
        Bytes::from_static(b"x-b"),
        Bytes::from_static(b"x-c"),
    ])
    .with_max_entry_divisor(std::num::NonZeroU64::new(2).unwrap());
    let cfg = ConnectionConfig {
        qpack: QpackConfig {
            encoder_table_capacity: VarInt::from_u32(82),
            encoder_policy: policy,
            decoder_origins: (),
        },
        reserved_values: Default::default(),
    };
    let mut client_conn = SpyConn::new(client_spy.clone(), Role::Client, cfg);
    let mut server_conn: SpyConn<NameListPolicy> =
        SpyConn::new(server_spy, Role::Server, ConnectionConfig::default());
    let client = client_conn.handle.clone();
    let server = server_conn.handle.clone();

    let req1 = make_req(
        "/evict/1",
        &[
            ("x-a", "111111", FieldIndexing::Allow),
            ("x-b", "222222", FieldIndexing::Allow),
        ],
    );
    let req2 = make_req("/evict/2", &[("x-a", "111111", FieldIndexing::Allow)]);
    let req3 = make_req("/evict/3", &[("x-c", "333333", FieldIndexing::Allow)]);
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
                for _ in 0..8 {
                    yield_now().await;
                }
                for req in [&req1, &req2, &req3] {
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
                    for _ in 0..10 {
                        yield_now().await;
                    }
                }
            }),
        ],
    );
    settle_spy(&mut client_conn, &mut server_conn);

    assert_eq!(server_seen, [req1, req2, req3]);
    // req2 referenced `x-a` (entry 0); after SectionAcknowledgment released its
    // ref_count, req3 was able to insert `x-c` (evicting `x-a`).
    let enc_instrs =
        decode_encoder_instructions(&client_spy.encoder_bytes()[1..], VarInt::from_u32(4096));
    let inserted_values: Vec<Vec<u8>> = enc_instrs
        .iter()
        .filter_map(|i| match i {
            EncoderInstruction::InsertWithNameReference(ins) => {
                Some(match ins.value.value.bytes() {
                    LiteralBytes::Raw(b) => b.as_ref().to_vec(),
                    LiteralBytes::Huffman(b) => b.clone(),
                })
            }
            EncoderInstruction::InsertWithLiteralName(ins) => Some(match ins.value.value.bytes() {
                LiteralBytes::Raw(b) => b.as_ref().to_vec(),
                LiteralBytes::Huffman(b) => b.clone(),
            }),
            _ => None,
        })
        .collect();
    assert_eq!(
        inserted_values,
        [b"111111".to_vec(), b"222222".to_vec(), b"333333".to_vec()],
        "expected x-c insertion after SectionAcknowledgment released ref_count: {inserted_values:?}"
    );
}

#[test]
fn zero_blocked_streams_concurrent_requests_never_block_and_later_hit_dynamic_table() {
    let (client_spy, server_spy, mut client_conn, mut server_conn) = spy_pair();
    server_spy.set_override_blocked_streams_zero();
    server_spy.set_delay_encoder_read(true);

    let client = client_conn.handle.clone();
    let server = server_conn.handle.clone();
    let batch1_ids = Rc::new(RefCell::new(Vec::new()));
    let batch2_ids = Rc::new(RefCell::new(Vec::new()));
    let mut server_received = Vec::new();

    let batch_req = |i: usize| {
        let path: &'static str = match i % 4 {
            0 => "/zero-block/0",
            1 => "/zero-block/1",
            2 => "/zero-block/2",
            _ => "/zero-block/3",
        };
        make_req(
            path,
            &[
                ("user-agent", "hatate-concurrent/1.0", FieldIndexing::Allow),
                ("accept", "application/json", FieldIndexing::Allow),
                ("accept-encoding", "gzip, br", FieldIndexing::Allow),
                ("origin", "https://app.example.com", FieldIndexing::Allow),
            ],
        )
    };

    const BATCH: usize = 6;
    let b1_ids = batch1_ids.clone();
    let b2_ids = batch2_ids.clone();
    let expected_first: Vec<Headers> = (0..BATCH).map(batch_req).collect();
    let expected_second: Vec<Headers> = (0..BATCH).map(batch_req).collect();

    run_spy(
        &mut client_conn,
        &mut server_conn,
        vec![
            Box::pin(async {
                for _ in 0..(BATCH * 2) {
                    let BidirectionalStream {
                        receive: mut reader,
                        send: mut writer,
                    } = server.accept_request().await.unwrap();
                    server_received.push(read_spy_head(&mut reader).await);
                    read_spy_end(&mut reader).await;
                    HeadersFrame(&response_headers(200, &[]))
                        .encode_into(writer.part_mut::<hatate_connection::Http>())
                        .await
                        .unwrap();
                    writer
                        .take::<hatate_connection::Http>()
                        .value
                        .finish()
                        .unwrap();
                }
            }),
            Box::pin(async {
                // Ensure SETTINGS with QPACK_BLOCKED_STREAMS=0 arrived before opening batch 1.
                for _ in 0..8 {
                    yield_now().await;
                }
                // Batch 1 concurrently while server's encoder stream read is delayed.
                let mut futs = Vec::new();
                for i in 0..BATCH {
                    let c = client.clone();
                    let req = batch_req(i);
                    let ids = b1_ids.clone();
                    futs.push(Box::pin(async move {
                        let BidirectionalStream {
                            receive: mut r,
                            send: mut w,
                        } = c.open_request().await.unwrap();
                        ids.borrow_mut().push(w.id());
                        HeadersFrame(&req)
                            .encode_into(w.part_mut::<hatate_connection::Http>())
                            .await
                            .unwrap();
                        w.take::<hatate_connection::Http>().value.finish().unwrap();
                        let _ = read_spy_head(&mut r).await;
                        read_spy_end(&mut r).await;
                    }));
                }
                join_all(futs).await;

                // Deliver encoder instructions and let InsertCountIncrement reach client.
                server_spy.set_delay_encoder_read(false);
                for _ in 0..12 {
                    yield_now().await;
                }

                // Batch 2 concurrently: hits acknowledged dynamic entries, still zero-blocking.
                let mut futs2 = Vec::new();
                for i in 0..BATCH {
                    let c = client.clone();
                    let req = batch_req(i);
                    let ids = b2_ids.clone();
                    futs2.push(Box::pin(async move {
                        let BidirectionalStream {
                            receive: mut r,
                            send: mut w,
                        } = c.open_request().await.unwrap();
                        ids.borrow_mut().push(w.id());
                        HeadersFrame(&req)
                            .encode_into(w.part_mut::<hatate_connection::Http>())
                            .await
                            .unwrap();
                        w.take::<hatate_connection::Http>().value.finish().unwrap();
                        let _ = read_spy_head(&mut r).await;
                        read_spy_end(&mut r).await;
                    }));
                }
                join_all(futs2).await;
            }),
        ],
    );
    settle_spy(&mut client_conn, &mut server_conn);

    assert_eq!(client_conn.end, None);
    assert_eq!(server_conn.end, None);
    assert_eq!(server_received.len(), BATCH * 2);
    for (got, exp) in server_received
        .iter()
        .zip(expected_first.iter().chain(expected_second.iter()))
    {
        assert_eq!(got, exp);
    }

    for &id in batch1_ids.borrow().iter() {
        let (prefix, _) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(id));
        assert_eq!(
            prefix.encoded_insert_count().value().get(),
            0,
            "batch 1 must have RIC == 0"
        );
    }
    assert!(
        batch2_ids.borrow().iter().any(|&id| {
            let (prefix, _) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(id));
            prefix.encoded_insert_count().value().get() > 0
        }),
        "batch 2 must reference dynamic table"
    );
}

#[test]
fn sensitive_and_custom_never_roundtrip_and_preserve_existing_dynamic_entries() {
    let (cl, sl) = memory_layers();
    let client_spy = SpyLayer::new(cl);
    let server_spy = SpyLayer::new(sl);

    let cfg = ConnectionConfig {
        qpack: QpackConfig {
            encoder_table_capacity: VarInt::from_u32(4096),
            encoder_policy: NameListPolicy::new([Bytes::from_static(b"x-shared")]),
            decoder_origins: (),
        },
        reserved_values: Default::default(),
    };
    let mut client_conn = SpyConn::new(client_spy.clone(), Role::Client, cfg.clone());
    let mut server_conn = SpyConn::new(server_spy, Role::Server, cfg);
    let client = client_conn.handle.clone();
    let server = server_conn.handle.clone();

    let mut sensitive_fields = FieldSection::new();
    for (name, val) in [
        ("authorization", "Bearer tok-1"),
        ("proxy-authorization", "Basic abc"),
        ("cookie", "sid=xyz"),
    ] {
        sensitive_fields.append(HttpFieldLine::with_default_indexing(
            FieldName::from_static(name).unwrap(),
            FieldValue::from_static(val).unwrap(),
        ));
    }
    sensitive_fields.append(HttpFieldLine {
        name: FieldName::from_static("x-token").unwrap(),
        value: FieldValue::from_static("custom-never").unwrap(),
        indexing: FieldIndexing::Never,
    });
    let req_sensitive = Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method: marked(Method::GET),
            scheme: marked(Scheme::HTTPS),
            authority: Some(marked(Authority::new(b"example.com").unwrap())),
            path: marked(PathAndQuery::from_static("/secret").unwrap()),
        }),
        fields: sensitive_fields,
    };

    let mut resp_fields = FieldSection::new();
    resp_fields.append(HttpFieldLine::with_default_indexing(
        FieldName::from_static("set-cookie").unwrap(),
        FieldValue::from_static("session=secret; HttpOnly").unwrap(),
    ));
    let resp_sensitive = Headers {
        pseudo: PseudoHeaders::Response(marked(StatusCode::new(200).unwrap())),
        fields: resp_fields,
    };

    let req_seed = make_req("/1", &[("x-shared", "shared-val", FieldIndexing::Allow)]);
    let req_never_same = make_req("/2", &[("x-shared", "shared-val", FieldIndexing::Never)]);
    let req_allow_again = make_req("/3", &[("x-shared", "shared-val", FieldIndexing::Allow)]);

    let mut server_seen = Vec::new();
    let mut client_seen_resp = None;
    let mut ids = Vec::new();

    run_spy(
        &mut client_conn,
        &mut server_conn,
        vec![
            Box::pin(async {
                for idx in 0..4 {
                    let BidirectionalStream {
                        receive: mut r,
                        send: mut w,
                    } = server.accept_request().await.unwrap();
                    server_seen.push(read_spy_head(&mut r).await);
                    read_spy_end(&mut r).await;
                    let reply = if idx == 0 {
                        resp_sensitive.clone()
                    } else {
                        response_headers(200, &[])
                    };
                    HeadersFrame(&reply)
                        .encode_into(w.part_mut::<hatate_connection::Http>())
                        .await
                        .unwrap();
                    w.take::<hatate_connection::Http>().value.finish().unwrap();
                }
            }),
            Box::pin(async {
                let BidirectionalStream {
                    receive: mut r0,
                    send: mut w0,
                } = client.open_request().await.unwrap();
                ids.push(w0.id());
                HeadersFrame(&req_sensitive)
                    .encode_into(w0.part_mut::<hatate_connection::Http>())
                    .await
                    .unwrap();
                w0.take::<hatate_connection::Http>().value.finish().unwrap();
                client_seen_resp = Some(read_spy_head(&mut r0).await);
                read_spy_end(&mut r0).await;

                for (idx, req) in [&req_seed, &req_never_same, &req_allow_again]
                    .into_iter()
                    .enumerate()
                {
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
                        for _ in 0..10 {
                            yield_now().await;
                        }
                    }
                }
            }),
        ],
    );
    settle_spy(&mut client_conn, &mut server_conn);

    assert_eq!(
        server_seen,
        [req_sensitive, req_seed, req_never_same, req_allow_again]
    );
    assert_eq!(client_seen_resp, Some(resp_sensitive));
    for line in server_seen[0].fields.iter() {
        assert_eq!(line.indexing, FieldIndexing::Never);
    }

    // Only `x-shared: shared-val` was inserted on client encoder stream (none of the 4 Never names).
    let enc_instrs =
        decode_encoder_instructions(&client_spy.encoder_bytes()[1..], VarInt::from_u32(4096));
    let inserted_names: Vec<Vec<u8>> = enc_instrs
        .iter()
        .filter_map(|i| match i {
            EncoderInstruction::InsertWithLiteralName(ins) => Some(match ins.name.value.bytes() {
                LiteralBytes::Raw(b) => b.as_ref().to_vec(),
                LiteralBytes::Huffman(b) => b.clone(),
            }),
            _ => None,
        })
        .collect();
    assert_eq!(inserted_names, [b"x-shared".to_vec()], "{enc_instrs:?}");

    // Req 2 (`Never` for `x-shared`) wrote N=1 literal and did NOT clear dynamic entry.
    let (_, lines_never) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(ids[2]));
    assert!(
        matches!(
            lines_never.last(),
            Some(WireFieldLine::LiteralWithNameReference {
                never_index: true,
                name: TableIndex::Relative { .. },
                ..
            })
        ),
        "Never on existing dynamic entry must write N=1 literal: {lines_never:?}"
    );

    // Req 3 (`Allow` for `x-shared`) still hits dynamic table index.
    let (p3, lines_allow) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(ids[3]));
    assert!(p3.encoded_insert_count().value().get() > 0);
    assert!(matches!(
        lines_allow.last(),
        Some(WireFieldLine::Indexed {
            index: TableIndex::Relative { .. }
        })
    ));
}

#[test]
fn no_insert_does_not_insert_but_reuses_existing_dynamic_entry() {
    let (client_spy, _server_spy, mut client_conn, mut server_conn) = spy_pair();
    let client = client_conn.handle.clone();
    let server = server_conn.handle.clone();

    let req1_no_insert = make_req(
        "/no-insert-1",
        &[("user-agent", "no-insert-only", FieldIndexing::NoInsert)],
    );
    let req2_allow = make_req(
        "/allow-seed",
        &[("user-agent", "reusable-ua", FieldIndexing::Allow)],
    );
    let req3_no_insert_reuse = make_req(
        "/no-insert-reuse",
        &[("user-agent", "reusable-ua", FieldIndexing::NoInsert)],
    );

    let mut received = Vec::new();
    let mut ids = Vec::new();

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
                    received.push(read_spy_head(&mut r).await);
                    read_spy_end(&mut r).await;
                    HeadersFrame(&response_headers(200, &[]))
                        .encode_into(w.part_mut::<hatate_connection::Http>())
                        .await
                        .unwrap();
                    w.take::<hatate_connection::Http>().value.finish().unwrap();
                }
            }),
            Box::pin(async {
                for (idx, req) in [&req1_no_insert, &req2_allow, &req3_no_insert_reuse]
                    .into_iter()
                    .enumerate()
                {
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
                    if idx < 2 {
                        for _ in 0..10 {
                            yield_now().await;
                        }
                    }
                }
            }),
        ],
    );
    settle_spy(&mut client_conn, &mut server_conn);

    // On the wire NoInsert uses N=0, so the peer decodes it with default Allow indexing.
    let expected_req1 = make_req(
        "/no-insert-1",
        &[("user-agent", "no-insert-only", FieldIndexing::Allow)],
    );
    assert_eq!(received[0], expected_req1);
    assert_eq!(received[1], req2_allow);
    let expected_req3 = make_req(
        "/no-insert-reuse",
        &[("user-agent", "reusable-ua", FieldIndexing::Allow)],
    );
    assert_eq!(received[2], expected_req3);

    let enc_instrs =
        decode_encoder_instructions(&client_spy.encoder_bytes()[1..], VarInt::from_u32(4096));
    let has_no_insert_val = enc_instrs.iter().any(|i| {
        let val = match i {
            EncoderInstruction::InsertWithNameReference(ins) => Some(&ins.value),
            EncoderInstruction::InsertWithLiteralName(ins) => Some(&ins.value),
            _ => None,
        };
        val.is_some_and(|v| match v.value.bytes() {
            LiteralBytes::Raw(b) => b.as_ref() == b"no-insert-only",
            LiteralBytes::Huffman(b) => b.as_slice() == b"no-insert-only",
        })
    });
    assert!(
        !has_no_insert_val,
        "NoInsert must not insert: {enc_instrs:?}"
    );

    let (p3, lines3) = first_headers_prefix_and_lines(&client_spy.bidi_bytes(ids[2]));
    assert!(p3.encoded_insert_count().value().get() > 0);
    assert!(matches!(
        lines3.last(),
        Some(WireFieldLine::Indexed {
            index: TableIndex::Relative { .. }
        })
    ));
}

async fn join_all<F: Future<Output = ()>>(mut futs: Vec<Pin<Box<F>>>) {
    poll_fn(|cx| {
        let mut all_done = true;
        for fut in &mut futs {
            if matches!(fut.as_mut().poll(cx), Poll::Pending) {
                all_done = false;
            }
        }
        if all_done {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}
