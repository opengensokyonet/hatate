//! End-to-end regression test ensuring an early `STOP_SENDING` paired with
//! `StreamCancellation` on a failed write of a HEADERS frame leaves no reference behind
//! that blocks future evictions.
mod common;

use bytes::Bytes;
use common::{
    marked,
    spy::{
        SpyConn, SpyLayer, decode_encoder_instructions, make_req, read_spy_end, read_spy_head,
        run_spy, settle_spy,
    },
    yield_now,
};
use hatate_connection::{
    ConnectionConfig, Headers, HeadersFrame, NameListPolicy, PseudoHeaders, QpackConfig,
    WriteRequestStreamError, quic::BidirectionalStream, test_support::memory_layers,
};
use hatate_qpack::{encoder_instruction::EncoderInstruction, string_literal::LiteralBytes};
use hatate_wire::Role;
use iku_semantics::{
    field::{FieldIndexing, FieldLine as HttpFieldLine, FieldName, FieldSection, FieldValue},
    status::StatusCode,
};
use nitori_codec::EncodeInto as _;
use sakuya_var_int::VarInt;

#[test]
fn early_stop_sending_and_stream_cancellation_on_failed_write_headers_does_not_leak_ref_count() {
    let (cl, sl) = memory_layers();
    let client_spy = SpyLayer::new(cl);
    let server_spy = SpyLayer::new(sl);

    // Entry sizes: `x-a: 111111` = 41 B, `x-b: 222222` = 41 B, `x-c: 333333` = 41 B.
    // Capacity 82 (divisor 2 -> max entry 41 B) holds two entries; inserting `x-c`
    // must evict `x-a`, which would fail permanently if the failed write of a HEADERS frame
    // on stream 2 leaked `ref_count` after an early `STOP_SENDING` + `StreamCancellation`.
    let policy = NameListPolicy::new([
        Bytes::from_static(b"x-a"),
        Bytes::from_static(b"x-b"),
        Bytes::from_static(b"x-c"),
    ])
    .with_max_entry_divisor(std::num::NonZeroU64::new(2).unwrap());
    let server_cfg = ConnectionConfig {
        qpack: QpackConfig {
            encoder_table_capacity: VarInt::from_u32(82),
            encoder_policy: policy,
            decoder_origins: (),
        },
        reserved_values: Default::default(),
    };
    let mut client_conn: SpyConn<NameListPolicy> =
        SpyConn::new(client_spy, Role::Client, ConnectionConfig::default());
    let mut server_conn = SpyConn::new(server_spy.clone(), Role::Server, server_cfg);
    let client = client_conn.handle.clone();
    let server = server_conn.handle.clone();

    let resp_headers = |extra: &[(&'static str, &'static str, FieldIndexing)]| {
        let mut fields = FieldSection::new();
        for &(name, value, indexing) in extra {
            fields.append(HttpFieldLine {
                name: FieldName::from_static(name).unwrap(),
                value: FieldValue::from_static(value).unwrap(),
                indexing,
            });
        }
        Headers {
            pseudo: PseudoHeaders::Response(marked(StatusCode::new(200).unwrap())),
            fields,
        }
    };

    let resp1 = resp_headers(&[
        ("x-a", "111111", FieldIndexing::Allow),
        ("x-b", "222222", FieldIndexing::Allow),
    ]);
    let resp2 = resp_headers(&[("x-a", "111111", FieldIndexing::Allow)]);
    let resp3 = resp_headers(&[("x-c", "333333", FieldIndexing::Allow)]);
    let mut client_seen = Vec::new();
    let mut resp2_err = None;

    run_spy(
        &mut client_conn,
        &mut server_conn,
        vec![
            Box::pin(async {
                // Request 1: client reads resp1 so InsertCountIncrement(2) reaches server.
                let BidirectionalStream {
                    receive: mut r1,
                    send: mut w1,
                } = client.open_request().await.unwrap();
                HeadersFrame(&make_req("/leak/1", &[]))
                    .encode_into(w1.part_mut::<hatate_connection::Http>())
                    .await
                    .unwrap();
                w1.take::<hatate_connection::Http>().value.finish().unwrap();
                client_seen.push(read_spy_head(&mut r1).await);
                read_spy_end(&mut r1).await;
                for _ in 0..10 {
                    yield_now().await;
                }

                // Request 2: client sends request and immediately drops its response reader,
                // triggering early STOP_SENDING + StreamCancellation before server responds.
                let BidirectionalStream {
                    receive: r2,
                    send: mut w2,
                } = client.open_request().await.unwrap();
                HeadersFrame(&make_req("/leak/2", &[]))
                    .encode_into(w2.part_mut::<hatate_connection::Http>())
                    .await
                    .unwrap();
                w2.take::<hatate_connection::Http>().value.finish().unwrap();
                drop(r2);
                for _ in 0..12 {
                    yield_now().await;
                }

                // Request 3: normal request/response to verify `x-c` can evict `x-a`.
                let BidirectionalStream {
                    receive: mut r3,
                    send: mut w3,
                } = client.open_request().await.unwrap();
                HeadersFrame(&make_req("/leak/3", &[]))
                    .encode_into(w3.part_mut::<hatate_connection::Http>())
                    .await
                    .unwrap();
                w3.take::<hatate_connection::Http>().value.finish().unwrap();
                client_seen.push(read_spy_head(&mut r3).await);
                read_spy_end(&mut r3).await;
            }),
            Box::pin(async {
                for _ in 0..8 {
                    yield_now().await;
                }

                // Request 1: send resp1 inserting `x-a` and `x-b`.
                let BidirectionalStream {
                    receive: mut r1,
                    send: mut w1,
                } = server.accept_request().await.unwrap();
                let _ = read_spy_head(&mut r1).await;
                read_spy_end(&mut r1).await;
                HeadersFrame(&resp1)
                    .encode_into(w1.part_mut::<hatate_connection::Http>())
                    .await
                    .unwrap();
                w1.take::<hatate_connection::Http>().value.finish().unwrap();

                // Request 2: wait until client's early STOP_SENDING + StreamCancellation
                // have arrived, then attempt to write `HeadersFrame(&resp2)` referencing `x-a`.
                let BidirectionalStream {
                    receive: mut r2,
                    send: mut w2,
                } = server.accept_request().await.unwrap();
                let _ = read_spy_head(&mut r2).await;
                read_spy_end(&mut r2).await;
                for _ in 0..10 {
                    yield_now().await;
                }
                resp2_err = HeadersFrame(&resp2)
                    .encode_into(w2.part_mut::<hatate_connection::Http>())
                    .await
                    .err();

                // Request 3: send resp3 inserting `x-c` (must evict `x-a`).
                let BidirectionalStream {
                    receive: mut r3,
                    send: mut w3,
                } = server.accept_request().await.unwrap();
                let _ = read_spy_head(&mut r3).await;
                read_spy_end(&mut r3).await;
                HeadersFrame(&resp3)
                    .encode_into(w3.part_mut::<hatate_connection::Http>())
                    .await
                    .unwrap();
                w3.take::<hatate_connection::Http>().value.finish().unwrap();
            }),
        ],
    );
    settle_spy(&mut client_conn, &mut server_conn);

    assert!(
        matches!(resp2_err, Some(WriteRequestStreamError::Stream { .. })),
        "expected early STOP_SENDING to fail write_headers, got {resp2_err:?}"
    );
    assert_eq!(client_seen, [resp1, resp3]);
    let enc_instrs =
        decode_encoder_instructions(&server_spy.encoder_bytes()[1..], VarInt::from_u32(4096));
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
        "expected x-c insertion after a failed write_headers: {inserted_values:?}"
    );
}
