//! An abort that comes while an operation runs, as another thread can bring
//! it: the operation reports the abort, and not that the stream failed.
use hatate_connection::test_support::Interruption;
use nitori_io::{adapters::UnitWriteBuffer, prelude::*};

use super::{
    waiting::{MOST, assert_both_aborted, ok, requesting, responding},
    *,
};

/// Polls the operation that `run` makes once for each read and write of the
/// stream it does, with the datagram right before that one.
fn at_each_operation(
    run: impl Fn(
        &dyn Fn(&Case) -> Interruption,
    ) -> (Poll<Result<(), String>>, MemoryBidirectionalStream),
) {
    let mut before = 0;
    loop {
        let happened = RefCell::new(None);
        let arm = |case: &Case| {
            let (peer, shared) = (case.peer.clone(), case.shared.clone());
            let seen = Rc::new(std::cell::Cell::new(false));
            *happened.borrow_mut() = Some(seen.clone());
            Interruption::after(before, move || {
                seen.set(true);
                peer.send_datagram(Bytes::from_static(&[0, b'x'])).unwrap();
                shared.with(|driver| assert!(poll(Pin::new(driver)).is_pending()));
            })
        };
        let (polled, peer) = run(&arm);
        if !happened.take().expect("the operation is interrupted").get() {
            break;
        }
        let Poll::Ready(Err(error)) = polled else {
            panic!("operation {before}: {polled:?}");
        };
        assert!(
            error.contains("DatagramWithoutSemantics"),
            "operation {before}: {error}"
        );
        assert_both_aborted(&peer);
        before += 1;
    }
    assert_ne!(before, 0, "the operation uses the stream");
}

fn told<T, E: std::fmt::Debug>(result: Result<T, E>) -> Result<(), String> {
    result.map(drop).map_err(|error| format!("{error:?}"))
}

/// The head of a response, and DATA frames of three octets and of one.
const RESPONSE: &[u8] = &[1, 3, 0, 0, 0xd9, 0, 3, b'a', b'b', b'c', 0, 1, b'd'];

#[test]
fn a_read_of_frames_reports_an_abort_amid_it() {
    at_each_operation(|arm| {
        let (case, mut stream, peer) = requesting(RESPONSE);
        let _interruption = arm(&case);
        let polled = poll(async {
            loop {
                match stream
                    .receive
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Headers>()
                    .await
                {
                    Ok(Some(RequestStreamFrame::Data(mut payload))) => {
                        while payload.remaining_len().await.unwrap() != 0 {
                            if let Err(error) = payload.read_chunk(MOST).await {
                                return told(Err::<(), _>(error));
                            }
                        }
                    }
                    Ok(Some(_)) => {}
                    other => return told(other),
                }
            }
        });
        (polled, peer)
    });
}

#[test]
fn a_read_of_a_payload_reports_an_abort_amid_it() {
    for operation in 0..3 {
        at_each_operation(|arm| {
            let (mut case, mut stream, peer) = requesting(RESPONSE);
            read_head(&mut case, &mut stream);
            let frame = complete(
                &mut case.driver,
                stream
                    .receive
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Headers>(),
            );
            let Ok(Some(RequestStreamFrame::Data(mut payload))) = frame else {
                panic!("expected DATA");
            };
            let _interruption = arm(&case);
            let polled = match operation {
                0 => poll(payload.read_chunk(MOST)).map(told),
                1 => poll(payload.read(&mut Vec::with_capacity(8))).map(told),
                _ => poll(payload.skip(2_u64)).map(told),
            };
            (polled, peer)
        });
    }
}

#[test]
fn a_read_of_the_data_stream_reports_an_abort_amid_it() {
    at_each_operation(|arm| {
        let (mut case, mut stream, peer) = requesting(RESPONSE);
        read_head(&mut case, &mut stream);
        let mut reader = stream.receive.take::<hatate_connection::Http>().value;
        let frame = complete(&mut case.driver, reader.next_frame::<Headers>());
        assert!(matches!(frame, Ok(Some(RequestStreamFrame::Data(_)))));
        let mut reader = pin!(reader.into_data_stream().unwrap());
        let mut data = reader.as_mut();
        let _interruption = arm(&case);
        let polled = poll(async {
            loop {
                match data.as_mut().read_chunk(MOST).await {
                    Ok(Some(_)) => {}
                    other => return told(other),
                }
            }
        });
        (polled, peer)
    });
}

#[test]
fn a_write_reports_an_abort_amid_it() {
    for operation in 0..3 {
        at_each_operation(|arm| {
            let (mut case, mut stream, peer) = responding(64);
            if operation != 0 {
                complete(
                    &mut case.driver,
                    HeadersFrame(ok())
                        .encode_into(stream.send.part_mut::<hatate_connection::Http>()),
                )
                .unwrap();
            }
            let _interruption = arm(&case);
            let polled = match operation {
                0 => poll(
                    HeadersFrame(ok())
                        .encode_into(stream.send.part_mut::<hatate_connection::Http>()),
                )
                .map(told),
                1 => poll(
                    Data(*b"hello").encode_into(stream.send.part_mut::<hatate_connection::Http>()),
                )
                .map(told),
                _ => {
                    let sink = stream
                        .send
                        .part_mut::<hatate_connection::Http>()
                        .data_frame_writer();
                    let mut buffer = pin!(UnitWriteBuffer::new(sink, [0_u8; 5]).unwrap());
                    poll(buffer.as_mut().write_all(&b"hello world"[..], ())).map(told)
                }
            };
            (polled, peer)
        });
    }
}
