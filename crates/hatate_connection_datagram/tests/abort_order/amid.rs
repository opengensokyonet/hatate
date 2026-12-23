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
                match stream.receive.next_frame::<RequestStreamFrame<_>>().await {
                    Ok(Some(RequestStreamFrame::Data(hatate_connection::Data(mut payload)))) => {
                        while payload.remaining() != 0 {
                            if let Err(error) = payload.read_chunk_unpin(MOST).await {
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
                stream.receive.next_frame::<RequestStreamFrame<_>>(),
            );
            let Ok(Some(RequestStreamFrame::Data(hatate_connection::Data(mut payload)))) = frame
            else {
                panic!("expected DATA");
            };
            let _interruption = arm(&case);
            let polled = match operation {
                0 => poll(payload.read_chunk_unpin(MOST)).map(told),
                1 => poll(payload.read_unpin(&mut Vec::with_capacity(8))).map(told),
                _ => poll(payload.skip_unpin(2_u64)).map(told),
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
        let mut reader = pin!(stream.receive.into_data_stream_reader());
        let frame = complete(
            &mut case.driver,
            reader.as_mut().next_frame::<RequestStreamFrame<_>>(),
        );
        assert!(matches!(frame, Ok(Some(RequestStreamFrame::Data(_)))));
        let mut data = pin!(reader.as_mut().data_stream());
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
                complete(&mut case.driver, stream.send.write_headers(ok())).unwrap();
            }
            let _interruption = arm(&case);
            let polled = match operation {
                0 => poll(stream.send.write_headers(ok())).map(told),
                1 => poll(stream.send.write_data(*b"hello")).map(told),
                _ => {
                    let sink = stream.send.data_frame_writer();
                    let mut buffer = pin!(UnitWriteBuffer::new(sink, [0_u8; 5]).unwrap());
                    poll(buffer.as_mut().write_all(&b"hello world"[..], ())).map(told)
                }
            };
            (polled, peer)
        });
    }
}
