//! A capsule whose payload waits for the application when the connection ends.
use std::{pin::pin, sync::Arc, task::Poll};

use hatate_connection::{
    SharedConnectionDriver, WriteRequestStreamError, error::ConnectionEnd, quic::QuicLayer as _,
    test_support::closed_here,
};
use hatate_connection_web_transport::WriteCapsuleError;
use hatate_wire::error_code::ErrorCode;
use iku_capsule::{Capsule, CapsuleHeader};
use nitori_codec::EncodeOn;
use sakuya_var_int::VarInt;

use super::{EstablishedPair, Live, SessionEnd, common::Signal, poll};

/// A payload that waits for ever.
struct Never;

impl<'x, K> EncodeOn<&'x mut K> for Never {
    type Output = ();
    type Error = !;
    type EncodingOn = std::future::Pending<Result<(), !>>;

    fn encode_on(self, _: &'x mut K) -> Self::EncodingOn {
        std::future::pending()
    }
}

#[derive(Clone, Copy, Debug)]
enum End {
    Closed,
    LayerEnded,
    DriverDropped,
}

#[test]
fn a_capsule_that_waits_for_its_payload_fails_when_the_connection_ends() {
    for end in [End::Closed, End::LayerEnded, End::DriverDropped] {
        let pair = EstablishedPair::new();
        let mut client = Live::new(pair.client_session);
        let mut resident = client.driver;
        let task = Arc::new(Signal::default());
        let mut write = pin!(client.writer.write_capsule(Capsule {
            header: CapsuleHeader::new(VarInt::from_u32(5), VarInt::from_u32(1)),
            payload: Never,
        }));
        assert!(task.poll(write.as_mut()).is_pending());
        assert!(!task.take());

        let code = ErrorCode::H3_NO_ERROR;
        let cause = match end {
            End::Closed => {
                pair.client.handle.close(code).unwrap();
                pair.client.poll_driver();
                ConnectionEnd::Closed { code }
            }
            End::LayerEnded => {
                pair.client.layer.close(code);
                pair.client.poll_driver();
                ConnectionEnd::LayerEnded {
                    end: closed_here(code),
                }
            }
            End::DriverDropped => {
                drop(SharedConnectionDriver::new(pair.client.shared.clone()));
                ConnectionEnd::DriverDropped
            }
        };
        assert_eq!(pair.client.handle.end(), Some(cause.clone()));
        assert!(task.take(), "{end:?}: the write is woken");
        let written = task.poll(write.as_mut());
        assert!(
            matches!(
                &written,
                Poll::Ready(Err(WriteCapsuleError::Write {
                    source: WriteRequestStreamError::ConnectionEnded { source },
                })) if source.end == cause
            ),
            "{end:?}: {written:?}"
        );
        // The session ended with the write.
        assert_eq!(
            poll(pin!(&mut resident)),
            Poll::Ready(SessionEnd::WriteFailed)
        );
    }
}
