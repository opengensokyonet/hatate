//! Application capsules on an established session.
use super::{
    EstablishedPair, Live, NextEventError, SessionEnd, SessionEvent, complete, drive, terminated,
};
use hatate_connection::{
    ReadRequestStreamError, WriteRequestStreamError, test_support::MemoryReadError,
};
use hatate_connection_web_transport::{FinishCapsule as _, WriteCapsuleError};
use hatate_wire_web_transport::WT_SESSION_GONE;
use iku_capsule::{Capsule, CapsuleHeader, EncodePayloadError, EncodeTlvError, TlvOutput};
use iku_web_transport::WebTransportCapsuleType as WtType;
use nitori_call::DirectAccess;
use nitori_codec::payload::Buffered;
use nitori_io::calls::{CopyBufferedError, CopyTotal, ReadToEndHostExt as _};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};
use std::{pin::Pin, rc::Rc};

#[derive(Clone, Copy)]
enum AppType {
    Record,
    Other(VarInt),
}

impl From<VarInt> for AppType {
    fn from(value: VarInt) -> Self {
        match value.get() {
            5 => Self::Record,
            _ => Self::Other(value),
        }
    }
}

impl From<AppType> for VarInt {
    fn from(value: AppType) -> Self {
        match value {
            AppType::Record => Self::from_u32(5),
            AppType::Other(code) => code,
        }
    }
}

fn payload(data: &'static [u8]) -> Buffered<DirectAccess<&'static [u8]>, [u8; 2]> {
    Buffered {
        source: DirectAccess(data),
        buffer: [0; 2],
    }
}

#[test]
fn a_typed_capsule_keeps_its_widths_and_returns_the_payload_output() {
    let pair = EstablishedPair::new();
    let ends = [&pair.client, &pair.server];
    let mut client = Live::new(pair.client_session);
    let mut server = Live::new(pair.server_session);
    let capsule = Capsule {
        header: CapsuleHeader::with_widths(
            VarIntField::new(AppType::Record, VarIntWidth::Four).unwrap(),
            VarIntField::new(VarInt::from_u32(3), VarIntWidth::Two).unwrap(),
        ),
        payload: payload(b"abc"),
    };
    let output = complete(
        &ends,
        drive(&mut client.driver, client.writer.write_capsule(capsule)),
    )
    .unwrap();
    assert_eq!(
        output,
        TlvOutput {
            header: (),
            payload: CopyTotal {
                count: 3,
                metadata: (),
                report: (),
            },
        }
    );
    let Ok(SessionEvent::UninterpretedCapsuleReceived(mut received)) =
        complete(&ends, drive(&mut server.driver, server.reader.next_event()))
    else {
        panic!("expected the application's capsule")
    };
    assert_eq!(received.header.capsule_type().get().get(), 5);
    assert_eq!(
        received.header.capsule_type_field().width(),
        VarIntWidth::Four
    );
    assert_eq!(received.header.length().get(), 3);
    assert_eq!(received.header.length_field().width(), VarIntWidth::Two);
    let mut bytes = Vec::new();
    complete(
        &ends,
        drive(
            &mut server.driver,
            Pin::new(&mut received.payload).read_to_end(&mut bytes),
        ),
    )
    .unwrap();
    assert_eq!(bytes, b"abc");
    received.finish();
}

/// Rejected inputs are consumed without starting the copy.
struct UnusedBuffer {
    _owner: Rc<()>,
}

impl AsMut<[u8]> for UnusedBuffer {
    fn as_mut(&mut self) -> &mut [u8] {
        panic!("the payload encoder should not start")
    }
}

#[test]
fn preflight_rejects_session_codes_and_oversized_data_but_allows_padding() {
    let pair = EstablishedPair::new();
    let ends = [&pair.client, &pair.server];
    let mut client = Live::new(pair.client_session);
    let mut server = Live::new(pair.server_session);
    let owner = Rc::new(());
    let unused = || Buffered {
        source: DirectAccess(&b"x"[..]),
        buffer: UnusedBuffer {
            _owner: owner.clone(),
        },
    };
    for kind in [
        WtType::CloseSession,
        WtType::DrainSession,
        WtType::MaxData,
        WtType::MaxStreamData,
        WtType::MaxStreamsBidirectional,
        WtType::MaxStreamsUnidirectional,
        WtType::DataBlocked,
        WtType::StreamDataBlocked,
        WtType::StreamsBlockedBidirectional,
        WtType::StreamsBlockedUnidirectional,
    ] {
        let code = kind.capsule_type();
        let raw = Capsule {
            header: CapsuleHeader::new(code, VarInt::from_u32(1)),
            payload: unused(),
        };
        assert!(matches!(
            complete(&ends, client.writer.write_capsule(raw)),
            Err(WriteCapsuleError::SessionType { capsule_type }) if capsule_type == code
        ));
        assert_eq!(Rc::strong_count(&owner), 1);
        let typed = Capsule {
            header: CapsuleHeader::with_widths(
                VarIntField::new(AppType::from(code.get()), VarIntWidth::Eight).unwrap(),
                VarIntField::shortest(VarInt::from_u32(1)),
            ),
            payload: unused(),
        };
        assert!(matches!(
            complete(&ends, client.writer.write_capsule(typed)),
            Err(WriteCapsuleError::SessionType { capsule_type }) if capsule_type == code
        ));
        assert_eq!(Rc::strong_count(&owner), 1);
    }

    // The value fits a VarInt by itself. Its two fields put DATA over the limit.
    let oversized = Capsule {
        header: CapsuleHeader::new(AppType::Record, VarInt::MAX),
        payload: unused(),
    };
    let Err(WriteCapsuleError::TooLong { source }) =
        complete(&ends, client.writer.write_capsule(oversized))
    else {
        panic!("expected the complete capsule to exceed the DATA limit")
    };
    assert_eq!(source.value(), u128::from(VarInt::MAX.get()) + 9);
    assert_eq!(Rc::strong_count(&owner), 1);

    let padding = Capsule {
        header: CapsuleHeader::new(WtType::Padding.capsule_type(), VarInt::from_u32(1)),
        payload: VarInt::ZERO,
    };
    complete(
        &ends,
        drive(&mut client.driver, client.writer.write_capsule(padding)),
    )
    .unwrap();
    let Ok(SessionEvent::UninterpretedCapsuleReceived(received)) =
        complete(&ends, drive(&mut server.driver, server.reader.next_event()))
    else {
        panic!("padding must be the first capsule on the stream")
    };
    assert_eq!(received.header, padding.header);
    received.finish();
}

#[test]
fn a_wrong_payload_length_returns_the_encoder_failure_and_ends_the_session() {
    for declared in [4, 2] {
        let pair = EstablishedPair::new();
        let ends = [&pair.client, &pair.server];
        let mut client = Live::new(pair.client_session);
        let mut server = Live::new(pair.server_session);
        let capsule = Capsule {
            header: CapsuleHeader::new(AppType::Record, VarInt::from_u32(declared)),
            payload: payload(b"abc"),
        };
        let Err(WriteCapsuleError::Write {
            source: WriteRequestStreamError::Payload { source },
        }) = complete(
            &ends,
            drive(&mut client.driver, client.writer.write_capsule(capsule)),
        )
        else {
            panic!("expected a capsule encoding failure")
        };
        match (declared, source) {
            (
                4,
                EncodeTlvError::Payload {
                    source: EncodePayloadError::ShortPayload { source },
                },
            ) => {
                assert_eq!(source.length().get(), 4);
                assert_eq!(source.missing().get().get(), 1);
            }
            (
                2,
                EncodeTlvError::Payload {
                    source:
                        EncodePayloadError::Value {
                            source: CopyBufferedError::WriteZero { source },
                        },
                },
            ) => assert_eq!(source.completed, 2),
            (_, other) => panic!("unexpected failure {other:?}"),
        }
        assert_eq!(complete(&ends, &mut client.driver), SessionEnd::WriteFailed);
        terminated(&ends, &mut client, SessionEnd::WriteFailed);
        let later = Capsule {
            header: CapsuleHeader::new(AppType::Record, VarInt::from_u32(1)),
            payload: VarInt::ZERO,
        };
        assert!(matches!(
            complete(&ends, client.writer.write_capsule(later)),
            Err(WriteCapsuleError::Terminated { source }) if source.end == SessionEnd::WriteFailed
        ));
        assert_eq!(complete(&ends, &mut server.driver), SessionEnd::ReadFailed);
        let Err(NextEventError::Read {
            source: ReadRequestStreamError::Stream { source },
        }) = complete(&ends, server.reader.next_event())
        else {
            panic!("the peer should observe the reset")
        };
        assert_eq!(
            source.source,
            MemoryReadError::Reset {
                code: WT_SESSION_GONE
            }
        );
    }
}
