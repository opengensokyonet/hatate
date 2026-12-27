//! An application operation sees only its current value through the Read family.
use super::{Rig, SessionEvent, complete, drive, poll};
use crate::common::{data_after_head, data_frame, drain_capsule};
use hatate_connection_web_transport::FinishCapsule as _;
use nitori_call::{ReceiverAccess, call};
use nitori_io::{
    Combine, Read, Value,
    calls::{ReadArrayError, ReadArrayExt as _},
};
use sakuya_var_int::VarInt;
use std::{
    pin::{Pin, pin},
    task::Poll,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RecordType;

impl From<RecordType> for VarInt {
    fn from(_: RecordType) -> Self {
        Self::from_u32(5)
    }
}

impl TryFrom<VarInt> for RecordType {
    type Error = VarInt;

    fn try_from(value: VarInt) -> Result<Self, Self::Error> {
        (value == VarInt::from(Self)).then_some(Self).ok_or(value)
    }
}

struct Record<M> {
    tag: Value<u8, M>,
    sequence: Value<u32, M>,
}

#[call]
async fn read_record<F>(
    input: &mut impl ReceiverAccess<Family = F>,
) -> Result<Record<<F as Read>::Metadata>, ReadArrayError<F::Error>>
where
    F: Read,
    <F as Read>::Metadata: Combine,
{
    let tag = input.read_array::<1>().await?;
    let sequence = input.read_array::<4>().await?;
    Ok(Record {
        tag: Value {
            value: tag.value[0],
            metadata: tag.metadata,
        },
        sequence: Value {
            value: u32::from_be_bytes(sequence.value),
            metadata: sequence.metadata,
        },
    })
}

#[test]
fn an_application_call_parses_a_record_across_data_frames_and_returns_the_value() {
    let mut rig = Rig::new();
    // Capsule type 5, length 5. The sequence straddles the DATA boundary.
    let first = rig.send(&[5, 5, 9, 1, 2]);
    let mut tail = vec![3, 4];
    tail.extend(drain_capsule());
    let second = rig.send(&tail);
    let mut driver = Pin::new(&mut rig.session.driver);
    assert!(poll(driver.as_mut()).is_pending());
    let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(capsule))) =
        poll(pin!(rig.session.reader.next_event()))
    else {
        panic!("expected the application record")
    };
    let mut capsule = capsule.try_into_type::<RecordType>().unwrap();
    assert_eq!(capsule.header.capsule_type(), RecordType);
    assert_eq!(capsule.header.capsule_type.metadata.offsets, [first.start]);
    assert_eq!(capsule.header.length().get(), 5);
    let record = {
        let mut read = pin!(capsule.payload.read_record_unpin());
        // The application cannot advance the DATA header on its own.
        assert!(poll(read.as_mut()).is_pending());
        assert!(poll(driver.as_mut()).is_pending());
        let Poll::Ready(Ok(record)) = poll(read.as_mut()) else {
            panic!("expected a complete record from the second DATA frame")
        };
        record
    };
    assert_eq!(record.tag.value, 9);
    assert_eq!(record.tag.metadata.bytes, [9]);
    assert_eq!(record.tag.metadata.offsets, [first.start + 2]);
    assert_eq!(record.sequence.value, 0x0102_0304);
    assert_eq!(record.sequence.metadata.bytes, [1, 2, 3, 4]);
    assert_eq!(
        record.sequence.metadata.offsets,
        [
            first.start + 3,
            first.start + 4,
            second.start,
            second.start + 1
        ]
    );
    capsule.finish();
    assert!(poll(driver.as_mut()).is_pending());
    let Poll::Ready(Ok(SessionEvent::DrainRequested(header))) =
        poll(pin!(rig.session.reader.next_event()))
    else {
        panic!("the following capsule must still be intact")
    };
    assert_eq!(header.capsule_type.metadata.offsets[0], second.start + 2);
    assert_eq!(header.length.metadata.offsets, [second.end - 1]);
}

#[test]
fn an_unrecognized_type_returns_the_original_payload_for_handoff() {
    let mut rig = Rig::new();
    let wire = rig.send(&[0x40, 6, 2, 7, 8, 5, 0]);
    {
        let SessionEvent::UninterpretedCapsuleReceived(capsule) = rig.event() else {
            panic!("expected an unrecognized type")
        };
        let Err(iku_capsule::ChangeTypeError { original, .. }) =
            capsule.try_into_type::<RecordType>()
        else {
            panic!("only type 5 denotes a record")
        };
        assert_eq!(original.header.capsule_type().get().get(), 6);
        assert_eq!(original.header.capsule_type.metadata.bytes, [0x40, 6]);
        assert_eq!(original.header.length().get(), 2);
        let payload = original.payload;
        payload.finish();
    }

    let SessionEvent::UninterpretedCapsuleReceived(next) = rig.event() else {
        panic!("expected the capsule after the unread bytes")
    };
    assert_eq!(next.header.capsule_type().get().get(), 5);
    assert_eq!(next.header.capsule_type.metadata.offsets, [wire.start + 5]);
    next.finish();
}

#[call]
async fn read_pair<F, Between>(
    input: &mut impl ReceiverAccess<Family = F>,
    between: Between,
) -> Result<[u8; 2], ReadArrayError<F::Error>>
where
    F: Read<Metadata: Combine>,
    Between: Future<Output = ()>,
{
    let first = input.read_array::<1>().await?;
    between.await;
    let second = input.read_array::<1>().await?;
    Ok([first.value[0], second.value[0]])
}

#[test]
fn the_same_session_can_drain_between_reads_in_one_application_call() {
    let mut rig = Rig::new();
    rig.send(&[5, 2, b'a']);
    let SessionEvent::UninterpretedCapsuleReceived(mut capsule) = complete(
        &rig.driver,
        drive(&mut rig.session.driver, rig.session.reader.next_event()),
    )
    .unwrap() else {
        panic!("expected an application capsule")
    };
    let between = async {
        rig.session.writer.request_drain().await.unwrap();
        // The peer supplies the second byte only after observing the drain.
        let frames = data_after_head(&rig.stream.receive.read_available());
        assert_eq!(frames, [(0, drain_capsule())]);
        rig.stream.send.write(&data_frame(b"b"));
    };
    let pair = complete(
        &rig.driver,
        drive(
            &mut rig.session.driver,
            capsule.payload.read_pair_unpin(between),
        ),
    )
    .unwrap();
    assert_eq!(pair, *b"ab");
    capsule.finish();
}
