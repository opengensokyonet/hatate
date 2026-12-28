//! Field origins still cover the whole section after a local builder failure.
use super::{
    Authority, BuildHeaders, DecodedField, DecoderOrigins, Headers, Insertion, Marks,
    PseudoHeaders, Range, Rc, ReceivedFieldLine, RefCell, RequestStreamFrame, WithIndexing,
    with_dynamic_request,
};

use nitori_io::ReadChunkExt as _;
use std::num::NonZeroUsize;

#[derive(Debug, PartialEq)]
enum Event {
    Field(Range<u64>),
    Convert,
    Push,
}

// The local error carries the recorder's log out of the connection.
#[derive(Clone, Default)]
struct Log(Rc<RefCell<Vec<Event>>>);

impl DecoderOrigins<Marks> for Log {
    type Entry = ();
    type Line = Self;

    fn insert<S: AsRef<[u8]>>(&mut self, _: Insertion<'_, S, Marks, ()>) {}

    fn field(&mut self, input: DecodedField<'_, Marks, ()>) -> Self {
        self.0.borrow_mut().push(Event::Field(input.range));
        self.clone()
    }
}

struct Converted(Log);

impl From<ReceivedFieldLine<Log>> for Converted {
    fn from(field: ReceivedFieldLine<Log>) -> Self {
        field.origin.0.borrow_mut().push(Event::Convert);
        Self(field.origin)
    }
}

struct Reject;

impl BuildHeaders for Reject {
    type Output = ();
    type Error = Log;
    type Line = Converted;

    fn begin(_: PseudoHeaders) -> Result<Self, Log> {
        Ok(Self)
    }

    fn push(&mut self, Converted(log): Converted) -> Result<(), Log> {
        log.0.borrow_mut().push(Event::Push);
        Err(log)
    }

    fn finish(self, _: Option<WithIndexing<Authority>>) -> Result<(), Log> {
        panic!("a rejected builder must not finish")
    }
}

#[test]
fn origins_continue_after_push_rejects_the_first_ordinary_field() {
    use Event::{Convert, Field, Push};

    with_dynamic_request::<Log>(3, false, async |mut reader, peer| {
        peer.send.write(&[0, 1, b'x']);
        peer.send.end();
        let Some(RequestStreamFrame::Headers(received)) = reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Reject>()
            .await
            .unwrap()
        else {
            panic!("expected HEADERS")
        };
        let log = received.expect_err("expected the local push error");
        assert_eq!(
            *log.0.borrow(),
            [
                Field(12..13),
                Field(13..14),
                Field(14..15),
                Field(15..16),
                Field(16..17),
                Convert,
                Push,
                Field(17..20),
                Field(20..21),
            ]
        );
        let Some(RequestStreamFrame::Data(mut payload)) = reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap()
        else {
            panic!("expected DATA after the locally rejected head")
        };
        assert_eq!(payload.header().type_metadata().0, [0]);
        assert_eq!(payload.header().length_metadata().0, [1]);
        let part = payload
            .read_chunk(NonZeroUsize::MIN)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&part.chunk[..], b"x");
        assert_eq!(part.metadata.0, b"x");
        assert!(
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
                .unwrap()
                .is_none()
        );
    });
}
