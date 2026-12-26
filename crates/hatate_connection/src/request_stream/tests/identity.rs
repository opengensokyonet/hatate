//! Operations whose access lends the component of another stream on the way.
use nitori_call::{Receiver, ReceiverFamily};
use nitori_codec::{EncodeInto as _, staged::MapIo as _};
use nitori_io::calls::{WriteAllError, WriteAllExt as _};

use super::*;
use crate::{
    Headers, ReadRequestStreamError, Server, WriteRequestStreamError,
    request_stream::tests::received::{
        DYNAMIC_GET, authority_and_path, data_frame, get, headers_frame,
    },
    request_stream::tests::written::{data, response},
};
use core::pin::Pin;

/// Lends the first end for `first` views, and the second one after them.
struct Turns<E> {
    ends: [E; 2],
    first: usize,
    views: usize,
}

impl<E> Turns<E> {
    const fn new(one: E, other: E, first: usize) -> Self {
        Self {
            ends: [one, other],
            first,
            views: 0,
        }
    }

    /// The second end, if it was lent, and whether it was.
    fn finish(self) -> (E, bool) {
        let [_, other] = self.ends;
        (other, self.views > self.first)
    }
}

impl<E: Receiver + Unpin> Receiver for Turns<E> {
    type Family = E::Family;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        let this = self.get_mut();
        let turn = usize::from(this.views >= this.first);
        this.views += 1;
        Pin::new(&mut this.ends[turn]).view()
    }
}

#[test]
fn a_read_of_a_frame_that_is_lent_another_stream_leaves_that_one_alone() {
    // A head with lines of the dynamic table, and a DATA frame after a head.
    let head = headers_frame(&DYNAMIC_GET);
    for (own, skipped) in [(head.clone(), 0), ([head, data_frame(b"own")].concat(), 1)] {
        for first in 1.. {
            let mut rig = Rig::new();
            let peer = rig.open_peer();
            peer.encoder.write(&authority_and_path());
            let (mut one, _one) = rig.http_unread(Server, &own, &RequestRecord::new());
            for _ in 0..skipped {
                rig.run(next(&mut RequestStreamReader::new(&mut one)))
                    .unwrap();
            }
            let other = [get(), data_frame(b"other")].concat();
            let (other, other_peer) = rig.http_unread(Server, &other, &RequestRecord::new());
            let mut turns = Turns::new(one, other, first);
            let read = rig.run(async {
                RequestStreamReader::new(&mut turns)
                    .next_frame::<Headers>()
                    .await
                    .map(|frame| frame.is_some())
            });
            let (mut other, lent) = turns.finish();
            if lent {
                assert!(
                    matches!(read, Err(ReadRequestStreamError::Interrupted)),
                    "{first} {read:?}"
                );
            } else {
                assert!(matches!(read, Ok(true)), "{first} {read:?}");
            }
            let mut reader = RequestStreamReader::new(&mut other);
            assert!(matches!(rig.run(next(&mut reader)), Ok(Seen::Headers(_))));
            assert_eq!(
                rig.run(next(&mut reader)).unwrap(),
                Seen::Data(b"other".to_vec())
            );
            assert_eq!(other_peer.stopped(), None);
            assert_eq!(rig.closed_with(), None);
            if !lent {
                break;
            }
        }
    }
}

/// What the writer of a test writes.
#[derive(Clone, Copy, Debug)]
enum Written {
    Headers,
    Data,
    DataHead,
}

#[test]
fn a_write_of_a_frame_that_is_lent_another_stream_leaves_that_one_alone() {
    for written in [Written::Headers, Written::Data, Written::DataHead] {
        for first in 1.. {
            let mut rig = Rig::new();
            let mut ends = [(); 2].map(|()| {
                let (mut http, peer) = rig.http_send(Server, &RequestRecord::new());
                if !matches!(written, Written::Headers) {
                    let head = HeadersFrame(response(200, &[]));
                    rig.run(head.encode_into(&mut RequestStreamWriter::new(&mut http)))
                        .unwrap();
                    peer.take();
                }
                Some((http, peer))
            });
            let [Some((one, _one)), Some((other, other_peer))] = ends.each_mut().map(Option::take)
            else {
                unreachable!()
            };
            let mut turns = Turns::new(one, other, first);
            let mut writer = RequestStreamWriter::new(&mut turns);
            let interrupted = match written {
                Written::Headers => {
                    let frame = HeadersFrame(response(200, &[]));
                    match rig.run(frame.encode_into(&mut writer)) {
                        Ok(()) => false,
                        Err(WriteRequestStreamError::Interrupted) => true,
                        Err(error) => panic!("{error:?}"),
                    }
                }
                Written::Data => match rig.run(Data(data(b"own")).encode_into(&mut writer)) {
                    Ok(_) => false,
                    Err(WriteRequestStreamError::Interrupted) => true,
                    Err(error) => panic!("{error:?}"),
                },
                Written::DataHead => {
                    match rig.run(DataFrameHead { len: 3 }.encode_into(&mut writer)) {
                        Ok(_) => false,
                        Err(WriteRequestStreamError::Interrupted) => true,
                        Err(error) => panic!("{error:?}"),
                    }
                }
            };
            let (mut other, lent) = turns.finish();
            assert_eq!(interrupted, lent, "{written:?} {first}");
            assert_eq!(other_peer.take(), []);
            let mut writer = RequestStreamWriter::new(&mut other);
            if matches!(written, Written::Headers) {
                rig.run(HeadersFrame(response(200, &[])).encode_into(&mut writer))
                    .unwrap();
                other_peer.take();
            }
            rig.run(Data(data(b"other")).encode_into(&mut writer))
                .unwrap();
            assert_eq!(other_peer.take(), data_frame(b"other"));
            if !lent {
                break;
            }
        }
    }
}

#[test]
fn the_sinks_of_two_frames_of_the_same_length_cannot_be_exchanged() {
    let mut rig = Rig::new();
    let mut sinks = Vec::new();
    for _ in 0..2 {
        let (http, peer) = rig.http_send(Server, &RequestRecord::new());
        let mut writer = RequestStreamWriter::new(http);
        rig.run(HeadersFrame(response(200, &[])).encode_into(&mut writer))
            .unwrap();
        peer.take();
        let sink = rig
            .run(DataFrameHead { len: 3 }.encode_into(writer))
            .unwrap();
        assert_eq!(peer.take(), [0x00, 0x03]);
        sinks.push((sink, peer));
    }
    let (one, peer_of_one) = sinks.pop().unwrap();
    let (other, peer_of_other) = sinks.pop().unwrap();
    let mut other_writer = None;
    let other = other.map_io(|writer| other_writer = Some(writer));
    let mut one_writer = None;
    let mut one = one.map_io(|writer| {
        one_writer = Some(writer);
        other_writer.take().expect("the writer was taken")
    });
    let mut other = other.map_io(|()| one_writer.take().expect("the writer was taken"));
    for sink in [&mut one, &mut other] {
        let error = rig.run(sink.write_all(&b"abc"[..], ())).unwrap_err();
        assert!(
            matches!(
                error,
                WriteAllError::Receiver {
                    source: WriteDataPayloadError::NotInFrame,
                    ..
                }
            ),
            "{error:?}"
        );
    }
    assert_eq!(peer_of_one.take(), []);
    assert_eq!(peer_of_other.take(), []);
    // With its own writer, a sink writes on.
    let mut writers = [None, None];
    let one = one.map_io(|writer| writers[1] = Some(writer));
    let other = other.map_io(|writer| writers[0] = Some(writer));
    let mut one = one.map_io(|()| writers[0].take().expect("the writer of the first"));
    let mut other = other.map_io(|()| writers[1].take().expect("the writer of the second"));
    rig.run(one.write_all(&b"one"[..], ())).unwrap();
    rig.run(other.write_all(&b"two"[..], ())).unwrap();
    assert_eq!(peer_of_one.take(), b"one");
    assert_eq!(peer_of_other.take(), b"two");
}

#[test]
fn the_sinks_of_streams_with_the_same_identifier_cannot_be_exchanged() {
    // Of two connections.
    let mut rigs = [Rig::new(), Rig::new()];
    let sinks = rigs.each_mut().map(|rig| {
        let (http, peer) = rig.http_send(Server, &RequestRecord::new());
        let id = http.id();
        let mut writer = RequestStreamWriter::new(http);
        rig.run(HeadersFrame(response(200, &[])).encode_into(&mut writer))
            .unwrap();
        let sink = rig
            .run(DataFrameHead { len: 3 }.encode_into(writer))
            .unwrap();
        peer.take();
        (id, sink, peer)
    });
    let [(id, one, peer), (other_id, other, _other_peer)] = sinks;
    assert_eq!(id, other_id);
    let mut writer = None;
    let _other = one.map_io(|one| writer = Some(one));
    let mut mixed = other.map_io(|_| writer.expect("the writer was taken"));
    let error = rigs[0].run(mixed.write_all(&b"abc"[..], ())).unwrap_err();
    assert!(
        matches!(
            error,
            WriteAllError::Receiver {
                source: WriteDataPayloadError::NotInFrame,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(peer.take(), []);
}
