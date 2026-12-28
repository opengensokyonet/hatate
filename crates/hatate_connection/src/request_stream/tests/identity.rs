//! Operations whose access lends the component of another stream on the way.
use nitori_codec::{EncodeInto as _, staged::MapIo as _};
use nitori_io::calls::{WriteAllError, WriteAllExt as _};

use super::*;
use crate::{Server, request_stream::tests::written::response};

#[test]
fn the_sinks_of_two_frames_of_the_same_length_cannot_be_exchanged() {
    let mut rig = Rig::new();
    let mut sinks = Vec::new();
    for _ in 0..2 {
        let (http, peer) = rig.http_send(Server, &RequestRecord::new());
        let mut writer = http;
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
        let mut writer = http;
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
