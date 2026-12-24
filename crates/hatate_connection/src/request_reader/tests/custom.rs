//! An application-defined representation for a complete request stream frame.
use super::*;
use bytes::{BytesMut, buf::Chain};
use hatate_qpack::{
    field_line::FieldLine as WireFieldLine,
    section::{FieldSectionPayload, SectionPrefix},
    string_literal::StringLiteral,
};
use iku_pseudo_headers::{
    AuthorityField, IntoRequestControlError, MethodField, PathField,
    RequestPseudoHeaders as TypedRequest, SchemeField, StatusField, StorageFor,
};
use iku_semantics::field::{FieldIndexing, FieldLine, WithIndexing};
use iku_semantics::head::{IndexedHttpRequestControl, IndexedRequestControl, RequestControl};
use iku_uri::Authority;
use nitori_bytes::AsBuf;
use nitori_codec::host::EncodeHostExt as _;
use nitori_driver::nitori_hetero::sum::Sum3;
use snafu::Snafu;

#[derive(Debug, Snafu)]
#[snafu(display("the application accepts only one field line"))]
struct FullError;

struct OneLine {
    kind: crate::HeadersKind,
    line: Option<FieldLine>,
}

impl BuildHeaders for OneLine {
    type Output = Self;
    type Error = FullError;

    fn begin(pseudo: PseudoHeaders) -> Result<Self, FullError> {
        Ok(Self {
            kind: pseudo.kind(),
            line: None,
        })
    }

    fn push(&mut self, line: FieldLine) -> Result<(), FullError> {
        if self.line.is_some() {
            return Err(FullError);
        }
        self.line = Some(line);
        Ok(())
    }

    fn finish(self, _fallback: Option<WithIndexing<Authority>>) -> Result<Self, FullError> {
        Ok(self)
    }
}

enum Selected<P, B: BuildHeaders = OneLine> {
    Head(Result<B::Output, B::Error>),
    Body(P),
}

impl<P, B: BuildHeaders> ReceiveFrame<P> for Selected<P, B> {
    type Builder = B;

    fn headers(result: Result<B::Output, B::Error>) -> Self {
        Self::Head(result)
    }

    fn data(Data(payload): Data<P>) -> Self {
        Self::Body(payload)
    }
}

#[test]
fn local_failure_is_delivered_with_the_frame_and_data_is_still_streamed() {
    let mut rig = Rig::new();
    let bytes = [
        request_with(&[("content-length", "4"), ("x-more", "b")]),
        data_frame(b"body"),
        trailers(&[("x-last", "done")]),
    ]
    .concat();
    let (mut reader, peer) = rig.reader_on(Server, &bytes);
    peer.end();
    let first: Selected<_> = rig.run(reader.next_frame()).unwrap().unwrap();
    assert!(matches!(first, Selected::Head(Err(FullError))));
    let Some(Selected::Body(mut body)) = rig.run(reader.next_frame::<Selected<_>>()).unwrap()
    else {
        panic!("expected a streaming DATA payload")
    };
    assert_eq!(body.remaining(), 4);
    let first = rig
        .run(body.read_chunk_unpin(NonZeroUsize::new(2).unwrap()))
        .unwrap()
        .unwrap();
    assert_eq!(first.chunk.chunk(), b"bo");
    assert_eq!(body.remaining(), 2);
    let Some(Selected::Head(Ok(tail))) = rig.run(reader.next_frame::<Selected<_>>()).unwrap()
    else {
        panic!("expected trailers after skipping the remaining DATA")
    };
    assert_eq!(tail.kind, crate::HeadersKind::Trailers);
    assert!(
        rig.run(reader.next_frame::<RequestStreamFrame<_>>())
            .unwrap()
            .is_none()
    );
    assert_eq!(tail.line.unwrap().value.as_bytes(), b"done");
    assert!(rig.end.is_none());
}

#[test]
fn selected_representation_keeps_the_actual_line_and_its_policy() {
    let mut rig = Rig::new();
    let (mut reader, peer) = rig.reader_on(Server, &request_with(&[("cookie", "a=b")]));
    peer.end();
    let Some(Selected::Head(Ok(head))) = rig.run(reader.next_frame::<Selected<_>>()).unwrap()
    else {
        panic!("expected one ordinary field")
    };
    assert_eq!(head.kind, crate::HeadersKind::Request);
    let line = head.line.unwrap();
    assert_eq!(line.name, FieldName::COOKIE);
    assert_eq!(line.value.as_bytes(), b"a=b");
    assert_eq!(line.indexing, FieldIndexing::Never);
}

#[test]
fn local_limits_do_not_hide_protocol_failures_or_length_checks() {
    let mut rig = Rig::new();
    let bad = request_with(&[("x-first", "a"), ("x-second", "b"), ("connection", "close")]);
    let (mut reader, peer) = rig.reader_on(Server, &bad);
    peer.end();
    assert!(matches!(
        rig.run(reader.next_frame::<Selected<_>>()),
        Err(ReadRequestStreamError::Malformed { .. })
    ));

    let short = request_with(&[("x-first", "a"), ("x-second", "b"), ("content-length", "1")]);
    let (mut reader, peer) = rig.reader_on(Server, &short);
    peer.end();
    assert!(matches!(
        rig.run(reader.next_frame::<Selected<_>>()),
        Ok(Some(Selected::Head(Err(FullError))))
    ));
    assert!(matches!(
        rig.run(reader.next_frame::<Selected<_>>()),
        Err(ReadRequestStreamError::Malformed { .. })
    ));
}

#[derive(Clone, Default)]
struct SplitBytes {
    first: Bytes,
    last: Bytes,
}

impl From<Bytes> for SplitBytes {
    fn from(mut last: Bytes) -> Self {
        let first = last.split_to(last.len() / 2);
        Self { first, last }
    }
}

impl AsBuf for SplitBytes {
    type Buf<'a> = Chain<&'a [u8], &'a [u8]>;

    fn as_buf(&self) -> Self::Buf<'_> {
        self.first.as_ref().chain(self.last.as_ref())
    }
}

struct MixedStorage;

impl StorageFor<MethodField> for MixedStorage {
    type Data = SplitBytes;
}

impl StorageFor<SchemeField> for MixedStorage {
    type Data = Vec<u8>;
}

impl StorageFor<AuthorityField> for MixedStorage {
    type Data = SplitBytes;
}

impl StorageFor<PathField> for MixedStorage {
    type Data = SplitBytes;
}

impl StorageFor<StatusField> for MixedStorage {
    type Data = Bytes;
}

type MixedControl = IndexedHttpRequestControl<SplitBytes, Vec<u8>, SplitBytes, SplitBytes>;

struct MixedBuilder {
    request: TypedRequest<MixedStorage>,
    policies: Vec<(FieldName, FieldIndexing)>,
}

struct MixedHead {
    control: MixedControl,
    policies: Vec<(FieldName, FieldIndexing)>,
    used_fallback: bool,
}

#[derive(Debug, Snafu)]
enum MixedBuildError {
    #[snafu(display("the application expects a request head"))]
    WrongKind,
    #[snafu(transparent)]
    Control { source: IntoRequestControlError },
}

impl BuildHeaders for MixedBuilder {
    type Storage = MixedStorage;
    type Request = TypedRequest<MixedStorage>;
    type Output = MixedHead;
    type Error = MixedBuildError;

    fn begin(pseudo: PseudoHeaders<Self::Request>) -> Result<Self, Self::Error> {
        let PseudoHeaders::Request(request) = pseudo else {
            return Err(MixedBuildError::WrongKind);
        };
        Ok(Self {
            request,
            policies: Vec::new(),
        })
    }

    fn push(&mut self, field: FieldLine) -> Result<(), Self::Error> {
        self.policies.push((field.name, field.indexing));
        Ok(())
    }

    fn finish(
        self,
        fallback: Option<WithIndexing<Authority<SplitBytes>>>,
    ) -> Result<MixedHead, Self::Error> {
        let used_fallback = fallback.is_some();
        Ok(MixedHead {
            control: self.request.into_control(fallback)?,
            policies: self.policies,
            used_fallback,
        })
    }
}

fn mixed_request_frame(explicit: bool) -> Vec<u8> {
    let literal = |name: &'static str, value: &'static str, never_index| WireFieldLine::<
        &[u8],
        &[u8],
    >::LiteralWithLiteralName {
        never_index,
        name: StringLiteral::raw(name.as_bytes()).unwrap(),
        value: StringLiteral::raw(value.as_bytes()).unwrap(),
    };
    let mut lines = vec![
        literal(":method", "pAtCh", true),
        literal(":scheme", "HtTpS", false),
    ];
    if explicit {
        lines.push(literal(":authority", "EXAMPLE.org:0443", false));
    }
    lines.extend([
        literal(":path", "/Case?Q=Raw", true),
        literal("x-first", "a", false),
        literal("host", "Example.ORG:443", true),
        literal("x-last", "b", true),
    ]);
    let section = FieldSectionPayload::new(SectionPrefix::default(), lines).unwrap();
    let mut payload = BytesMut::new();
    payload.sync_encode_unpin(section).unwrap();
    headers_frame(&payload)
}

fn assert_split(value: &impl AsBuf, expected: &[u8]) {
    let offset = expected.len() / 2;
    let mut cursor = value.as_buf();
    assert_eq!(cursor.chunk(), &expected[..offset]);
    cursor.advance(offset);
    assert_eq!(cursor.chunk(), &expected[offset..]);
    cursor.advance(expected.len() - offset);
    assert!(!cursor.has_remaining());
}

#[test]
fn a_builder_can_use_its_own_storage_and_complete_the_target_from_host() {
    use FieldIndexing::{Allow, Never};

    for explicit in [false, true] {
        let mut rig = Rig::new();
        let (mut reader, peer) = rig.reader_on(Server, &mixed_request_frame(explicit));
        peer.end();
        let Some(Selected::Head(head)) = rig
            .run(reader.next_frame::<Selected<_, MixedBuilder>>())
            .unwrap()
        else {
            panic!("expected the application request head");
        };
        let head = head.unwrap();
        assert_eq!(head.used_fallback, !explicit);
        assert_eq!(
            head.policies,
            [
                (FieldName::from_static("x-first").unwrap(), Allow),
                (FieldName::HOST, Never),
                (FieldName::from_static("x-last").unwrap(), Never),
            ]
        );
        let Sum3::V0(request) = head.control else {
            panic!("expected a request to a URI");
        };
        assert_split(request.method(), b"pAtCh");
        assert_eq!(*request.indexing_ref().method, Never);
        let target = request.target();
        assert_eq!(target.scheme.value.as_bytes(), b"HtTpS");
        assert_eq!(target.scheme.indexing, Allow);
        assert_split(&target.path_and_query.value, b"/Case?Q=Raw");
        assert_eq!(target.path_and_query.indexing, Never);
        let authority = target.authority.unwrap();
        let (spelling, policy) = if explicit {
            (b"EXAMPLE.org:0443".as_slice(), Allow)
        } else {
            (b"Example.ORG:443".as_slice(), Never)
        };
        assert_split(&authority.value, spelling);
        assert_eq!(authority.indexing, policy);
    }
}

/// The storage of the path can keep the two slashes apart.
#[test]
fn a_path_with_two_slashes_in_two_chunks_is_malformed() {
    let mut rig = Rig::new();
    let head = [(":method", "GET"), (":scheme", "coap"), (":path", "//")];
    let (mut reader, _peer) = rig.reader_on(Server, &headers_frame(&section(&head)));
    let result = rig.run(reader.next_frame::<Selected<_, MixedBuilder>>());
    assert!(matches!(
        result,
        Err(ReadRequestStreamError::Malformed {
            source: MalformedMessageError::DoubleSlashPath { .. }
        })
    ));
}

#[test]
fn switching_protocols_never_finishes_a_custom_head() {
    struct NoFinish;
    impl BuildHeaders for NoFinish {
        type Output = ();
        type Error = !;
        fn begin(_: PseudoHeaders) -> Result<Self, !> {
            Ok(Self)
        }
        fn push(&mut self, _: FieldLine) -> Result<(), !> {
            Ok(())
        }
        fn finish(self, _: Option<WithIndexing<Authority>>) -> Result<(), !> {
            panic!("an invalid HTTP/3 response reached the application")
        }
    }
    let mut rig = Rig::new();
    let (mut reader, peer) = rig.reader_on(Client, &response("101", &[]));
    peer.end();
    assert!(matches!(
        rig.run(reader.next_frame::<Selected<_, NoFinish>>()),
        Err(ReadRequestStreamError::Malformed {
            source: MalformedMessageError::SwitchingProtocols,
            ..
        })
    ));
}

#[derive(Debug, PartialEq, Eq)]
enum Rejected {
    Begin,
    Finish,
}

struct Reject<const AT_BEGIN: bool>;

impl<const AT_BEGIN: bool> BuildHeaders for Reject<AT_BEGIN> {
    type Output = ();
    type Error = Rejected;

    fn begin(_: PseudoHeaders) -> Result<Self, Self::Error> {
        if AT_BEGIN {
            Err(Rejected::Begin)
        } else {
            Ok(Self)
        }
    }

    fn push(&mut self, _: FieldLine) -> Result<(), Self::Error> {
        assert!(!AT_BEGIN);
        Ok(())
    }

    fn finish(self, _: Option<WithIndexing<Authority>>) -> Result<(), Self::Error> {
        assert!(!AT_BEGIN);
        Err(Rejected::Finish)
    }
}

#[test]
fn blocked_sections_are_acknowledged_after_local_rejection_but_not_after_decompression_failure() {
    fn check<const AT_BEGIN: bool>(truncated: bool) {
        let mut rig = Rig::new();
        let peer = rig.open_peer();
        let decoder = rig.decoder_stream();
        assert_eq!(decoder.read_available(), [0x03]);
        let mut payload = DYNAMIC_GET.to_vec();
        // A regular field starts the builder before any broken representation.
        payload.extend_from_slice(&[0x21, b'x', 1, b'a']);
        if truncated {
            payload.push(0xff);
        }
        let (mut reader, raw) = rig.reader_on(Server, &headers_frame(&payload));
        raw.end();
        let mut next = Box::pin(reader.next_frame::<Selected<_, Reject<AT_BEGIN>>>());
        assert!(rig.waits(&mut next));
        assert_eq!(rig.blocked_streams(), 1);
        peer.encoder.write(&authority_and_path());
        let result = rig.run(next);
        if truncated {
            assert!(matches!(
                result,
                Err(ReadRequestStreamError::Decompression { .. })
            ));
            rig.settle();
            assert!(!decoder.read_available().contains(&0x80));
        } else {
            let Ok(Some(Selected::Head(Err(error)))) = result else {
                panic!("expected a local rejection")
            };
            assert_eq!(
                error,
                if AT_BEGIN {
                    Rejected::Begin
                } else {
                    Rejected::Finish
                }
            );
            rig.settle();
            let written = decoder.read_available();
            assert!(written == [0x80] || written == [0x02, 0x80], "{written:?}");
            assert_eq!(rig.blocked_streams(), 0);
            assert!(
                rig.run(reader.next_frame::<RequestStreamFrame<_>>())
                    .unwrap()
                    .is_none()
            );
        }
    }
    check::<true>(false);
    check::<false>(false);
    check::<true>(true);
    check::<false>(true);
}
