//! Reading the field section of the HEADERS frame a component is at, through
//! views that are lent anew on each poll. What was read so far is in the
//! read; the component keeps only that it is inside a section.
use core::{
    pin::{Pin, pin},
    task::{Context, Poll},
};

use bytes::BufMut;
use hatate_qpack::section::{PrefixError, SectionPrefix};
use hatate_wire::frame::{
    HeadersFrameType,
    payload::{PayloadError, PayloadSource},
};
use iku_semantics::status::{StatusClass, StatusCode};
use nitori_call::{
    AccessPlan, Lent, ProvideAccess, Receiver, ReceiverAccess, ReceiverFamily, ViewLoan,
    ViewProjection, project_access,
};
use nitori_codec::DecodeFrom as _;
use nitori_io::{Read, ReadResult, Value};
use sakuya_var_int::VarIntField;

use super::{
    CollectHeaders, Marker,
    collect::{Collected, Section},
    lend::{HasHttpReceive, poll_stream, with_stream},
    receive::{
        At, HttpReceive, HttpReceiveSource, Input, MetaOf, ReadErrorOf, Stage, StreamErrorOf,
    },
};
use crate::{
    BuildHeaders, ConnectionDriver, FrameHeader, HeadersKind, ReadRequestStreamError,
    RequestStreamRole, SharedConnection,
    codeless::Codeless,
    error::FieldSectionDecompressionError,
    head::{self, DecodeHeadError, Decoded, ReceivedSection},
    message::{FieldSectionBytes, poll_decode_section},
    origins::{Reads as _, ReadsOf},
    protocol::{ContentField, StreamSide},
    quic::StreamId,
    request_reader::{
        content::{request_content, response_content},
        fault::{Breach, Fault},
        section::{SectionFault, without_source},
    },
    request_record::MethodClass,
    request_role::{Head as MessageHead, Message as _},
    shared::Operate as _,
    state::{PositionOf, RequestReceiveEnd},
};

/// The receiver family of the stream of a request on the connection `S`.
pub(super) type StreamFamily<S> = Codeless<
    <RequestReceiveEnd<<S as SharedConnection>::Composition> as Receiver>::Family,
    PositionOf<<S as SharedConnection>::Composition>,
>;

/// What the builder `B` made.
pub(super) type BuiltBy<B> = Result<<B as BuildHeaders>::Output, <B as BuildHeaders>::Error>;

/// What is done about the final response in the borrow of the connection in
/// which it is decoded.
pub(super) trait Settled<S: SharedConnection>:
    FnMut(&mut ConnectionDriver<S::Composition>, StatusCode, Option<ContentField>)
{
}
impl<S: SharedConnection, F> Settled<S> for F where
    F: FnMut(&mut ConnectionDriver<S::Composition>, StatusCode, Option<ContentField>)
{
}

/// Reads the section of `kind` that the component of the stream `id` is at:
/// the prefix, then, once the dynamic table has what the prefix asks for, the
/// rest.
pub(super) async fn read_section<A, S, R, B>(
    io: &mut A,
    id: StreamId,
    kind: HeadersKind,
    settled: &mut impl Settled<S>,
) -> Result<BuiltBy<B>, ReadErrorOf<S>>
where
    S: SharedConnection,
    R: RequestStreamRole,
    A: ReceiverAccess<Family = HttpReceiveSource<S, R>>,
    B: CollectHeaders<S>,
{
    let prefix = Value::<SectionPrefix, MetaOf<S>>::decode_from(&mut Payload { io: &mut *io, id })
        .await
        .map_err(|error| match without_source(error) {
            Ok(source) => Fault::Breach(Breach::Decompression(
                FieldSectionDecompressionError::new(DecodeHeadError::PrefixRead { source }),
            )),
            Err(source) => source.into(),
        });
    let prefix = match prefix {
        Ok(prefix) => prefix,
        Err(fault) => return with_stream(io, id, |http| Err(http.read_failed(fault))).await,
    };
    // The rest of the payload stays in the stream meanwhile, where flow
    // control holds the peer back.
    let mut waited = false;
    poll_stream(io, id, |http, cx| {
        http.poll_table(cx, prefix.value, &mut waited)
    })
    .await?;
    let mut payload = Payload { io: &mut *io, id };
    let bytes = match FieldSectionBytes::<ReadsOf<S::Choices>>::decode_from(&mut payload).await {
        Ok(bytes) => bytes,
        Err(source) => {
            return with_stream(io, id, |http| Err(http.read_failed(source.into()))).await;
        }
    };
    let mut prefix = Some(prefix);
    let mut bytes = Some(bytes);
    poll_stream(io, id, |http, cx| {
        // invariant: a section whose insertions arrived is decoded on the
        // first poll.
        let bytes = bytes.take().expect("the section is decoded once");
        http.decode::<B>(cx, kind, &mut prefix, bytes, settled)
    })
    .await
}

impl<S: SharedConnection, R: RequestStreamRole> HttpReceive<S, R> {
    /// Waits until the dynamic table has the insertions that `prefix` asks
    /// for, or the peer resets the stream, or the request is aborted, which
    /// wakes what waits for a reset.
    fn poll_table(
        &mut self,
        cx: &mut Context<'_>,
        prefix: SectionPrefix,
        waited: &mut bool,
    ) -> Poll<Result<(), ReadErrorOf<S>>> {
        self.abort_in_read();
        // A stream that is gone is not one that waits for the table.
        let Input::Frames { .. } = self.input else {
            return Poll::Ready(Err(self.read_failed(Fault::Failed)));
        };
        let id = self.id;
        let table = self
            .connection()
            .shared()
            .operate(|driver| driver.poll_section_ready(cx, id, prefix));
        let Input::Frames { frames, .. } = &mut self.input else {
            return Poll::Ready(Err(self.read_failed(Fault::Failed)));
        };
        // A section that waited is not decoded once the stream is reset, even
        // if the insertions arrived as well: the request is gone.
        if (*waited || table.is_pending())
            && let Poll::Ready(source) = frames.io_mut().poll_reset_received(cx)
        {
            return Poll::Ready(Err(self.read_failed(Fault::Stream(source))));
        }
        *waited = true;
        table.map(|ready| match ready {
            Ok(Ok(())) => Ok(()),
            Ok(Err(failure)) => Err(self.section_failed(failure.into())),
            Err(_) => Err(self.stream_failed(None)),
        })
    }

    fn section_failed(&mut self, fault: SectionFault<StreamErrorOf<S>>) -> ReadErrorOf<S> {
        match fault {
            SectionFault::Read(fault) => self.read_failed(fault),
            SectionFault::Malformed(source) => self.malformed(source),
            SectionFault::Ended => self.stream_failed(None),
        }
    }

    /// Decodes the section, builds what it holds and tells the connection of
    /// it, in one borrow of the connection, and moves the message on.
    fn decode<B: CollectHeaders<S>>(
        &mut self,
        cx: &mut Context<'_>,
        kind: HeadersKind,
        prefix: &mut Option<Value<SectionPrefix, MetaOf<S>>>,
        FieldSectionBytes { bytes, mut reads }: FieldSectionBytes<ReadsOf<S::Choices>>,
        settled: &mut impl Settled<S>,
    ) -> Poll<Result<BuiltBy<B>, ReadErrorOf<S>>> {
        let id = self.id;
        let shared = self.connection().shared().clone();
        let request = self.request.clone();
        let Input::Frames { frames, .. } = &mut self.input else {
            return Poll::Ready(Err(self.read_failed(Fault::Failed)));
        };
        let position = frames.io_mut().position().map(|end| {
            let start = end - bytes.len() as u64;
            reads.absolute(start);
            start
        });
        let frame = frames.frame_ref();
        let mut abort = None;
        let decoded = poll_decode_section(
            &shared,
            cx,
            id,
            |table, origins, advertised| {
                let encoded_insert_count = prefix
                    .as_ref()
                    .map(|prefix| prefix.value.encoded_insert_count().value());
                let received = ReceivedSection {
                    header: FrameHeader {
                        r#type: Value {
                            // invariant: HEADERS has type one and fits every width.
                            value: VarIntField::new(HeadersFrameType, frame.r#type().width())
                                .expect("HEADERS fits every width"),
                            metadata: *frame.type_metadata(),
                        },
                        length: Value {
                            value: frame.length(),
                            metadata: *frame.length_metadata(),
                        },
                    },
                    stream: id,
                    prefix,
                    position,
                    reads: reads.marks(),
                    lines: bytes.freeze(),
                };
                let Collected(section) = B::collect(Section {
                    received,
                    kind,
                    advertised,
                    table,
                    origins,
                });
                match (section?, encoded_insert_count) {
                    // The table had the insertions. That the prefix stands
                    // for more now means that the encoder evicted what this
                    // section, which is not acknowledged, may refer to.
                    (Decoded::Blocked { .. }, Some(encoded_insert_count)) => {
                        Err(DecodeHeadError::Prefix {
                            source: PrefixError::ImpossibleInsertCount {
                                encoded_insert_count,
                            },
                        })
                    }
                    (decoded, _) => Ok(decoded),
                }
            },
            |driver, section| match &section.message {
                head::Message::Request(facts) => {
                    request.note_request(facts);
                    driver.request_head_settled(id, facts);
                }
                &head::Message::Response { status, content }
                    if status.class() != StatusClass::Informational =>
                {
                    request.note_final_response();
                    abort =
                        driver.final_response(id, StreamSide::Receive, status, content, &request);
                    if abort.is_none() {
                        settled(driver, status, content);
                    }
                }
                head::Message::Response { .. } | head::Message::Trailers => {}
            },
        );
        let section = match core::task::ready!(decoded) {
            Ok(Ok(section)) => section,
            Ok(Err(failure)) => return Poll::Ready(Err(self.section_failed(failure.into()))),
            Err(_) => return Poll::Ready(Err(self.stream_failed(None))),
        };
        if let Input::Frames { at, .. } = &mut self.input {
            *at = At::Given;
        }
        match (self.message.head(), section.message) {
            (MessageHead::Request, head::Message::Request(facts)) => {
                self.stage = Stage::Content(request_content(facts.method(), section.length));
            }
            (MessageHead::Response(response), head::Message::Response { status, .. }) => {
                // An informational response is followed by another one.
                if status.class() != StatusClass::Informational {
                    let method = request.method().unwrap_or(MethodClass::Other);
                    self.stage = Stage::Content(response_content(method, status, section.length));
                    response.final_response = Some(status);
                }
            }
            (_, head::Message::Trailers) => self.stage = Stage::Trailers,
            // invariant: the section was checked to be of `kind`.
            _ => unreachable!("a checked section matches the incoming direction"),
        }
        if let Some(reason) = abort {
            self.stop(reason.code());
            return Poll::Ready(Err(ReadRequestStreamError::aborted(reason)));
        }
        Poll::Ready(Ok(section.result))
    }
}

/// The access that reads the payload of the HEADERS frame. It is private: the
/// bytes of a field section are not given to the application.
struct Payload<'a, A> {
    io: &'a mut A,
    /// The stream of the frame.
    id: StreamId,
}

struct SectionSource<S, R>(Marker<(S, R)>);

/// `None` for the component of another stream.
struct SectionView<'v, S: SharedConnection, R: RequestStreamRole>(
    Option<&'v mut HttpReceive<S, R>>,
);

impl<S: SharedConnection, R: RequestStreamRole> ReceiverFamily for SectionSource<S, R> {
    type ReceiverView<'v>
        = SectionView<'v, S, R>
    where
        Self: 'v;
}

struct ToPayload;

impl<F: HasHttpReceive> ViewProjection<Lent<F>> for ToPayload {
    type State = StreamId;
    type Family = SectionSource<F::Connection, F::Role>;

    fn project<'v>(
        view: ViewLoan<'v, F>,
        id: &'v mut StreamId,
    ) -> SectionView<'v, F::Connection, F::Role>
    where
        Lent<F>: 'v,
        Self::Family: 'v,
    {
        let http = view
            .project(|access| Pin::new(F::http(access.into_pin())))
            .get_mut();
        SectionView((http.id == *id).then_some(http))
    }
}

impl<F: HasHttpReceive, A: ReceiverAccess<Family = F>> ProvideAccess for Payload<'_, A> {
    type AccessFamily = SectionSource<F::Connection, F::Role>;
    type Lentness = A::Lentness;

    fn access_plan<'b>(
        &'b mut self,
    ) -> impl AccessPlan<'b, Family = Self::AccessFamily, Lentness = Self::Lentness> {
        project_access::<_, ToPayload>(&mut *self.io, &mut self.id)
    }
}

impl<S: SharedConnection, R: RequestStreamRole> Read for SectionSource<S, R> {
    type Error = PayloadError<StreamErrorOf<S>>;
    type Metadata = MetaOf<S>;

    fn poll_read<'v, D: BufMut + ?Sized>(
        view: Pin<&mut SectionView<'v, S, R>>,
        cx: &mut Context<'_>,
        destination: &mut D,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        let Some(http) = view.get_mut().0.as_deref_mut() else {
            return Poll::Ready(Err(PayloadError::Failed));
        };
        http.abort_in_read();
        let Input::Frames {
            frames,
            at: At::InSection,
        } = &mut http.input
        else {
            return Poll::Ready(Err(PayloadError::Failed));
        };
        let mut payload = frames.frame_ref().into_payload();
        <PayloadSource<StreamFamily<S>> as Read>::poll_read(
            pin!(Pin::new(&mut payload).view()),
            cx,
            destination,
        )
    }
}
