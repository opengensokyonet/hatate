//! Reading content: the payload of the DATA frame a component is at.
use core::{
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll},
};
use sakuya_var_int::VarInt;

use bytes::BufMut;
use hatate_wire::frame::{
    FrameType, RequestFrameType,
    payload::{FramePayload, PayloadError},
};
use nitori_call::{
    AccessPlan, Lent, ProvideAccess, Receiver, ReceiverAccess, ReceiverFamily, ViewLoan,
    ViewProjection, project_access,
};
use nitori_io::{AtEnd, ChunkResult, ExactLen, Min, Read, ReadChunk, ReadResult, Skip};

use super::{
    DataPayload, Marker,
    known_head::{Head, known_head},
    lend::HasHttpReceive,
    receive::{
        At, HttpReceive, HttpReceiveSource, Input, MetaOf, ReadErrorOf, Stage, StreamErrorOf,
        left_of_data,
    },
    section::StreamFamily,
};
use crate::{
    ReadRequestStreamError, RequestStreamRole, SharedConnection,
    protocol::streams::RequestType as _, state::RequestIo,
};

/// The family of the content of a message: the payload of the DATA frame the
/// component is at, which is the current segment of the data stream.
pub struct ContentSource<S, R>(Marker<(S, R)>);

/// The view of [`ContentSource`]: the component, which it does not show.
pub struct ContentView<'v, S: SharedConnection, R: RequestStreamRole> {
    pub(super) http: &'v mut HttpReceive<S, R>,
    /// A read of the next frame that runs is finished for a read of frames,
    /// which is to give the frame.
    pub(super) for_frames: bool,
}

impl<S: SharedConnection, R: RequestStreamRole> HttpReceive<S, R> {
    /// The view of the content, for a holder that keeps the progress of a move
    /// to the next DATA frame in a slot of its own. Not stable.
    #[doc(hidden)]
    pub const fn content_view(&mut self) -> ContentView<'_, S, R> {
        ContentView {
            http: self,
            for_frames: false,
        }
    }
}

impl<S: SharedConnection, R: RequestStreamRole> ReceiverFamily for ContentSource<S, R> {
    type ReceiverView<'v>
        = ContentView<'v, S, R>
    where
        Self: 'v;
}

impl<S: SharedConnection, R: RequestStreamRole> HasHttpReceive for ContentSource<S, R> {
    type Connection = S;
    type Role = R;

    fn http<'a, 'v>(view: Pin<&'a mut ContentView<'v, S, R>>) -> &'a mut HttpReceive<S, R>
    where
        Self: 'v,
    {
        view.get_mut().http
    }
}

struct ToContent;

impl<S: SharedConnection, R: RequestStreamRole> ViewProjection<Lent<HttpReceiveSource<S, R>>>
    for ToContent
{
    type State = [(); 0];
    type Family = ContentSource<S, R>;

    fn project<'v>(
        view: ViewLoan<'v, HttpReceiveSource<S, R>>,
        _: &'v mut [(); 0],
    ) -> ContentView<'v, S, R>
    where
        Lent<HttpReceiveSource<S, R>>: 'v,
        Self::Family: 'v,
    {
        let http = view.project(|access| Pin::new(HttpReceiveSource::http(access.into_pin())));
        ContentView {
            http: http.get_mut(),
            for_frames: false,
        }
    }
}

impl<S, R, A, M> ProvideAccess for DataPayload<A, M>
where
    S: SharedConnection,
    R: RequestStreamRole,
    A: ReceiverAccess<Family = HttpReceiveSource<S, R>>,
{
    type AccessFamily = ContentSource<S, R>;
    type Lentness = A::Lentness;

    fn access_plan<'a>(
        &'a mut self,
    ) -> impl AccessPlan<'a, Family = Self::AccessFamily, Lentness = Self::Lentness> {
        project_access::<_, ToContent>(&mut self.io, &mut [])
    }
}

/// The payload of the current frame, borrowed from the component.
type Current<'a, S> = FramePayload<
    &'a mut RequestIo<<S as SharedConnection>::Composition>,
    &'a mut nitori_codec::payload::PayloadLimit<VarInt>,
>;
type Payload<S> = nitori_codec::payload::PayloadSource<StreamFamily<S>, VarInt>;

impl<S: SharedConnection, R: RequestStreamRole> HttpReceive<S, R> {
    /// The payload of the DATA frame that was given, or `None` where there is
    /// no content to read: before it, after it, and at a frame that no read
    /// gave. A DATA frame that no read gave is the next segment.
    ///
    /// Fails once the request was aborted, unless the stream was read to its
    /// end before, or the connection has ended and no read told of the abort,
    /// and where a read was dropped inside a frame head or a field
    /// section, also in the head of the message, after which no content comes.
    fn content(&mut self) -> Result<Option<Current<'_, S>>, ReadErrorOf<S>> {
        match self.input {
            Input::Aborted(_) | Input::Failed => return Err(self.no_stream()),
            Input::Ended => return Ok(None),
            Input::Unread(_) | Input::Frames { .. } => {}
        }
        if let Some(reason) = self.aborted() {
            return Err(ReadRequestStreamError::aborted(reason));
        }
        let in_head = self.stage == Stage::Head;
        if self.stage == Stage::Trailers || (in_head && !self.is_cut()) {
            return Ok(None);
        }
        let in_section = matches!(
            self.input,
            Input::Frames {
                at: At::InSection,
                ..
            }
        );
        if in_head || in_section {
            return Err(self.interrupted());
        }
        let Input::Frames {
            frames,
            at: At::Given,
        } = &mut self.input
        else {
            return Ok(None);
        };
        let frame = frames.frame_ref();
        Ok(matches!(known_head(&frame), Some(Head::Data { .. })).then(|| frame.into_payload()))
    }

    /// How many octets are left unread of the DATA frame that was given, or 0
    /// where there is no content to read. It does not touch the stream, and
    /// losing the stream inside the frame does not change it.
    fn content_left(&mut self) -> Result<u64, ReadErrorOf<S>> {
        let left = match &self.input {
            Input::Frames { frames, at } => left_of_data::<S::Composition>(frames, *at),
            Input::Aborted(_) | Input::Failed => self.left,
            Input::Unread(_) | Input::Ended => None,
        };
        match left {
            Some(left) => Ok(left),
            None => Ok(self
                .content()?
                .map_or(0, |payload| payload.remaining().get())),
        }
    }

    /// Whether the content goes on: in a later frame, if the current one is
    /// read to its end or is one that is being skipped, or in the current one,
    /// if it is a DATA frame that no read gave.
    pub(super) fn data_frame_due(&self) -> bool {
        let Stage::Content(_) = self.stage else {
            return false;
        };
        let Input::Frames { frames, at } = &self.input else {
            return false;
        };
        match (at, frames.frame_type()) {
            (At::Given, FrameType::Known(_)) => frames.payload_remaining() == 0,
            (At::Given, FrameType::Reserved(_) | FrameType::Unknown(_)) => true,
            (At::NotGiven, FrameType::Known(known)) => known.into_http() == RequestFrameType::Data,
            (At::NotGiven, _) | (At::InSection, _) => false,
        }
    }

    /// Gives the DATA frame the stream is at, if no read gave it: whether it
    /// did.
    pub(super) fn give_data(&mut self) -> Result<bool, ReadErrorOf<S>> {
        let Input::Frames {
            frames,
            at: At::NotGiven,
        } = &mut self.input
        else {
            return Ok(false);
        };
        match known_head(&frames.frame_ref()) {
            Some(Head::Data { length }) => self.data(length).map(|()| true),
            _ => Ok(false),
        }
    }
}

/// Polls the payload of the current DATA frame, or gives `end` without one.
fn poll_content<S, R, T>(
    view: Pin<&mut ContentView<'_, S, R>>,
    end: T,
    poll: impl FnOnce(&mut Current<'_, S>) -> Poll<Result<T, PayloadError<StreamErrorOf<S>, VarInt>>>,
) -> Poll<Result<T, ReadErrorOf<S>>>
where
    S: SharedConnection,
    R: RequestStreamRole,
{
    let http = &mut *view.get_mut().http;
    let polled = match http.content()? {
        Some(mut payload) => poll(&mut payload),
        None => return Poll::Ready(Ok(end)),
    };
    polled.map_err(|source| http.read_failed(source.into()))
}

impl<S: SharedConnection, R: RequestStreamRole> Read for ContentSource<S, R> {
    type Error = ReadErrorOf<S>;
    type Metadata = MetaOf<S>;

    fn poll_read<'v, D: BufMut + ?Sized>(
        view: Pin<&mut ContentView<'v, S, R>>,
        cx: &mut Context<'_>,
        destination: &mut D,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        poll_content(view, None, |payload| {
            <Payload<S> as Read>::poll_read(pin!(Pin::new(payload).view()), cx, destination)
        })
    }
}

impl<S: SharedConnection, R: RequestStreamRole> ReadChunk for ContentSource<S, R> {
    type Chunk = <StreamFamily<S> as ReadChunk>::Chunk;

    fn poll_read_chunk<'v>(
        view: Pin<&mut ContentView<'v, S, R>>,
        cx: &mut Context<'_>,
        maximum: NonZeroUsize,
    ) -> Poll<ChunkResult<Self>>
    where
        Self: 'v,
    {
        poll_content(view, None, |payload| {
            <Payload<S> as ReadChunk>::poll_read_chunk(pin!(Pin::new(payload).view()), cx, maximum)
        })
    }
}

impl<S: SharedConnection, R: RequestStreamRole> Skip for ContentSource<S, R> {
    type Count = <Payload<S> as Skip>::Count;

    fn poll_skip<'v, N>(
        view: Pin<&mut ContentView<'v, S, R>>,
        cx: &mut Context<'_>,
        maximum: N,
    ) -> Poll<Result<Option<Self::Count>, ReadErrorOf<S>>>
    where
        Self: 'v,
        N: Min<Self::Count, Output = Self::Count> + Clone,
    {
        poll_content(view, None, |payload| {
            <Payload<S> as Skip>::poll_skip(pin!(Pin::new(payload).view()), cx, maximum)
        })
    }
}

impl<S: SharedConnection, R: RequestStreamRole> AtEnd for ContentSource<S, R> {
    type RemainderError = ReadErrorOf<S>;

    fn poll_at_end<'v>(
        view: Pin<&mut ContentView<'v, S, R>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<bool, ReadErrorOf<S>>>
    where
        Self: 'v,
    {
        let payload = view.get_mut().http.content()?;
        Poll::Ready(Ok(
            payload.is_none_or(|payload| payload.remaining().get() == 0)
        ))
    }
}

impl<S: SharedConnection, R: RequestStreamRole> ExactLen for ContentSource<S, R> {
    type Length = u64;

    fn poll_remaining_len<'v>(
        view: Pin<&mut ContentView<'v, S, R>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<u64, ReadErrorOf<S>>>
    where
        Self: 'v,
    {
        Poll::Ready(view.get_mut().http.content_left())
    }
}
