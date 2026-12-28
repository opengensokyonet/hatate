//! The content of a message as one stream of bytes: the payloads of its DATA
//! frames, one after the other.
use core::{future::poll_fn, pin::Pin, task::Poll};

use hatate_wire::{error_code::ErrorCode, stream::next_known_frame_lent};
use nitori_call::{
    CallSlot, Emitter, Operation, Receiver, ReceiverAccess as _, ReceiverFamily, ReceiverSlot,
    Segmented, Start,
};
use nitori_io::adapters::{Joined, SegmentJoin};

use super::{
    content::{ContentSource, ContentView},
    known_head::Head,
    lend::{Frames, with_stream},
    receive::{DataUse, HttpReceive, Input, ReadErrorOf, ReceiveState, Stage, left_of_data},
};
use crate::{ReadRequestStreamError, RequestStreamRole, SharedConnection, quic::StreamId};

/// The connection and role determine the type of the inline advancement slot.
#[doc(hidden)]
pub trait DataReader {
    type Connection: SharedConnection;
    type Role: RequestStreamRole;
    fn reader(&self) -> &HttpReceive<Self::Connection, Self::Role>;
    fn reader_mut(&mut self) -> &mut HttpReceive<Self::Connection, Self::Role>;
}
impl<S: SharedConnection, R: RequestStreamRole> DataReader for HttpReceive<S, R> {
    type Connection = S;
    type Role = R;
    fn reader(&self) -> &Self {
        self
    }
    fn reader_mut(&mut self) -> &mut Self {
        self
    }
}
impl<S: SharedConnection, R: RequestStreamRole> DataReader for &mut HttpReceive<S, R> {
    type Connection = S;
    type Role = R;
    fn reader(&self) -> &HttpReceive<S, R> {
        self
    }
    fn reader_mut(&mut self) -> &mut HttpReceive<S, R> {
        self
    }
}
pin_project_lite::pin_project! {
    /// Joins DATA payloads up to trailers or FIN. Pin it before reading.
    /// Canceling a byte read preserves the pending advance in the slot.
    pub struct DataStreamReader<A: DataReader> {
        #[pin]
        slot: CallSlot<ContentSource<A::Connection, A::Role>, NextDataFrame>,
        reader: A,
    }
}

impl<A: DataReader> core::fmt::Debug for DataStreamReader<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DataStreamReader")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

impl<A: DataReader> DataStreamReader<A> {
    fn new(reader: A) -> Self {
        Self {
            reader,
            slot: CallSlot::new(),
        }
    }
    /// The component for read-only queries.
    pub fn get_ref(&self) -> &HttpReceive<A::Connection, A::Role> {
        self.reader.reader()
    }
    /// The request stream identifier.
    pub fn id(&self) -> StreamId {
        self.get_ref().id()
    }
}
impl<S: SharedConnection, R: RequestStreamRole> DataStreamReader<HttpReceive<S, R>> {
    /// Cancels advancement and stops the peer. Further reads fail.
    pub fn stop_sending(self: Pin<&mut Self>, code: ErrorCode) {
        let mut this = self.project();
        this.slot.set(CallSlot::new());
        this.reader.stop_in_place(code);
    }
}
impl<A: DataReader> Receiver for DataStreamReader<A> {
    type Family = Joined<ContentSource<A::Connection, A::Role>>;
    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        let this = self.project();
        SegmentJoin::borrowing(this.reader.reader_mut().content_view(), this.slot)
    }
}

/// Failed conversion, with the original component for further frame reads.
#[derive(Debug, snafu::Snafu)]
#[snafu(display("cannot start a data stream"))]
pub struct IntoDataStreamError<A, E> {
    /// The receiving component.
    pub reader: A,
    /// The rejection reason.
    pub source: E,
}

impl<S: SharedConnection, R: RequestStreamRole> HttpReceive<S, R> {
    fn start_data(&mut self) -> Result<(), ReadErrorOf<S>> {
        let state = &mut self.0.0;
        if state.is_cut() || matches!(state.data_use, DataUse::Incomplete) {
            return Err(ReadRequestStreamError::Interrupted);
        }
        if let DataUse::Skipping(before) = state.data_use
            && state.remaining_data() != Some(before)
        {
            return Err(ReadRequestStreamError::Interrupted);
        }
        match state.input {
            Input::Failed | Input::Aborted(_) => return Err(state.no_stream()),
            _ => {}
        }
        if state.stage == Stage::Head {
            return Err(ReadRequestStreamError::HeadPending);
        }
        state.data_use = DataUse::Stream;
        Ok(())
    }
    /// Borrows the body. Drop the reader before reading trailers.
    pub fn data_stream(&mut self) -> Result<DataStreamReader<&mut Self>, ReadErrorOf<S>> {
        self.start_data()?;
        Ok(DataStreamReader::new(self))
    }
    /// Takes the body, returning this component on failure.
    #[expect(
        clippy::result_large_err,
        reason = "the caller recovers the original inline reader"
    )]
    pub fn into_data_stream(
        mut self,
    ) -> Result<DataStreamReader<Self>, IntoDataStreamError<Self, ReadErrorOf<S>>> {
        match self.start_data() {
            Ok(()) => Ok(DataStreamReader::new(self)),
            Err(source) => Err(IntoDataStreamError {
                reader: self,
                source,
            }),
        }
    }
}

impl<S: SharedConnection, R: RequestStreamRole> ReceiveState<S, R> {
    pub(super) fn remaining_data(&self) -> Option<u64> {
        match &self.input {
            Input::Frames { frames, at } => left_of_data::<S::Composition>(frames, *at),
            _ => None,
        }
    }
}

/// Moves the content of the stream `id` into its next DATA frame, which is the
/// one it is at if no read gave that. Its progress is in the slot that runs it.
#[derive(Debug)]
pub struct NextDataFrame {
    id: StreamId,
}

impl<S: SharedConnection, R: RequestStreamRole> Segmented for ContentSource<S, R> {
    type NextSegment = NextDataFrame;
    type NextSegmentError = ReadErrorOf<S>;

    fn next_segment<'v>(view: Pin<&ContentView<'v, S, R>>) -> Option<NextDataFrame>
    where
        Self: 'v,
    {
        let http = &*view.get_ref().http;
        http.data_frame_due()
            .then_some(NextDataFrame { id: http.id })
    }
}

impl<S: SharedConnection, R: RequestStreamRole> Operation<ContentSource<S, R>> for NextDataFrame {
    type Output = Result<(), ReadErrorOf<S>>;
    type Yield = !;
}

impl<'s, S: SharedConnection, R: RequestStreamRole> Start<'s, ReceiverSlot<'s, ContentSource<S, R>>>
    for NextDataFrame
{
    type Fut = impl Future<Output = Result<(), ReadErrorOf<S>>>;

    fn start(self, mut io: ReceiverSlot<'s, ContentSource<S, R>>, _: Emitter<'s, !>) -> Self::Fut {
        async move {
            let id = self.id;
            if with_stream(&mut io, id, ReceiveState::give_data).await? {
                return Ok(());
            }
            let advanced = next_known_frame_lent(&mut Frames { io: &mut io, id }).await;
            let mut advanced = Some(advanced);
            poll_fn(|cx| {
                io.poll_access(cx, |access, _| {
                    let ContentView { http } = access.into_pin().get_mut();
                    // invariant: the access that takes it is ready.
                    let advanced = advanced.take().expect("the frame is recorded once");
                    Poll::Ready(if http.id == id {
                        http.after_data_frame(advanced)
                    } else {
                        // That one is left as it is.
                        Err(ReadRequestStreamError::Interrupted)
                    })
                })
            })
            .await
        }
    }
}

impl<S: SharedConnection, R: RequestStreamRole> ReceiveState<S, R> {
    /// Continue the body on DATA. Validate trailers here and leave them
    /// for the next frame read.
    fn after_data_frame(
        &mut self,
        advanced: super::receive::Advanced<S>,
    ) -> Result<(), ReadErrorOf<S>> {
        match self.after_advance(advanced)? {
            Some(Head::Data { length }) => self.data(length),
            Some(Head::Headers) => self.headers_kind().map(drop),
            Some(Head::PushPromise) => Err(self.push_promise()),
            None => Ok(()),
        }
    }
}
