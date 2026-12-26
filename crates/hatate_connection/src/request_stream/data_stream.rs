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
    CollectHeaders, FrameOf, RequestStreamReader,
    content::{ContentSource, ContentView},
    known_head::Head,
    lend::{Frames, with_stream},
    receive::{ConnectionOf, HttpReceive, HttpReceiveEnd, ReadErrorOf, RoleOf},
};
use crate::{
    ReadRequestStreamError, RequestStreamRole, SharedConnection,
    protocol::request_ends::Released,
    quic::{StreamId, StreamIdentity},
};

pin_project_lite::pin_project! {
    /// A reader whose content is read as one stream of bytes, as well as
    /// frame by frame.
    ///
    /// Pinned, it is a receiver of the bytes of the DATA frames, up to the
    /// trailers or the end of the message. Between two frames it reads the
    /// head of the next one, and that read is held here: a read of bytes that
    /// is dropped meanwhile loses nothing, and the next one goes on.
    ///
    /// Before the head of the message was read and after the trailers there are
    /// no bytes, and a read of them is at the end at once. If the request was
    /// aborted, the read fails instead, unless the connection ended before any
    /// read told of the abort. Once a read of the head was dropped inside it, a
    /// read of bytes fails with [`ReadRequestStreamError::Interrupted`].
    ///
    /// [`frames`](Self::frames) and [`next_frame`](Self::next_frame) first
    /// finish such a read. The frame it finds was not given yet, DATA
    /// included, and is the next one they give. If no frame is read then, a
    /// read of bytes goes on with that DATA frame. A DATA frame that the
    /// stream of bytes is inside was given to it, and what is left of it is
    /// skipped by a read of frames. If such a read is dropped while it skips,
    /// the stream of bytes goes on after what was skipped, without a sign of
    /// the gap.
    pub struct DataStreamReader<E: HttpReceiveEnd> {
        reader: RequestStreamReader<E>,
        #[pin]
        slot: CallSlot<ContentSource<ConnectionOf<E>, RoleOf<E>>, NextDataFrame>,
    }
}

impl<E: HttpReceiveEnd> DataStreamReader<E> {
    /// Reads through `reader`.
    pub const fn new(reader: RequestStreamReader<E>) -> Self {
        Self {
            reader,
            slot: CallSlot::new(),
        }
    }

    /// The reader of the frames, to look at. [`frames`](Self::frames) lends it
    /// to be used, once a read of the next frame that runs is finished, which
    /// may wait for the peer. A copy of the datagram component is therefore best
    /// taken before the reader is put in here.
    pub const fn get_ref(&self) -> &RequestStreamReader<E> {
        &self.reader
    }

    /// The identifier of the stream.
    pub fn id(&self) -> StreamId
    where
        E: StreamIdentity,
    {
        self.reader.id()
    }

    /// The reader of the frames, once a read of the next frame that runs is
    /// finished.
    ///
    /// # Errors
    ///
    /// That read failed.
    pub async fn frames(
        self: Pin<&mut Self>,
    ) -> Result<&mut RequestStreamReader<E>, ReadErrorOf<ConnectionOf<E>>> {
        let mut this = self.project();
        let running = poll_fn(|cx| {
            let mut view = ContentView {
                http: this.reader.view().http,
                for_frames: true,
            };
            this.slot
                .as_mut()
                .poll_with(Pin::new(&mut view), cx, |_| None)
        })
        .await;
        running.unwrap_or(Ok(()))?;
        Ok(this.reader)
    }

    /// The next frame, as [`RequestStreamReader::next_frame`] decodes it from
    /// [`frames`](Self::frames).
    ///
    /// # Errors
    ///
    /// A read of the frame failed, or the one that ran before it.
    pub async fn next_frame<B: CollectHeaders<ConnectionOf<E>>>(
        self: Pin<&mut Self>,
    ) -> Result<Option<FrameOf<B, &mut RequestStreamReader<E>>>, ReadErrorOf<ConnectionOf<E>>> {
        self.frames().await?.next_frame::<B>().await
    }

    /// The reader of the frames at once, after dropping a read of the next
    /// frame that runs. If that read was inside the head of the frame, later
    /// reads fail with [`ReadRequestStreamError::Interrupted`]. For a holder
    /// that lends the reader as an access of its own. Not stable.
    #[doc(hidden)]
    pub fn abandon_next_frame(self: Pin<&mut Self>) -> &mut RequestStreamReader<E> {
        let mut this = self.project();
        this.slot.set(CallSlot::new());
        this.reader
    }

    /// The component, to ask what is known of the message.
    pub fn http(self: Pin<&mut Self>) -> &HttpReceive<ConnectionOf<E>, RoleOf<E>> {
        self.project().reader.http()
    }

    /// Stops the peer as [`RequestStreamReader::stop_sending`] does, after
    /// dropping a read of the next frame that runs.
    pub fn stop_sending(self: Pin<&mut Self>, code: ErrorCode) {
        self.abandon_next_frame().stop_sending(code);
    }

    /// Hands the stream out as [`RequestStreamReader::into_stream`] does,
    /// after dropping a read of the next frame that runs: `None` if that read
    /// was inside the head of the frame. Later reads fail with
    /// [`ReadRequestStreamError::Failed`].
    pub fn take_stream(self: Pin<&mut Self>) -> Option<Released<ConnectionOf<E>>> {
        self.abandon_next_frame().view().http.take_stream()
    }
}

impl<E: HttpReceiveEnd> Receiver for DataStreamReader<E> {
    type Family = Joined<ContentSource<ConnectionOf<E>, RoleOf<E>>>;

    fn view<'v>(self: Pin<&'v mut Self>) -> <Self::Family as ReceiverFamily>::ReceiverView<'v>
    where
        Self::Family: 'v,
    {
        let this = self.project();
        SegmentJoin::borrowing(
            ContentView {
                http: this.reader.view().http,
                for_frames: false,
            },
            this.slot,
        )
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
            if with_stream(&mut io, id, HttpReceive::give_data).await? {
                return Ok(());
            }
            let advanced = next_known_frame_lent(&mut Frames { io: &mut io, id }).await;
            let mut advanced = Some(advanced);
            poll_fn(|cx| {
                io.poll_access(cx, |access, _| {
                    let ContentView { http, for_frames } = access.into_pin().get_mut();
                    // invariant: the access that takes it is ready.
                    let advanced = advanced.take().expect("the frame is recorded once");
                    Poll::Ready(if http.id == id {
                        http.after_data_frame(advanced, *for_frames)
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

impl<S: SharedConnection, R: RequestStreamRole> HttpReceive<S, R> {
    /// The stream moved to its next known frame. DATA goes on with the
    /// content, unless the read is finished `for_frames`; any other frame is
    /// left for a read of frames to give, once it is known to be in order.
    fn after_data_frame(
        &mut self,
        advanced: super::receive::Advanced<S>,
        for_frames: bool,
    ) -> Result<(), ReadErrorOf<S>> {
        match self.after_advance(advanced)? {
            Some(Head::Data { length }) if !for_frames => self.data(length),
            Some(Head::Headers) => self.headers_kind().map(drop),
            Some(Head::PushPromise) => Err(self.push_promise()),
            Some(Head::Data { .. }) | None => Ok(()),
        }
    }
}
