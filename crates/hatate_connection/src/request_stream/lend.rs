//! Reaching the receiving component through the views of an access, and
//! lending its frame stream to the reads of `hatate_wire`.
use core::{
    future::poll_fn,
    pin::Pin,
    task::{Context, Poll},
};
use nitori_codec::Poisonable;

use hatate_wire::stream::{LendFrameStream, kind::RequestStreamKind};
use nitori_call::{
    AccessPlan, Lent, ProvideAccess, ReceiverAccess, ReceiverFamily, ViewLoan, ViewProjection,
    project_access,
};

use super::{
    Marker,
    receive::{HttpReceiveSource, HttpReceiveView, Input, MetaOf, ReadErrorOf, ReceiveState},
};
use crate::{
    ReadRequestStreamError, RequestStreamRole, SharedConnection,
    protocol::streams::Wires,
    quic::StreamId,
    state::{RequestFrames, RequestIo},
};

/// A family of this module whose views hold an [`ReceiveState`].
pub(super) trait HasHttpReceive: ReceiverFamily {
    type Connection: SharedConnection;
    type Role: RequestStreamRole;

    fn http<'a, 'v>(
        view: Pin<&'a mut Self::ReceiverView<'v>>,
    ) -> &'a mut ReceiveState<Self::Connection, Self::Role>
    where
        Self: 'v;
}

impl<S: SharedConnection, R: RequestStreamRole> HasHttpReceive for HttpReceiveSource<S, R> {
    type Connection = S;
    type Role = R;

    fn http<'a, 'v>(view: Pin<&'a mut HttpReceiveView<'v, S, R>>) -> &'a mut ReceiveState<S, R>
    where
        Self: 'v,
    {
        view.get_mut().http
    }
}

/// Runs `body` on the component that the next view of `io` lends.
pub(super) async fn with_http<A, F, T>(
    io: &mut A,
    body: impl FnOnce(&mut ReceiveState<F::Connection, F::Role>) -> T,
) -> T
where
    A: ReceiverAccess<Family = F>,
    F: HasHttpReceive,
{
    let mut body = Some(body);
    poll_fn(|cx| {
        io.poll_access(cx, |access, _| {
            // invariant: the access that runs the body is ready.
            let body = body.take().expect("the body runs once");
            Poll::Ready(body(F::http(access.into_pin())))
        })
    })
    .await
}

/// Polls `body` on the component of the stream `id`, which each view of `io`
/// lends. One that lends the component of another stream interrupts it, and
/// leaves that component as it is.
pub(super) async fn poll_stream<A, F, T>(
    io: &mut A,
    id: StreamId,
    mut body: impl FnMut(
        &mut ReceiveState<F::Connection, F::Role>,
        &mut Context<'_>,
    ) -> Poll<Result<T, ReadErrorOf<F::Connection>>>,
) -> Result<T, ReadErrorOf<F::Connection>>
where
    A: ReceiverAccess<Family = F>,
    F: HasHttpReceive,
{
    poll_fn(|cx| {
        io.poll_access(cx, |access, cx| {
            let http = F::http(access.into_pin());
            if http.id == id {
                body(http, cx)
            } else {
                Poll::Ready(Err(ReadRequestStreamError::Interrupted))
            }
        })
    })
    .await
}

/// Runs `body` once in the same way.
pub(super) async fn with_stream<A, F, T>(
    io: &mut A,
    id: StreamId,
    body: impl FnOnce(
        &mut ReceiveState<F::Connection, F::Role>,
    ) -> Result<T, ReadErrorOf<F::Connection>>,
) -> Result<T, ReadErrorOf<F::Connection>>
where
    A: ReceiverAccess<Family = F>,
    F: HasHttpReceive,
{
    let mut body = Some(body);
    // invariant: the poll that runs the body is ready.
    poll_stream(io, id, |http, _| {
        Poll::Ready(body.take().expect("the body runs once")(http))
    })
    .await
}

/// Lends the frame stream of the component of the stream `id` to a read of
/// `hatate_wire`. It is private: the frame stream holds the QUIC stream.
pub(super) struct Frames<'a, A> {
    pub(super) io: &'a mut A,
    pub(super) id: StreamId,
}

pub(super) struct FramesSource<S, R>(Marker<(S, R)>);

/// `None` for the component of another stream.
pub(super) struct FramesView<'v, S: SharedConnection, R: RequestStreamRole>(
    Option<&'v mut ReceiveState<S, R>>,
);

impl<S: SharedConnection, R: RequestStreamRole> ReceiverFamily for FramesSource<S, R> {
    type ReceiverView<'v>
        = FramesView<'v, S, R>
    where
        Self: 'v;
}

struct ToFrames;

impl<F: HasHttpReceive> ViewProjection<Lent<F>> for ToFrames {
    type State = StreamId;
    type Family = FramesSource<F::Connection, F::Role>;

    fn project<'v>(
        view: ViewLoan<'v, F>,
        id: &'v mut StreamId,
    ) -> FramesView<'v, F::Connection, F::Role>
    where
        Lent<F>: 'v,
        Self::Family: 'v,
    {
        let http = view
            .project(|access| Pin::new(F::http(access.into_pin())))
            .get_mut();
        if http.id != *id {
            return FramesView(None);
        }
        http.abort_in_read();
        FramesView(Some(http))
    }
}

impl<F: HasHttpReceive, A: ReceiverAccess<Family = F>> ProvideAccess for Frames<'_, A> {
    type AccessFamily = FramesSource<F::Connection, F::Role>;
    type Lentness = A::Lentness;

    fn access_plan<'b>(
        &'b mut self,
    ) -> impl AccessPlan<'b, Family = Self::AccessFamily, Lentness = Self::Lentness> {
        project_access::<_, ToFrames>(&mut *self.io, &mut self.id)
    }
}

/// A view looks for an abort of the request, which wakes a read that waits, as
/// it is made, and lends nothing after one. What it lends stays there for the
/// whole call on the view: an abort amid the call fails the stream itself.
impl<S: SharedConnection, R: RequestStreamRole> LendFrameStream for FramesSource<S, R> {
    type Parts = Wires<S::Composition>;
    type Kind = RequestStreamKind;
    type Io = RequestIo<S::Composition>;
    type Metadata = MetaOf<S>;

    fn frame_stream<'a, 'v>(
        view: Pin<&'a mut FramesView<'v, S, R>>,
    ) -> Option<&'a mut RequestFrames<S::Composition>>
    where
        Self: 'v,
    {
        let http = view.get_mut().0.as_deref_mut()?;
        match &mut http.input {
            Input::Frames { frames, .. } => Some(frames),
            _ => None,
        }
    }

    fn unread_stream<'a, 'v>(
        view: Pin<&'a mut FramesView<'v, S, R>>,
    ) -> Option<&'a mut Poisonable<RequestIo<S::Composition>>>
    where
        Self: 'v,
    {
        let http = view.get_mut().0.as_deref_mut()?;
        match &mut http.input {
            Input::Unread(io) => Some(io),
            _ => None,
        }
    }
}
