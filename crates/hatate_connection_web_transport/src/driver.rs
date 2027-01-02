//! The driver part of WebTransport: what it keeps on the connection node
//! ([`WebTransportSessions`]), and what it is told of the request streams.
//! Not stable.

use core::marker::PhantomData;

use hatate_connection::{
    ConnectionChoices, ConnectionComposition, LayerOf, StreamShareOf,
    driver_declarations::{
        Closing, Connection, ConnectionStart, Incoming, NotRequest, StreamReady, Wakes,
    },
    error::ConnectionError,
    protocol::{
        ContentField, FindPartKept, PartKeeps, RequestAbort, RequestAbortHandle, StreamSide,
        TrackRequestStreams, stream_ends::PartStreamEnds,
    },
    quic::{StreamId, WtLayer},
};
use hatate_connection_datagram::ProtocolNeeds;
use iku_semantics::status::StatusCode;
use nitori_driver::{
    call::RootOf,
    component::{ArgsOf, Build, Component, Part, PartList},
    driver::Lend,
    export_needs,
    id::Numbered,
    need::{Mut, Pos, Ref, View},
    nitori_hetero::{List, list_pat},
    part,
};

use crate::{
    SessionState,
    connection::{SessionNeeds, SessionsOf},
    sessions::{WebTransportSessions, WebTransportSessionsRemains, state_for_final_response},
    streams::given_up::GivenUp,
};

#[derive(Numbered)]
/// Identity of the WebTransport driver part.
pub struct WebTransportDriverPartTag;

/// The driver part of WebTransport: sessions on the
/// connection node.
pub struct WebTransportDriverPart<T>(PhantomData<fn() -> T>);

impl<T> Numbered for WebTransportDriverPart<T> {
    type Number = <WebTransportDriverPartTag as Numbered>::Number;
}

part! {
    pub impl<T: ConnectionComposition, L> Part<L> for WebTransportDriverPart<T> where LayerOf<T::Choices>: WtLayer<StreamShareOf<T::Choices>> {
        type Args = crate::Config;
        components [Connection<T>: [WebTransportSessions<LayerOf<T::Choices>, StreamShareOf<T::Choices>>]];
        calls [Connection<T>: [DriveStreams<T>]];
        reactions [Connection<T>: [StreamReady<T> => WhenReady<T>, NotRequest => RetireRequest<T>]];
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>> Build<WebTransportDriverPart<T>, L, Connection<T>>
    for WebTransportSessions<LayerOf<T::Choices>, StreamShareOf<T::Choices>>
where
    LayerOf<T::Choices>: WtLayer<StreamShareOf<T::Choices>>,
{
    fn build<P: Pos>(
        start: &mut ConnectionStart<T>,
        early: &crate::Config,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        let mut s = Self::new(start.layer_clone(), early.early, || start.wakes());
        s.streams.local = crate::flow::Limits::settings(&early.settings);
        s
    }
}

#[export_needs(export)]
impl<T: ConnectionComposition, L: PartList<L>>
    Component<WebTransportDriverPart<T>, L, Connection<T>>
    for WebTransportSessions<LayerOf<T::Choices>, StreamShareOf<T::Choices>>
where
    LayerOf<T::Choices>: WtLayer<StreamShareOf<T::Choices>>,
{
}

hatate_connection::__composition! {
    @capability
    #[diagnostic::on_unimplemented(
        message = "connection `{Self}` cannot lend WebTransport sessions"
    )]
    trait LendsWebTransportSessions: ConnectionComposition<
        Choices: ConnectionChoices<Layer: WtLayer<StreamShareOf<<Self as ConnectionComposition>::Choices>>>,
        Driver: Lend<RootOf<Self::Driver>, SessionNeeds<Self>>,
    >
}

hatate_connection::__composition! {
    @capability
    #[diagnostic::on_unimplemented(
        message = "connection `{Self}` cannot lend WebTransport sessions and HTTP datagrams together"
    )]
    trait LendsSessionAndDatagrams: ConnectionComposition<
        Choices: ConnectionChoices<Layer: WtLayer<StreamShareOf<<Self as ConnectionComposition>::Choices>>>,
        Driver: Lend<RootOf<Self::Driver>, SessionNeeds<Self>>
            + Lend<RootOf<Self::Driver>, ProtocolNeeds<Self, SessionsOf<Self>>>
            + Lend<RootOf<Self::Driver>, hatate_connection_datagram::DatagramNeeds<Self>>,
    >
}

/// The connection forgets the request once neither end is held.
impl<T: LendsSessionAndDatagrams> TrackRequestStreams<T> for crate::Part
where
    T::Protocol: FindPartKept<T, crate::Part> + FindPartKept<T, hatate_connection_datagram::Part>,
    crate::Part: PartKeeps<T, Kept = WebTransportSessionsRemains>,
{
    const TRACKS: bool = true;
    type Later = GivenUp<LayerOf<T::Choices>, StreamShareOf<T::Choices>>;

    fn delivered(
        driver: &mut hatate_connection::ConnectionOp<'_, T>,
        stream: StreamId,
        _: RequestAbortHandle,
    ) {
        driver.lend_checked::<SessionNeeds<T>, _>(
            nitori_driver::driver::AuthorizedProof::new(crate::WebTransportAuthority::grant()),
            |sessions| sessions.streams.delivered(stream),
        );
    }

    /// A client has the whole head of the response here, which settles the
    /// session. A server took the status: a refusal settles it at once, and an
    /// acceptance once the head is written.
    fn final_response(
        driver: &mut hatate_connection::ConnectionOp<'_, T>,
        stream: StreamId,
        side: StreamSide,
        status: StatusCode,
        content_field: Option<ContentField>,
    ) {
        let accepts = state_for_final_response(status) == SessionState::Established;
        let unwritten = accepts && side == StreamSide::Send;
        // A response that enables the Capsule Protocol has no content field
        // ([RFC 9297 §3.2]): the session is not established by it.
        //
        // [RFC 9297 §3.2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-3.2
        let forbidden = accepts && content_field.is_some();
        let live = driver.lend_checked::<ProtocolNeeds<T, SessionsOf<T>>, _>(
            hatate_connection_datagram::protocol_proof::<T, SessionsOf<T>>(
                crate::WebTransportAuthority::grant(),
            ),
            |list_pat![sessions, datagrams, _peer, _local]| {
                if !sessions.keeps(stream) {
                    sessions.unclaimed_response(stream);
                    return;
                }
                if unwritten {
                    return;
                }
                let mut datagrams = datagrams.request(stream);
                if forbidden {
                    sessions.terminated(stream);
                    datagrams.close_datagrams_for_protocol(true);
                } else if sessions.final_response(stream, status) {
                    datagrams.close_datagrams_for_protocol(true);
                } else {
                    datagrams.wake_receivers();
                }
            },
        );
        if live.is_none() && !unwritten {
            driver.with_part_kept_mut::<crate::Part, _>(|remains| {
                if forbidden {
                    remains.terminated(stream);
                } else {
                    remains.final_response(stream, status);
                }
            });
        }
    }

    /// A session that is not established by then never is: nobody can receive
    /// what came for it early. The application still ends it.
    fn side_closed(
        driver: &mut hatate_connection::ConnectionOp<'_, T>,
        stream: StreamId,
        side: StreamSide,
    ) {
        driver.lend_checked::<ProtocolNeeds<T, SessionsOf<T>>, _>(
            hatate_connection_datagram::protocol_proof::<T, SessionsOf<T>>(
                crate::WebTransportAuthority::grant(),
            ),
            |list_pat![sessions, datagrams, _peer, _local]| {
                if sessions.side_closed(stream, side) {
                    datagrams.request(stream).close_datagrams_for_protocol(true);
                }
            },
        );
    }

    fn released(
        driver: &mut hatate_connection::ConnectionOp<'_, T>,
        stream: StreamId,
        side: StreamSide,
    ) {
        if driver
            .lend_checked::<SessionNeeds<T>, _>(
                nitori_driver::driver::AuthorizedProof::new(crate::WebTransportAuthority::grant()),
                |sessions| sessions.released(stream, side),
            )
            .is_none()
        {
            driver.with_part_kept_mut::<crate::Part, _>(|remains| remains.released(stream, side));
        }
    }

    fn refused_from(driver: &mut hatate_connection::ConnectionOp<'_, T>, first: StreamId) {
        driver.lend_checked::<SessionNeeds<T>, _>(
            nitori_driver::driver::AuthorizedProof::new(crate::WebTransportAuthority::grant()),
            |sessions| sessions.streams.refused_from(first),
        );
    }

    /// Datagrams that came for a session before it was established are not
    /// received once the connection ended.
    fn connection_ended(driver: &mut hatate_connection::ConnectionOp<'_, T>) {
        driver.lend_checked::<ProtocolNeeds<T, SessionsOf<T>>, _>(
            hatate_connection_datagram::protocol_proof::<T, SessionsOf<T>>(
                crate::WebTransportAuthority::grant(),
            ),
            |list_pat![sessions, datagrams, _peer, _local]| {
                sessions.flush_datagrams(datagrams);
                for stream in sessions.declared() {
                    datagrams.request(stream).close_datagrams_for_protocol(true);
                }
            },
        );
    }

    fn collect_wakes(driver: &mut hatate_connection::ConnectionOp<'_, T>, wakes: &mut Wakes) {
        driver.lend_checked::<ProtocolNeeds<T, SessionsOf<T>>, _>(
            hatate_connection_datagram::protocol_proof::<T, SessionsOf<T>>(
                crate::WebTransportAuthority::grant(),
            ),
            |list_pat![sessions, datagrams, _, _]| {
                sessions.streams.give_wakes(wakes);
                if !sessions.close_datagrams.is_empty() {
                    sessions.flush_datagrams(datagrams);
                    // The datagram part may have collected its wakes already.
                    // Do not leave a receiver asleep until another operation.
                    datagrams.give_wakes(wakes);
                }
            },
        );
    }

    fn collect_later(driver: &mut hatate_connection::ConnectionOp<'_, T>, later: &mut Self::Later) {
        let aborts = driver.lend_checked::<SessionNeeds<T>, _>(
            nitori_driver::driver::AuthorizedProof::new(crate::WebTransportAuthority::grant()),
            |sessions| {
                sessions.streams.give_up_to(later);
                sessions.take_flow_control_aborts()
            },
        );
        for (stream, side) in aborts.unwrap_or_default() {
            driver.abort_request_end(stream, side, RequestAbort::WtFlowControl);
        }
    }
}

impl<Y: WtLayer<R>, R> WebTransportSessions<Y, R> {
    fn flush_datagrams(
        &mut self,
        datagrams: &mut hatate_connection_datagram::driver_declarations::StreamDatagrams<Y>,
    ) {
        for close in core::mem::take(&mut self.close_datagrams) {
            datagrams
                .request(close.stream)
                .close_datagrams_for_protocol(close.discard);
        }
    }
}

/// WebTransport puts nothing in the ends of a request stream.
impl<T: ConnectionComposition> PartStreamEnds<T> for crate::Part {}

impl<T: LendsWebTransportSessions> PartKeeps<T> for crate::Part {
    type Kept = WebTransportSessionsRemains;

    fn take_kept(driver: &mut hatate_connection::ConnectionOp<'_, T>) -> Self::Kept {
        driver
            .lend_checked::<SessionNeeds<T>, _>(
                nitori_driver::driver::AuthorizedProof::new(crate::WebTransportAuthority::grant()),
                WebTransportSessions::take_remains,
            )
            .unwrap_or_default()
    }
}

use hatate_connection::protocol::streams::{Extensions, Select};
use nitori_driver::react::Reaction;
/// Route an incoming WebTransport stream to its session.
pub struct WhenReady<T>(PhantomData<fn() -> T>);
#[export_needs(export)]
impl<T: ConnectionComposition> Reaction<StreamReady<T>> for WhenReady<T>
where
    Extensions<T>: Select<LayerOf<T::Choices>, crate::Part>,
    LayerOf<T::Choices>: WtLayer<StreamShareOf<T::Choices>>,
{
    type Needs = List![
        Mut<WebTransportSessions<LayerOf<T::Choices>, StreamShareOf<T::Choices>>>,
        Ref<Incoming<T>>
    ];
    fn run<P: Pos>(
        list_pat![sessions, queue]: View<'_, Self::Needs, P>,
        incoming: &hatate_connection::protocol::streams::Delivery<T>,
    ) {
        if let Some(arrival) = incoming.take::<crate::Part>() {
            let may_arrive = arrival.is_client_initiated() && queue.may_arrive(arrival.session());
            sessions.incoming(arrival, may_arrive);
        }
    }
}

/// Retire a stream that cannot host a session.
pub struct RetireRequest<T>(PhantomData<fn() -> T>);
#[export_needs(export)]
impl<T: ConnectionComposition> Reaction<NotRequest> for RetireRequest<T>
where
    LayerOf<T::Choices>: WtLayer<StreamShareOf<T::Choices>>,
{
    type Needs = List![Mut<WebTransportSessions<LayerOf<T::Choices>, StreamShareOf<T::Choices>>>];
    fn run<P: Pos>(list_pat![sessions]: View<'_, Self::Needs, P>, stream: StreamId) {
        sessions.streams.inactive(stream);
    }
}

use core::{future::poll_fn, task::Poll};
use nitori_call::{LentAccess, call};
use nitori_driver::call::{CallFamily, CallKind, Composition, Declared, LoanNeeds as _};
#[export_needs(export)]
impl<T: ConnectionComposition, Q: Composition> CallKind<Q, Connection<T>> for DriveStreams<T>
where
    LayerOf<T::Choices>: WtLayer<StreamShareOf<T::Choices>>,
{
    type Needs = List![
        Mut<WebTransportSessions<LayerOf<T::Choices>, StreamShareOf<T::Choices>>>,
        Mut<Closing>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut ConnectionStart<T>) -> Self {
        DriveStreams::new()
    }
}
/// Drive stream prefixes and observe completion of released stream ends.
#[call]
pub async fn drive_streams<
    T: ConnectionComposition,
    W: CallFamily<C = DriveStreams<T>, K = Connection<T>>,
>(
    host: &mut impl LentAccess<Family = W>,
) where
    LayerOf<T::Choices>: WtLayer<StreamShareOf<T::Choices>>,
{
    let mut outer: Option<alloc::sync::Arc<core::task::Waker>> = None;
    poll_fn(|cx| {
        let flow_waker = match &mut outer {
            Some(saved) if saved.will_wake(cx.waker()) => saved,
            slot => slot.insert(alloc::sync::Arc::new(cx.waker().clone())),
        };
        host.with(|mut view| {
            let list_pat![sessions, closing] = view.needs();
            if let Some(stream) = sessions.streams.poll_connection(cx) {
                closing.fail(ConnectionError::SharedStream {
                    stream,
                    side: StreamSide::Send,
                });
            } else {
                sessions.drive_flow(flow_waker);
            }
        });
        Poll::<()>::Pending
    })
    .await;
}
