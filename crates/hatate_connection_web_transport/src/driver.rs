//! The driver part of WebTransport: what it keeps on the connection node
//! ([`WebTransportSessions`]), and what it is told of the request streams.
//! Not stable.
#![allow(
    missing_docs,
    reason = "its declarations are public for the hidden driver declarations only"
)]

use core::marker::PhantomData;

use hatate_connection::{
    ConnectionChoices, ConnectionComposition, ConnectionDriver, LayerOf, StreamShareOf,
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
use iku_semantics::{protocol::Protocol, status::StatusCode};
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

#[cfg(test)]
mod tests;

#[derive(Numbered)]
pub struct WebTransportDriverPartTag;

/// The driver part of WebTransport: the session of the connection on the
/// connection node.
pub struct WebTransportDriverPart<T>(PhantomData<fn() -> T>);

impl<T> Numbered for WebTransportDriverPart<T> {
    type Number = <WebTransportDriverPartTag as Numbered>::Number;
}

part! {
    pub impl<T: ConnectionComposition, L> Part<L> for WebTransportDriverPart<T> where LayerOf<T::Choices>: WtLayer<StreamShareOf<T::Choices>> {
        type Args = crate::EarlyStreams;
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
        early: &crate::EarlyStreams,
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        Self::new(start.layer_clone(), *early, || start.wakes())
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

/// Whether `protocol` is `webtransport-h3`, the upgrade token of WebTransport
/// over HTTP/3 ([draft §3.2]). An upgrade token ignores the case of its name
/// ([RFC 9110 §7.8]), and this one has no version.
///
/// [draft §3.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.2
/// [RFC 9110 §7.8]: https://www.rfc-editor.org/rfc/rfc9110.html#section-7.8
fn is_web_transport(protocol: &Protocol) -> bool {
    protocol.version().is_none() && protocol.name().eq_ignore_ascii_case(b"webtransport-h3")
}

/// The connection forgets the request once neither end is held.
impl<T: LendsSessionAndDatagrams> TrackRequestStreams<T> for crate::Part
where
    T::Protocol: FindPartKept<T, crate::Part> + FindPartKept<T, hatate_connection_datagram::Part>,
    crate::Part: PartKeeps<T, Kept = WebTransportSessionsRemains>,
{
    const TRACKS: bool = true;
    type Later = GivenUp<LayerOf<T::Choices>, StreamShareOf<T::Choices>>;

    fn uses_datagrams(protocol: &Protocol) -> bool {
        is_web_transport(protocol)
    }

    fn delivered(driver: &mut ConnectionDriver<T>, stream: StreamId, _: RequestAbortHandle) {
        driver.lend::<SessionNeeds<T>, _>(|sessions| sessions.streams.delivered(stream));
    }

    /// A client has the whole head of the response here, which settles the
    /// session. A server took the status: a refusal settles it at once, and an
    /// acceptance once the head is written.
    fn final_response(
        driver: &mut ConnectionDriver<T>,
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
        let live = driver.lend::<ProtocolNeeds<T, SessionsOf<T>>, _>(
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
    fn side_closed(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) {
        driver.lend::<ProtocolNeeds<T, SessionsOf<T>>, _>(
            |list_pat![sessions, datagrams, _peer, _local]| {
                sessions.side_closed(stream, side);
                if sessions.state(stream) == SessionState::Declared {
                    datagrams.request(stream).close_datagrams_for_protocol(true);
                }
            },
        );
    }

    fn released(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) {
        if driver
            .lend::<SessionNeeds<T>, _>(|sessions| sessions.released(stream, side))
            .is_none()
        {
            driver.with_part_kept_mut::<crate::Part, _>(|remains| remains.released(stream, side));
        }
    }

    /// Datagrams that came for a session before it was established are not
    /// received once the connection ended.
    fn connection_ended(driver: &mut ConnectionDriver<T>) {
        driver.lend::<ProtocolNeeds<T, SessionsOf<T>>, _>(
            |list_pat![sessions, datagrams, _peer, _local]| {
                if let Some(stream) = sessions.declared() {
                    datagrams.request(stream).close_datagrams_for_protocol(true);
                }
            },
        );
    }

    fn collect_wakes(driver: &mut ConnectionDriver<T>, wakes: &mut Wakes) {
        driver.lend::<SessionNeeds<T>, _>(|sessions| sessions.streams.give_wakes(wakes));
    }

    fn collect_later(driver: &mut ConnectionDriver<T>, later: &mut Self::Later) {
        let aborts = driver.lend::<SessionNeeds<T>, _>(|sessions| {
            sessions.streams.live.give_up_to(later);
            sessions.take_flow_control_aborts()
        });
        for (stream, side) in aborts.unwrap_or_default() {
            driver.abort_request_end(stream, side, RequestAbort::WtFlowControl);
        }
    }
}

/// WebTransport puts nothing in the ends of a request stream.
impl<T: ConnectionComposition> PartStreamEnds<T> for crate::Part {}

impl<T: LendsWebTransportSessions> PartKeeps<T> for crate::Part {
    type Kept = WebTransportSessionsRemains;

    fn take_kept(driver: &mut ConnectionDriver<T>) -> Self::Kept {
        driver
            .lend::<SessionNeeds<T>, _>(WebTransportSessions::take_remains)
            .unwrap_or_default()
    }
}

use hatate_connection::protocol::streams::{Extensions, Select};
use nitori_driver::react::Reaction;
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
#[call]
pub async fn drive_streams<
    T: ConnectionComposition,
    W: CallFamily<C = DriveStreams<T>, K = Connection<T>>,
>(
    host: &mut impl LentAccess<Family = W>,
) where
    LayerOf<T::Choices>: WtLayer<StreamShareOf<T::Choices>>,
{
    poll_fn(|cx| {
        host.with(|mut view| {
            let list_pat![sessions, closing] = view.needs();
            if let Some(stream) = sessions.streams.live.poll_connection(cx) {
                closing.fail(ConnectionError::SharedStream {
                    stream,
                    side: StreamSide::Send,
                });
            }
        });
        Poll::<()>::Pending
    })
    .await;
}
