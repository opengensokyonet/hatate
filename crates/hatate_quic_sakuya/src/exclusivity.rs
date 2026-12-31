//! A transport that allows clones even before an explicit upgrade.
use core::{
    future::{Pending, pending},
    task::{Context, Poll, Waker},
};
use std::sync::Arc;

use hatate_connection::quic::{Committed, LargestReceivedOffset, LocalFinalSize, PeerFinalSize};
use nitori_sync::{IntoShared, IsExclusive, LocalShare};
use sakuya_connection::{
    prelude::{
        ConnectionCloseCause, EstablishedLayerEnded, LocalSend, PeerReceive, StreamSendOptions,
    },
    v1::application_handles::stream::{
        ObservationPoll, OffsetProgress, PeerEnd, ResetWhen, SendConfirmation, StreamWriter,
    },
};
use sakuya_stream_reset_stream_at::send::ConfirmedResetAt;
use sakuya_stream_v1::{
    connection::{LayerEnd, LayerEndedError},
    receive::remote_reset::RemoteReset,
    send_options::destination::AnyActiveLinkPath,
};
use sakuya_var_int::VarInt;
use sakuya_wire_v1::application_error::ApplicationErrorCode;

use super::{ReceiveAdapter, SendAdapter, receive::Observations};

#[derive(Default, Clone)]
struct End(Arc<()>);

impl IsExclusive for End {
    fn is_exclusive(&self) -> bool {
        Arc::strong_count(&self.0) == 1
    }
}

impl IntoShared<LocalShare> for End {
    type Shared = Self;
    fn into_shared(self) -> Self {
        self
    }
}

impl StreamSendOptions for End {
    type Parameters = ();
    type Destination = AnyActiveLinkPath;
}

impl ConnectionCloseCause for End {
    type CloseCause = !;
}

impl EstablishedLayerEnded for End {
    type Ended<'a> = Pending<LayerEnd<!>>;
    fn ended(&self) -> Self::Ended<'_> {
        pending()
    }
}

impl LocalSend for End {
    type Reset = ConfirmedResetAt;
    fn poll_final_size(&mut self, _: &mut Context<'_>) -> ObservationPoll<VarInt, !> {
        Poll::Pending
    }
    fn poll_confirmed(
        &mut self,
        _: &mut Context<'_>,
    ) -> ObservationPoll<SendConfirmation<Self::Reset>, !> {
        Poll::Pending
    }
    fn poll_stopped(
        &mut self,
        _: &mut Context<'_>,
    ) -> ObservationPoll<Option<ApplicationErrorCode>, !> {
        unreachable!()
    }
    fn withdraw_send_wait(&mut self) {}
    fn withdraw_stop_wait(&mut self) {}
}

impl PeerReceive for End {
    type Reset = RemoteReset;
    fn accounted_end(&self) -> Result<VarInt, LayerEndedError<!>> {
        Ok(VarInt::ZERO)
    }
    fn poll_beyond(
        &mut self,
        _: &mut Context<'_>,
        _: VarInt,
    ) -> ObservationPoll<OffsetProgress, !> {
        Poll::Pending
    }
    fn poll_peer_end(&mut self, _: &mut Context<'_>) -> ObservationPoll<PeerEnd<Self::Reset>, !> {
        Poll::Pending
    }
    fn poll_peer_reset(
        &mut self,
        _: &mut Context<'_>,
        _: ResetWhen,
    ) -> ObservationPoll<Option<Self::Reset>, !> {
        unreachable!()
    }
    fn withdraw_peer_wait(&mut self) {}
}

#[test]
fn exclusive_adapters_cannot_clone_even_when_the_transport_can() {
    trait Check<Tag> {
        fn check() {}
    }
    impl<T> Check<()> for T {}
    impl<T: Clone> Check<u8> for T {}
    <SendAdapter<End> as Check<_>>::check();
    <ReceiveAdapter<End, Observations<End>> as Check<_>>::check();
}

#[test]
fn shared_inputs_are_rejected_even_after_observation_and_upgrade() {
    let mut cx = Context::from_waker(Waker::noop());
    let writer = End::default();
    let reader = End::default();
    let mut send = SendAdapter::new(StreamWriter::new(writer.clone()));
    let receive = ReceiveAdapter::new(reader.clone(), End::default());
    assert!(!send.is_exclusive());
    assert!(!receive.is_exclusive());
    assert!(send.poll_committed(&mut cx).is_pending());
    assert!(!send.is_exclusive());
    let send = send.into_shared();
    let receive = receive.into_shared();
    assert!(!send.is_exclusive());
    assert!(!receive.is_exclusive());
    drop((writer, reader));
    assert!(!send.is_exclusive());
    assert!(!receive.is_exclusive());
}

#[test]
fn only_application_clones_change_exclusivity() {
    let mut cx = Context::from_waker(Waker::noop());
    let mut send = SendAdapter::new(StreamWriter::new(End::default()));
    let mut receive = ReceiveAdapter::new(End::default(), End::default());
    assert!(send.poll_final_size(&mut cx).is_pending());
    assert!(receive.poll_final_size(&mut cx, None).is_pending());
    assert!(
        receive
            .poll_received_beyond(&mut cx, VarInt::ZERO)
            .is_pending()
    );
    assert!(send.is_exclusive() && receive.is_exclusive());

    let mut send = send.into_shared();
    let mut receive = receive.into_shared();
    assert!(send.is_exclusive() && receive.is_exclusive());
    assert!(send.poll_final_size(&mut cx).is_pending());
    assert!(receive.poll_final_size(&mut cx, None).is_pending());
    assert!(
        receive
            .poll_received_beyond(&mut cx, VarInt::ZERO)
            .is_pending()
    );
    assert!(send.is_exclusive() && receive.is_exclusive());
    let other_send = send.clone();
    let other_receive = receive.clone();
    assert!(!send.is_exclusive() && !other_send.is_exclusive());
    assert!(!receive.is_exclusive() && !other_receive.is_exclusive());
    drop((other_send, other_receive));
    assert!(send.is_exclusive() && receive.is_exclusive());
}
