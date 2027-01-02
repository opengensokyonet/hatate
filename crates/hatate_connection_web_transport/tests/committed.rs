//! Stream commitment and acknowledgements across handoff and session shutdown.
mod common;
use common::{EstablishedPair, complete, poll};
use hatate_connection_web_transport::Commitment;
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::{StreamErrorCode, WT_SESSION_GONE};
use std::{
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Wake, Waker},
};
#[test]
fn application_drops_the_ends_before_acknowledgement() {
    let pair = EstablishedPair::new();
    let a = pair.client_session.session.clone();
    let mut pending = Vec::new();
    for _ in 0..32 {
        let mut send = complete(&[&pair.client], a.open_unidirectional())
            .ok()
            .unwrap();
        let peer = pair.server.layer.accept_unidirectional().unwrap();
        send.finish().unwrap();
        drop(send);
        pending.push(peer);
    }
    pair.client.poll_driver();
    assert!(pending.iter().all(|raw| raw.sending_handles() == 1));
    for raw in &pending[1..] {
        assert!(raw.acknowledge_fin());
    }
    pair.client.poll_driver();
    assert_eq!(pending[0].sending_handles(), 1);
    assert!(pending[1..].iter().all(|raw| raw.sending_handles() == 0));
    pin!(pair.client_session)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert_eq!(pending[0].reset_code(), Some(WT_SESSION_GONE));
    for raw in &pending[1..] {
        assert_eq!(raw.reset_code(), None);
        assert!(raw.finished());
    }
}
#[derive(Default)]
struct Notify(AtomicUsize);
impl Wake for Notify {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn acknowledgement_can_precede_the_handoff() {
    let pair = EstablishedPair::new();
    let a = pair.client_session.session.clone();
    let mut app = complete(&[&pair.client], a.open_unidirectional())
        .ok()
        .unwrap();
    let raw = pair.server.layer.accept_unidirectional().unwrap();
    assert!(!raw.acknowledge_fin());
    assert!(complete(&[&pair.client], app.all_data_committed()).is_err());
    app.finish().unwrap();
    assert!(raw.acknowledge_fin());
    drop(app);
    pair.client.poll_driver();
    assert_eq!(raw.sending_handles(), 0);
    pin!(pair.client_session)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert!(raw.finished());
}

#[test]
fn a_cancelled_wait_moves_to_the_driver_without_requiring_a_second_registration() {
    let pair = EstablishedPair::new();
    let a = pair.client_session.session.clone();
    let mut app = complete(&[&pair.client], a.open_unidirectional())
        .ok()
        .unwrap();
    let raw = pair.server.layer.accept_unidirectional().unwrap();
    app.finish().unwrap();
    let old = Arc::new(Notify::default());
    let waker = Waker::from(old.clone());
    {
        let mut future = pin!(app.all_data_committed());
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
    }
    assert_eq!(Arc::strong_count(&old), 2);
    drop(app);
    pair.client.poll_driver();
    assert_eq!(raw.sending_handles(), 1);
    assert!(raw.acknowledge_fin());
    assert_eq!(old.0.load(Ordering::SeqCst), 0);
    pair.client.poll_driver();
    assert_eq!(raw.sending_handles(), 0);
}

#[test]
fn while_held_the_application_gets_the_commit_and_can_keep_it_across_session_end() {
    let pair = EstablishedPair::new();
    let a = pair.client_session.session.clone();
    let mut app = complete(&[&pair.client], a.open_unidirectional())
        .ok()
        .unwrap();
    let raw = pair.server.layer.accept_unidirectional().unwrap();
    app.finish().unwrap();
    let old = Arc::new(Notify::default());
    let waker = Waker::from(old.clone());
    {
        let mut future = pin!(app.all_data_committed());
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        pair.client.poll_driver();
        assert_eq!(raw.sending_handles(), 2);
        assert!(raw.acknowledge_fin());
        assert_eq!(old.0.load(Ordering::SeqCst), 1);
        assert!(matches!(
            poll(future),
            std::task::Poll::Ready(Ok(Commitment::Fin))
        ));
    }
    assert_eq!(raw.sending_handles(), 1);
    pin!(pair.client_session)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    complete(&[&pair.client], app.all_data_committed()).unwrap();
    assert!(raw.finished());
}

#[test]
fn an_unconfirmed_finish_is_reset_at_session_end_and_the_commit_wait_fails() {
    let pair = EstablishedPair::new();
    let a = pair.client_session.session.clone();
    let mut app = complete(&[&pair.client], a.open_unidirectional())
        .ok()
        .unwrap();
    let raw = pair.server.layer.accept_unidirectional().unwrap();
    app.finish().unwrap();
    let signal = Arc::new(Notify::default());
    let waker = Waker::from(signal.clone());
    let mut future = pin!(app.all_data_committed());
    assert!(
        future
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    pin!(pair.client_session)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert!(signal.0.load(Ordering::SeqCst) > 0);
    assert!(matches!(poll(future), std::task::Poll::Ready(Err(_))));
    assert_eq!(raw.reset_code(), Some(WT_SESSION_GONE));
    assert!(!raw.acknowledge_fin());
}

#[test]
fn an_ack_before_session_end_is_still_a_success_when_the_task_next_runs() {
    let pair = EstablishedPair::new();
    let a = pair.client_session.session.clone();
    let mut app = complete(&[&pair.client], a.open_unidirectional())
        .ok()
        .unwrap();
    let raw = pair.server.layer.accept_unidirectional().unwrap();
    app.finish().unwrap();
    let mut future = pin!(app.all_data_committed());
    assert!(poll(future.as_mut()).is_pending());
    assert!(raw.acknowledge_fin());
    pin!(pair.client_session)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert!(raw.finished());
    assert_eq!(raw.reset_code(), None);
    assert!(matches!(
        poll(future),
        std::task::Poll::Ready(Ok(Commitment::Fin))
    ));
}

#[test]
fn notifications_do_not_need_to_repoll_all_unrelated_directions() {
    use std::pin::Pin;
    let pair = EstablishedPair::new();
    let a = pair.client_session.session.clone();
    let mut raw = Vec::new();
    let signal = Arc::new(Notify::default());
    let waker = Waker::from(signal.clone());
    let drive = || {
        assert!(
            Pin::new(&mut *pair.client.shared.driver())
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        )
    };
    drive();
    for _ in 0..64 {
        let mut app = complete(&[&pair.client], a.open_unidirectional())
            .ok()
            .unwrap();
        raw.push(pair.server.layer.accept_unidirectional().unwrap());
        app.finish().unwrap();
        drop(app);
        drive();
    }
    let first: usize = raw.iter().map(|s| s.observations()).sum();
    for (i, stream) in raw.iter().enumerate() {
        let before = signal.count();
        assert!(stream.acknowledge_fin());
        assert!(signal.count() > before);
        drive();
        assert_eq!(stream.sending_handles(), 0);
        assert!(raw[i + 1..].iter().all(|next| next.sending_handles() == 1));
    }
    let last: usize = raw.iter().map(|s| s.observations()).sum();
    assert_eq!((first, last - first), (64, 64));
}
impl Notify {
    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

fn drive(client: &common::End<common::Wt>, waker: &Waker) {
    assert!(
        std::pin::Pin::new(&mut *client.shared.driver())
            .poll(&mut Context::from_waker(waker))
            .is_pending()
    );
}

#[test]
fn a_wake_during_poll_is_not_lost_and_an_old_waker_cannot_restore_a_finished_stream() {
    let pair = EstablishedPair::new();
    let a = pair.client_session.session.clone();
    let mut app = complete(&[&pair.client], a.open_unidirectional())
        .ok()
        .unwrap();
    let raw = pair.server.layer.accept_unidirectional().unwrap();
    app.finish().unwrap();
    drop(app);
    let signal = Arc::new(Notify::default());
    let waker = Waker::from(signal.clone());
    raw.wake_while_polling();
    drive(&pair.client, &waker);
    drive(&pair.client, &waker);
    assert_eq!(raw.observations(), 2);
    let saved = raw.commit_waker().unwrap();
    for _ in 0..10 {
        saved.wake_by_ref();
    }
    drive(&pair.client, &waker);
    assert_eq!(raw.observations(), 3);
    assert!(raw.acknowledge_fin());
    drive(&pair.client, &waker);
    assert_eq!(raw.sending_handles(), 0);
    saved.wake();
    drive(&pair.client, &waker);
    assert_eq!(raw.observations(), 4);
}

#[test]
fn a_stream_waiting_for_its_fin_wakes_the_task_that_polls_the_driver_now() {
    let pair = EstablishedPair::new();
    let a = pair.client_session.session.clone();
    let mut app = complete(&[&pair.client], a.open_unidirectional())
        .ok()
        .unwrap();
    let raw = pair.server.layer.accept_unidirectional().unwrap();
    app.finish().unwrap();
    drop(app);
    let first = Waker::from(Arc::new(Notify::default()));
    drive(&pair.client, &first);
    let second = Arc::new(Notify::default());
    let second_waker = Waker::from(second.clone());
    drive(&pair.client, &second_waker);
    assert_eq!(raw.observations(), 1);
    let n = second.count();
    assert!(raw.acknowledge_fin());
    assert!(second.count() > n);
    drive(&pair.client, &second_waker);
    assert_eq!(raw.sending_handles(), 0);
    assert_eq!(raw.observations(), 2);
}

#[test]
fn sendability_of_stream_handles_and_operations_is_preserved() {
    use common::Wt;
    use hatate_connection::{ConnectionCore, ConnectionDriver};
    use hatate_connection_web_transport::{Receive, Send as Sender, SharedSession};
    use nitori_io::prelude::*;
    use std::sync::Mutex;
    type Shared = Arc<Mutex<ConnectionCore<Wt>>>;
    fn is_send<T: Send>(_: T) {}
    fn send_ref<T: Send>(_: &T) {}
    fn check(handles: SharedSession<Shared>, mut read: Receive<Shared>, mut write: Sender<Shared>) {
        send_ref(&handles);
        is_send(handles.accept_unidirectional());
        is_send(handles.accept_bidirectional());
        is_send(handles.open_unidirectional());
        is_send(handles.open_bidirectional());
        is_send(handles.wait_for_credit(hatate_connection::quic::StreamDirection::Bidirectional));
        send_ref(&read);
        is_send(read.read_chunk_unpin(std::num::NonZeroUsize::MIN));
        send_ref(&write);
        is_send(write.all_data_committed());
    }
    let _ = check;
    let (client, _) = hatate_connection::test_support::memory_layers();
    let driver = Arc::new(Mutex::new(ConnectionCore::<Wt>::new(
        client,
        hatate_wire::Role::Client,
    )));
    is_send(ConnectionDriver::new(driver).unwrap());
}

use nitori_io::prelude::*;
use sakuya_var_int::VarInt;
use std::{pin::Pin, task::Poll};
#[test]
fn a_reliable_reset_waits_for_the_current_reset_and_its_reliable_prefix() {
    let pair = EstablishedPair::new();
    let streams = pair.client_session.session.clone();
    let mut writer = complete(&[&pair.client], streams.open_unidirectional()).unwrap();
    let raw = pair.server.layer.accept_unidirectional().unwrap();
    complete(
        &[&pair.client],
        Pin::new(&mut writer).write_all(b"data".as_slice(), ()),
    )
    .unwrap();
    writer
        .reset_at(StreamErrorCode::new(41), VarInt::from_u32(3))
        .unwrap();
    assert_eq!(raw.sending_handles(), 1);
    assert_eq!(raw.reliable_size(), Some(VarInt::from_u32(6)));
    assert!(!raw.acknowledge_fin());
    {
        let mut future = pin!(writer.all_data_committed());
        assert!(poll(future.as_mut()).is_pending());
    }
    writer
        .reset_at(StreamErrorCode::new(41), VarInt::from_u32(1))
        .unwrap();
    let code = raw.reset_code();
    assert!(!raw.acknowledge_reset(VarInt::from_u32(6)));
    let signal = Arc::new(Notify::default());
    {
        let mut future = pin!(writer.all_data_committed());
        assert!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(&Waker::from(signal.clone())))
                .is_pending()
        );
        assert_eq!(signal.count(), 0);
        assert!(raw.acknowledge_reset(VarInt::from_u32(4)));
        assert!(signal.count() > 0);
        pin!(pair.client_session)
            .writer
            .abort(ErrorCode::H3_REQUEST_CANCELLED)
            .unwrap();
        assert!(
            matches!(poll(future),Poll::Ready(Ok(Commitment::Reset{code,offset})) if code==StreamErrorCode::new(41) && offset==VarInt::from_u32(1))
        );
    }
    assert_eq!(raw.reset_code(), code);
    assert_eq!(raw.reliable_size(), Some(VarInt::from_u32(4)));
    assert_eq!(raw.final_size(), Some(VarInt::from_u32(7)));
    assert_eq!(raw.read_available(), [0x40, 0x54, 0, b'd']);
    assert!(matches!(
        poll(pin!(writer.all_data_committed())),
        Poll::Ready(Ok(Commitment::Reset { .. }))
    ));
}

#[test]
fn an_ack_for_the_termination_reset_is_not_an_ack_for_the_cancelled_fin() {
    let pair = EstablishedPair::new();
    let streams = pair.client_session.session.clone();
    let mut writer = complete(&[&pair.client], streams.open_unidirectional()).unwrap();
    let raw = pair.server.layer.accept_unidirectional().unwrap();
    complete(
        &[&pair.client],
        Pin::new(&mut writer).write_all(b"discarded".as_slice(), ()),
    )
    .unwrap();
    writer.finish().unwrap();
    let mut future = pin!(writer.all_data_committed());
    assert!(poll(future.as_mut()).is_pending());
    pin!(pair.client_session)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    assert_eq!(raw.reset_code(), Some(WT_SESSION_GONE));
    assert!(raw.acknowledge_reset(VarInt::from_u32(3)));
    assert_eq!(raw.read_available(), [0x40, 0x54, 0]);
    assert!(matches!(poll(future), Poll::Ready(Err(_))));
}

#[test]
fn no_header_is_counted_again_in_the_responders_direction() {
    use hatate_connection::quic::StreamIdentity;
    let pair = EstablishedPair::new();
    let raw = pair.client.layer.open_bidirectional();
    raw.send.write(&[0x40, 0x41, 0]);
    let streams = pair.server_session.session.clone();
    let mut bi = complete(&[&pair.server], streams.accept_bidirectional()).unwrap();
    assert_eq!(bi.send.id(), raw.receive.stream_id());
    complete(
        &[&pair.server],
        Pin::new(&mut bi.send).write_all(b"data".as_slice(), ()),
    )
    .unwrap();
    bi.send
        .reset_at(StreamErrorCode::new(u32::MAX), VarInt::from_u32(2))
        .unwrap();
    assert_eq!(raw.receive.read_available(), b"da");
    let mut wait = pin!(bi.send.all_data_committed());
    assert!(poll(wait.as_mut()).is_pending());
    assert!(raw.receive.acknowledge_reset(VarInt::from_u32(2)));
    assert!(
        matches!(poll(wait),Poll::Ready(Ok(Commitment::Reset{offset,code})) if
        offset==VarInt::from_u32(2) && code.get()==u32::MAX)
    );
}

#[test]
fn a_fin_can_be_replaced_by_an_explicit_reset_before_acknowledgement() {
    let pair = EstablishedPair::new();
    let streams = pair.client_session.session.clone();
    let mut writer = complete(&[&pair.client], streams.open_unidirectional()).unwrap();
    let raw = pair.server.layer.accept_unidirectional().unwrap();
    writer.finish().unwrap();
    assert!(poll(pin!(writer.all_data_committed())).is_pending());
    writer
        .reset_at(StreamErrorCode::new(8), VarInt::ZERO)
        .unwrap();
    assert!(!raw.acknowledge_fin());
    assert!(raw.acknowledge_reset(VarInt::from_u32(3)));
    assert!(
        matches!(poll(pin!(writer.all_data_committed())),Poll::Ready(Ok(Commitment::Reset{offset,code})) if
        offset==VarInt::ZERO && code.get()==8)
    );
    assert!(
        writer
            .reset_at(StreamErrorCode::new(8), VarInt::ZERO)
            .is_err()
    );
    assert_eq!(raw.sending_handles(), 1);
}

#[test]
fn session_end_wakes_a_reset_observer_without_overwriting_the_app_reset() {
    let pair = EstablishedPair::new();
    let streams = pair.client_session.session.clone();
    let mut writer = complete(&[&pair.client], streams.open_unidirectional()).unwrap();
    let raw = pair.server.layer.accept_unidirectional().unwrap();
    writer
        .reset_at(StreamErrorCode::new(31), VarInt::ZERO)
        .unwrap();
    let first = Arc::new(Notify::default());
    let second = Arc::new(Notify::default());
    {
        let mut wait = pin!(writer.all_data_committed());
        assert!(
            wait.as_mut()
                .poll(&mut Context::from_waker(&Waker::from(first.clone())))
                .is_pending()
        );
    }
    {
        let mut wait = pin!(writer.all_data_committed());
        assert!(
            wait.as_mut()
                .poll(&mut Context::from_waker(&Waker::from(second.clone())))
                .is_pending()
        );
        pin!(pair.client_session)
            .writer
            .abort(ErrorCode::H3_REQUEST_CANCELLED)
            .unwrap();
        assert_eq!(first.count(), 0);
        assert!(second.count() > 0);
        assert!(matches!(
            poll(wait),
            Poll::Ready(Err(
                hatate_connection_web_transport::AwaitCommitError::Ended { .. }
            ))
        ));
    }
    assert_eq!(raw.reset_code(), Some(StreamErrorCode::new(31).http_code()));
    assert_eq!(raw.reliable_size(), Some(VarInt::from_u32(3)));
}

#[test]
fn shutdown_reaches_fresh_and_parked_fins_without_touching_acknowledged_directions() {
    let pair = EstablishedPair::new();
    let streams = pair.client_session.session.clone();
    let mut senders = Vec::new();
    let mut peer = Vec::new();
    for _ in 0..6 {
        let mut app = complete(&[&pair.client], streams.open_unidirectional()).unwrap();
        peer.push(pair.server.layer.accept_unidirectional().unwrap());
        app.finish().unwrap();
        senders.push(Some(app));
    }
    drop(senders[0].take());
    drop(senders[1].take());
    let waker = Waker::from(Arc::new(Notify::default()));
    drive(&pair.client, &waker);
    let stale = peer[0].commit_waker().unwrap();
    assert!(peer[1].acknowledge_fin());
    drop(senders[2].take());
    drop(senders[3].take());
    assert!(peer[3].acknowledge_fin());
    assert!(peer[5].acknowledge_fin());
    for (end, app) in peer.iter().zip(&senders) {
        assert_eq!(end.sending_handles(), 1 + usize::from(app.is_some()));
    }
    assert_eq!(peer[2].observations(), 0);
    assert_eq!(peer[3].observations(), 0);
    pin!(pair.client_session)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
    for (i, raw) in peer.iter().enumerate() {
        assert_eq!(raw.reset_code(), (i % 2 == 0).then_some(WT_SESSION_GONE));
        assert_eq!(
            raw.reliable_size(),
            (i % 2 == 0).then_some(VarInt::from_u32(3))
        );
        assert_eq!(raw.finished(), i % 2 != 0);
    }
    drop(senders);
    stale.wake();
    drive(&pair.client, &waker);
    assert!(peer.iter().all(|raw| raw.sending_handles() == 0));
}

#[test]
fn cancel_the_confirmation_without_releasing_its_writer() {
    for reset in [false, true] {
        let pair = EstablishedPair::new();
        let streams = pair.client_session.session.clone();
        let mut sender = complete(&[&pair.client], streams.open_unidirectional()).unwrap();
        let peer = pair.server.layer.accept_unidirectional().unwrap();
        if reset {
            sender
                .reset_at(StreamErrorCode::new(7), VarInt::ZERO)
                .unwrap();
        } else {
            sender.finish().unwrap();
        }
        let notify = Arc::new(Notify::default());
        let waker = Waker::from(notify.clone());
        let base = Arc::strong_count(&notify);
        let during;
        let stale;
        {
            let mut confirmation = pin!(sender.all_data_committed());
            assert!(
                confirmation
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            during = Arc::strong_count(&notify) - base;
            stale = peer.commit_waker().expect("transport observer");
        }
        stale.wake();
        let after = Arc::strong_count(&notify) - base;
        let lower_holds = peer.commit_waker().is_some_and(|w| w.will_wake(&waker));
        assert_eq!(peer.sending_handles(), 1 + usize::from(!reset));
        pin!(pair.client_session)
            .writer
            .abort(ErrorCode::H3_REQUEST_CANCELLED)
            .unwrap();
        let terminated = notify.count();
        let size_on_wire = peer.reliable_size().unwrap();
        assert!(peer.acknowledge_reset(size_on_wire));
        let final_count = notify.count();
        assert!(!lower_holds);
        assert_eq!((during, after), (1, 0));
        assert_eq!(terminated, 0);
        assert_eq!(final_count, 0);
        assert_eq!(Arc::strong_count(&notify), base);
        drop(sender);
    }
}
