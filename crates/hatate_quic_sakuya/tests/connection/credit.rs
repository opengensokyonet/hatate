//! Stream creation credit and the peer's stream count in a live connection.
use std::{
    future::poll_fn,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Wake, Waker},
};

use bytes::Bytes;
use hatate_connection::{
    error::{ConnectionEnd, ConnectionError},
    quic::{
        Committed as _, CommittedEnd, DatagramLayer as _, FinishSending as _, PeerStreamLimit as _,
        QuicLayer as _, ResetReceived as _, StopSending as _, StreamCredit as _,
        StreamDirection::*, StreamIdentity as _,
    },
};
use hatate_wire::error_code::ErrorCode;
use nitori_io::calls::WriteAllHostExt as _;
use sakuya_stream_v1::receive::{read::ReadError, remote_reset::RemoteResetFacts as _};
use sakuya_var_int::VarInt;

use crate::{
    Http3Server,
    endpoints::{
        Limits, Service, Sessions,
        owned::{in_memory, start_in_memory},
    },
    ends::poll_once,
    quic_layer, read_to_end, run,
};

#[derive(Default)]
struct Signal(AtomicUsize, tokio::sync::Notify);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
        self.1.notify_one();
    }
}

#[test]
fn credit_observers_cancel_and_wake_without_taking_stream_numbers() {
    run(true, async {
        let service = Service {
            limits: Limits {
                unidirectional: 1,
                ..Limits::default()
            },
            ..Service::default()
        };
        let pair = start_in_memory(&Sessions::new(), service)
            .await
            .established()
            .await;
        let client = quic_layer(&pair.client.layer);
        let server = quic_layer(&pair.server.layer);
        assert_eq!(server.peer_limit(Unidirectional).unwrap().get(), 1);
        assert!(client.can_open(Unidirectional).unwrap());
        client.wait_for_credit(Unidirectional).await.unwrap();
        let mut first = client.open_unidirectional().await.unwrap();
        assert_eq!(first.stream_id().get().get(), 2);
        assert!(!client.can_open(Unidirectional).unwrap());
        assert!(client.can_open(Bidirectional).unwrap());
        let signal = Arc::new(Signal::default());
        let waker = Waker::from(signal.clone());
        let mut wait = pin!(client.wait_for_credit(Unidirectional));
        assert!(
            wait.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let held = Arc::strong_count(&signal);
        {
            let mut cancelled = pin!(client.wait_for_credit(Unidirectional));
            assert!(
                cancelled
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            assert!(Arc::strong_count(&signal) > held);
        }
        assert_eq!(Arc::strong_count(&signal), held);
        first.finish().unwrap();
        let reader = server.accept_unidirectional().await.unwrap();
        let (bytes, end) = read_to_end(reader).await;
        assert!(bytes.is_empty());
        end.unwrap();
        signal.1.notified().await;
        assert_eq!(signal.0.load(Ordering::Relaxed), 1);
        wait.await.unwrap();
        assert!(server.peer_limit(Unidirectional).unwrap().get() >= 2);
        assert!(client.can_open(Unidirectional).unwrap());
        let second = client.open_unidirectional().await.unwrap();
        assert_eq!(second.stream_id().get().get(), 6);
        let mut ended = pin!(client.wait_for_credit(Unidirectional));
        assert!(poll_once(ended.as_mut()).await.is_pending());
        client.close(ErrorCode::H3_NO_ERROR);
        assert!(ended.await.is_err());
        assert!(client.can_open(Bidirectional).is_err());
        assert!(client.peer_limit(Unidirectional).is_err());
    });
}

#[test]
fn the_advertised_bidirectional_limit_rejects_an_impossible_request() {
    run(true, async {
        let pair = in_memory().await;
        let client = quic_layer(&pair.client.layer);
        let server = quic_layer(&pair.server.layer);
        let limit = server.peer_limit(Bidirectional).unwrap();
        assert_eq!(limit.get(), u64::from(Limits::default().bidirectional));
        let quarter = u8::try_from(limit.get()).unwrap();
        assert!(quarter < 64);
        let (_http, driving) = Http3Server::start_configured(
            server,
            Default::default(),
            hatate_connection_datagram::Config::enabled(),
        );
        client.send_datagram(Bytes::from(vec![quarter])).unwrap();
        let ConnectionEnd::Failed { error } = driving.await.unwrap() else {
            panic!("the server must reject the stream ID");
        };
        assert_eq!(error.code(), ErrorCode::H3_ID_ERROR);
        assert!(
            matches!(error, ConnectionError::DatagramStreamOutOfRange {quarter_stream_id, limit: actual}
            if quarter_stream_id.get() == limit && actual == limit)
        );
    });
}

#[test]
fn stopping_the_reply_sends_reset_stream_at_zero() {
    run(true, async {
        let pair = in_memory().await;
        let client = quic_layer(&pair.client.layer);
        let server = quic_layer(&pair.server.layer);
        let mut request = client.open_bidirectional().await.unwrap();
        request
            .send
            .write_all_unpin(&b"request"[..], ())
            .await
            .unwrap();
        let mut reply = server.accept_bidirectional().await.unwrap();
        assert_eq!(reply.send.stream_id(), request.receive.stream_id());
        request
            .receive
            .stop_sending(ErrorCode::H3_REQUEST_CANCELLED);
        let error = poll_fn(|cx| request.receive.poll_reset_received(cx)).await;
        let ReadError::Reset { reset, .. } = error.get_ref() else {
            panic!("expected a reset: {error:?}");
        };
        // A plain RESET_STREAM also owes zero, but never acts as a FIN.
        assert!(reset.acts_as_fin());
        assert_eq!(reset.owed_end(), VarInt::ZERO);
        assert_eq!(
            poll_fn(|cx| reply.send.poll_committed(cx)).await.unwrap(),
            CommittedEnd::Reset {
                code: ErrorCode::H3_REQUEST_CANCELLED,
                reliable_size: VarInt::ZERO
            }
        );
    });
}
