//! A write of tunnel data that waits for the application, and the end of the
//! connection.
use std::{
    future::Future,
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use hatate_connection::{Data, HeadersFrame, error::ConnectionEnd};
use nitori_call::DirectAccess;
use nitori_codec::{EncodeInto as _, EncodeOn};
use nitori_io::KnownLen;

use super::{
    BidirectionalStream, ConnectionDriver, Role, Selected, WriteRequestStreamError, drive,
    extended, memory_layers, share,
};

/// A payload of five octets that never come.
struct Never;

impl KnownLen for Never {
    type Length = usize;

    fn known_len(&self) -> usize {
        5
    }
}

impl<'x, K> EncodeOn<&'x mut K> for Never {
    type Output = ();
    type Error = !;
    type EncodingOn = std::future::Pending<Result<(), !>>;

    fn encode_on(self, _: &'x mut K) -> Self::EncodingOn {
        std::future::pending()
    }
}

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn tunnel_data_that_waits_for_the_application_fails_when_the_connection_ends() {
    let (client, peer) = memory_layers();
    let (mut driver, handle) = share(ConnectionDriver::<Selected>::new(client, Role::Client));
    // SETTINGS_ENABLE_CONNECT_PROTOCOL = 1.
    let control = peer.open_unidirectional();
    control.write(&[0x00, 0x04, 0x02, 0x08, 0x01]);
    let drivers = &mut [&mut driver];
    drive(drivers, handle.peer_settings(|_| ())).unwrap();
    let BidirectionalStream {
        receive: _reader,
        send: mut writer,
    } = drive(drivers, handle.open_request()).unwrap();
    drive(
        drivers,
        HeadersFrame(extended(b"example.com"))
            .encode_into(writer.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();

    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    let mut write =
        pin!(Data(DirectAccess(Never)).encode_into(writer.part_mut::<hatate_connection::Http>()));
    assert!(write.as_mut().poll(&mut cx).is_pending());
    drop(driver);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    let written = Pin::new(&mut write).poll(&mut cx);
    assert!(
        matches!(
            &written,
            Poll::Ready(Err(WriteRequestStreamError::ConnectionEnded { source }))
                if source.end == ConnectionEnd::DriverDropped
        ),
        "{written:?}"
    );
}
