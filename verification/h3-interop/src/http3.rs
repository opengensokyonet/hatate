//! HTTP/3 of hatate on a layer of sakuya.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use hatate_connection::{
    ConnectionDriver, ConnectionHandle, FinishRequestStreamError, LayerChoices,
    ReadRequestStreamError, ReceiveEnd, RequestStreamReader, RequestStreamWriter, SendEnd,
    SharedConnectionDriver, WriteRequestStreamError,
    error::ConnectionEnd,
    quic::{Metadata, QuicLayer, ReceiveError, SendError},
};
use hatate_quic_sakuya::LayerAdapter;
use hatate_wire::Role;
use iku_semantics::field::{FieldIndexing, FieldLine, FieldName, FieldValue, WithIndexing};
use nitori_io::{Combine, calls::WriteAllError};
use sakuya_connection::v1::application_handles::established_layer::EstablishedLayerHandle;

/// A connection of sakuya whose composition is `C`, in the wrapper that its
/// handles and its driver share.
pub(crate) type SharedQuic<C> =
    Arc<Mutex<sakuya_connection::connection_driver::ConnectionDriver<C>>>;
/// The layer that HTTP/3 runs on, of a connection of sakuya whose composition
/// is `C`: an early one is of the same type as the one after the handshake.
pub(crate) type Layer<C> = LayerAdapter<EstablishedLayerHandle<SharedQuic<C>>>;

/// A connection on a layer `Y`, in the wrapper that its handles and its driver
/// share. It has the HTTP part of hatate alone.
pub(crate) type Shared<Y> = Arc<Mutex<ConnectionDriver<LayerChoices<Y>>>>;
/// The handle of a connection.
pub(crate) type Connection<Y> = ConnectionHandle<Shared<Y>>;
/// The reader of a request stream, for the side `R`.
pub(crate) type Reader<Y, R> = RequestStreamReader<ReceiveEnd<Shared<Y>, R>>;
/// The writer of a request stream, for the side `R`.
pub(crate) type Writer<Y, R> = RequestStreamWriter<SendEnd<Shared<Y>, R>>;

/// A frame of a request stream, or the content of one, cannot be read.
pub(crate) type ReadError<Y> = ReadRequestStreamError<ReceiveError<Y>>;
/// A HEADERS frame of a request stream cannot be written.
pub(crate) type WriteError<Y> = WriteRequestStreamError<SendError<Y>>;
/// A DATA frame of a request stream cannot be written.
pub(crate) type WriteContentError<Y> =
    WriteRequestStreamError<SendError<Y>, !, WriteAllError<SendError<Y>>>;
/// A request stream cannot be ended.
pub(crate) type FinishError<Y> = FinishRequestStreamError<SendError<Y>>;

/// Starts HTTP/3 on `layer`. The driver has to run for the handle to be of use.
///
/// The programs run on one thread; the driver is `Send` all the same, so that
/// what they run could go to others.
pub(crate) fn start<Y>(layer: Y, role: Role) -> (Connection<Y>, SharedConnectionDriver<Shared<Y>>)
where
    Y: QuicLayer,
    Metadata<Y>: Combine + Clone + Unpin,
    SharedConnectionDriver<Shared<Y>>: Send,
{
    let shared = Arc::new(Mutex::new(ConnectionDriver::new(layer, role)));
    let driver = SharedConnectionDriver::new(shared.clone());
    (ConnectionHandle::new(shared), driver)
}

/// How a connection ended, for standard error.
pub(crate) fn describe(end: &ConnectionEnd) -> String {
    match end {
        ConnectionEnd::LayerEnded { end } => end.to_string(),
        ConnectionEnd::Failed { error } => {
            format!("it failed with {}: {}", error.code(), crate::report(error))
        }
        ConnectionEnd::Closed { code } => format!("closed here with {code}"),
        ConnectionEnd::DriverDropped => "its driver was dropped".to_owned(),
        ConnectionEnd::Panicked => "it panicked".to_owned(),
    }
}

/// `value`, which a dynamic table may take.
pub(crate) const fn allow<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

/// A field line with `value`, which has only characters of a field value.
pub(crate) fn field(name: FieldName, value: impl Into<Bytes>) -> FieldLine {
    FieldLine::with_default_indexing(
        name,
        FieldValue::new(value.into()).expect("the characters of a field value"),
    )
}
