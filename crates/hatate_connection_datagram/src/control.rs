//! Who answers for the datagrams of a request, and until when they come.
//!
//! [RFC 9297 §2] has an endpoint abort a request that receives a datagram and
//! has no datagram semantics. The connection does that for a request as soon as
//! it can tell, unless the application or a protocol answers for the request
//! ([`HttpDatagramControl`]).
//!
//! [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
use hatate_connection::{
    ConnectionHandle, ConnectionLoan,
    error::{ConnectionEnd, ConnectionEndedError},
    quic::StreamId,
};
use nitori_driver::nitori_hetero::list_pat;
use snafu::Snafu;

use crate::{
    DatagramLimits, NoDatagramSemanticsError,
    connection::{DatagramConnection, MetadataOf, lend_datagrams, with_store},
    receive::DatagramReceive,
    send::DatagramSend,
    store::{DatagramStore, Effects, ForbidOutcome},
};

/// Decides who answers for the datagrams of a request.
///
/// At first the connection does, and the datagrams that come wait in a buffer
/// that all requests share. An ordinary request and a CONNECT without
/// `:protocol` have no datagram semantics, which the connection notes when the
/// head of the request is read or sent. A later head takes the place of an
/// earlier one, until a datagram aborted the request.
///
/// Whether an extended CONNECT has datagram semantics depends on its protocol,
/// and the connection leaves that to the application. No response decides it:
/// each is written or read as usual, also after a datagram came.
///
/// - An application that does not know the protocol calls
///   [`forbid_datagrams`](Self::forbid_datagrams), and then responds with 501
///   ([RFC 9220 §3]). If a datagram came before, the call aborts the request,
///   and the response is not written ([RFC 9297 §2]). Otherwise the response is
///   written, and a datagram that comes later aborts the request while its
///   receiving side is open.
/// - An application that knows the protocol, and refuses this request, only
///   responds, such as with 403. It has no need to call
///   [`close_datagrams`](Self::close_datagrams) first: the datagrams that came
///   are dropped with the receiving component and its copies, and until then
///   take no more room than [`Config`](crate::Config) allows.
///
/// ```
/// # use std::{cell::RefCell, rc::Rc};
/// # use hatate_connection::{
/// #     ConnectionDriver, Http, LayerChoices, PseudoHeaders, test_support::MemoryLayer,
/// # };
/// # use hatate_connection_extended_connect::Headers;
/// # use iku_semantics::{
/// #     field::{FieldIndexing, FieldSection, WithIndexing},
/// #     status::StatusCode,
/// # };
/// use hatate_connection::{HeadersFrame, SendEnd, Server};
/// use hatate_connection_datagram::{HttpDatagramControl as _, Part};
/// use nitori_codec::EncodeInto as _;
/// # struct Mine;
/// # hatate_connection::composition!(
/// #     impl for Mine: LayerChoices<MemoryLayer>,
/// #     [Http, hatate_connection_extended_connect::Part, Part]
/// # );
/// # type Shared = Rc<RefCell<ConnectionDriver<Mine>>>;
/// # fn response(status: u16) -> Headers {
/// #     Headers {
/// #         pseudo: PseudoHeaders::Response(WithIndexing {
/// #             value: StatusCode::new(status).unwrap(),
/// #             indexing: FieldIndexing::Allow,
/// #         }),
/// #         fields: FieldSection::new(),
/// #     }
/// # }
///
/// /// The server does not know the protocol of the request.
/// async fn not_implemented(mut writer: SendEnd<Shared, Server>) {
///     // This fails if the application used the datagrams, which it did not.
///     let _ = writer.part::<Part>().forbid_datagrams();
///     // This fails with `DatagramWithoutSemantics` if a datagram came.
///     if HeadersFrame(response(501)).encode_into(writer.part_mut::<Http>()).await.is_ok() {
///         // A writer that is dropped before this resets the response.
///         let _ = writer.take::<Http>().value.finish();
///     }
/// }
///
/// /// The server knows the protocol, and does not allow this request.
/// async fn forbidden(mut writer: SendEnd<Shared, Server>) {
///     if HeadersFrame(response(403)).encode_into(writer.part_mut::<Http>()).await.is_ok() {
///         let _ = writer.take::<Http>().value.finish();
///     }
/// }
/// ```
///
/// The connection stops answering for the request when datagrams are used in
/// either direction, or on [`disable_fallback`](Self::disable_fallback). It is
/// then up to the application to abort a request without datagram semantics.
/// The other requirements on datagrams stay with the connection
/// ([RFC 9297 §2.1]).
///
/// Both ends of a stream decide about the same request. The copies of a
/// component do not have this.
///
/// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
/// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
pub trait HttpDatagramControl {
    /// Has the datagrams wait in a queue of their own from now on, those that
    /// wait already included, so that other requests do not displace them. This
    /// is neither a use of the datagrams nor a decision about the request.
    ///
    /// # Errors
    ///
    /// [`DatagramControlError::WithoutSemantics`].
    fn move_to_stream_queue(&self) -> Result<(), DatagramControlError>;

    /// The application answers for the datagrams of the request from now on.
    /// They wait where they did, and this is not a use of them.
    ///
    /// This is for a request that the head would show to have no datagram
    /// semantics, such as a GET to which an extension gives some, and is called
    /// before the head is read or written. For an extended CONNECT whose head is
    /// known there is no need: the connection finds nothing by itself, and this
    /// only has [`forbid_datagrams`](Self::forbid_datagrams) fail.
    ///
    /// # Errors
    ///
    /// [`DatagramControlError::WithoutSemantics`].
    fn disable_fallback(&self) -> Result<(), DatagramControlError>;

    /// The request has no datagram semantics. It is aborted with
    /// H3_DATAGRAM_ERROR if a datagram came for it, and when one comes
    /// ([RFC 9297 §2]). This is what an application says of an extended CONNECT
    /// whose protocol it does not know, before it responds. To refuse a request
    /// whose protocol it knows, it does not call this.
    ///
    /// # Errors
    ///
    /// Every variant of [`DatagramControlError`] but
    /// [`WithoutSemantics`](DatagramControlError::WithoutSemantics), which is
    /// what this asks for. A connection that ended comes before the others.
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    fn forbid_datagrams(&self) -> Result<(), DatagramControlError>;

    /// Ends datagrams in both directions, for all copies, and drops those that
    /// wait and those that still come. The stream itself goes on, and no datagram
    /// aborts it. This is for a request that has datagram semantics and goes on
    /// without datagrams; for one that has none, call
    /// [`forbid_datagrams`](Self::forbid_datagrams). To refuse a request whose
    /// protocol the application knows, neither is needed.
    ///
    /// This is a use of the datagrams: before the head of the request is known,
    /// the application takes it on itself that the request has datagram
    /// semantics. To leave that to the connection, call
    /// [`move_to_stream_queue`](Self::move_to_stream_queue) instead.
    ///
    /// # Errors
    ///
    /// [`DatagramControlError::WithoutSemantics`].
    fn close_datagrams(&self) -> Result<(), DatagramControlError>;
}

/// Why something could not be decided about the datagrams of a request.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum DatagramControlError {
    /// The request has no datagram semantics.
    #[snafu(transparent)]
    WithoutSemantics {
        /// That it has none.
        source: NoDatagramSemanticsError,
    },
    /// Datagrams of the request were already used or stopped, so it cannot be
    /// said to have no datagram semantics.
    #[snafu(display("the datagrams of the request were already used"))]
    AlreadyOpen,
    /// The application already answers for the request, so the connection
    /// cannot: it said so with
    /// [`disable_fallback`](HttpDatagramControl::disable_fallback), or took the
    /// raw stream before the head of the request was known.
    #[snafu(display("the connection no longer answers for the request"))]
    AlreadyAppManaged,
    /// The connection has ended, and can abort nothing.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
}

/// Stops the receiving direction of datagrams. Each operation is a use of the
/// datagrams: before the head of the request is known, the application takes
/// it on itself that the request has datagram semantics. To leave that to the
/// connection, call [`HttpDatagramControl::move_to_stream_queue`] instead.
pub trait StopReceivingDatagrams {
    /// Why it could not be stopped.
    type Error;

    /// Takes no more datagrams. Those that wait can still be received.
    ///
    /// # Errors
    ///
    /// The request has no datagram semantics.
    fn stop_receiving(&self) -> Result<(), Self::Error>;

    /// Takes no more datagrams, and drops those that wait.
    ///
    /// # Errors
    ///
    /// The request has no datagram semantics.
    fn drain(&self) -> Result<(), Self::Error>;
}

/// Tells how large the datagrams of a request may be. This is not a use of
/// them.
pub trait DatagramLimitsAccess {
    /// Why the limits cannot be told.
    type Error;

    /// How large the payload of an HTTP datagram may be, or `None` if the peer
    /// takes no datagrams. During 0-RTT it can still grow.
    ///
    /// # Errors
    ///
    /// The connection or its layer has ended.
    fn limits(&self) -> Result<Option<DatagramLimits>, Self::Error>;
}

fn forbid<S: DatagramConnection>(
    connection: &ConnectionHandle<S>,
    stream: StreamId,
) -> Result<(), DatagramControlError> {
    /// What became of it, and how the connection ended if it did.
    struct Forbade {
        outcome: ForbidOutcome,
        end: Option<ConnectionEnd>,
    }

    let forbid = |store: &mut DatagramStore<MetadataOf<S>>, effects: &mut Effects| {
        store.forbid(stream, effects)
    };
    let Forbade { outcome, end } = lend_datagrams(connection, |loan| match loan {
        ConnectionLoan::Live(list_pat![datagrams, _, _]) => Forbade {
            outcome: datagrams.with_store(forbid),
            end: None,
        },
        ConnectionLoan::Ended(ended) => Forbade {
            outcome: ended.kept.with_store(forbid),
            end: Some(ended.end),
        },
    });
    match (outcome, end) {
        (ForbidOutcome::Forbidden, _) => Ok(()),
        (_, Some(end)) => Err(ConnectionEndedError { end }.into()),
        (ForbidOutcome::AlreadyOpen, None) => Err(DatagramControlError::AlreadyOpen),
        (ForbidOutcome::AlreadyAppManaged, None) => Err(DatagramControlError::AlreadyAppManaged),
        (ForbidOutcome::ConnectionEnded, None) => {
            // invariant: a store ends only as it leaves the tree.
            unreachable!("the store of a connection that lives has not ended")
        }
    }
}

macro_rules! controls {
    ($component:ident) => {
        impl<S: DatagramConnection> HttpDatagramControl for $component<S> {
            fn move_to_stream_queue(&self) -> Result<(), DatagramControlError> {
                with_store(&self.connection, |store, _| {
                    store.move_to_stream_queue(self.stream())
                })?;
                Ok(())
            }
            fn disable_fallback(&self) -> Result<(), DatagramControlError> {
                with_store(&self.connection, |store, _| {
                    store.disable_fallback(self.stream())
                })?;
                Ok(())
            }
            fn forbid_datagrams(&self) -> Result<(), DatagramControlError> {
                forbid(&self.connection, self.stream())
            }
            fn close_datagrams(&self) -> Result<(), DatagramControlError> {
                with_store(&self.connection, |store, effects| {
                    store.close(self.stream(), true, effects)
                })?;
                Ok(())
            }
        }
    };
}
controls!(DatagramReceive);
controls!(DatagramSend);
