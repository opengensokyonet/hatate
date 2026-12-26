//! The components of HTTP Datagrams in the ends of a request stream: how they
//! are found by what they can do, and what a complete end forwards to them.
use bytes::Bytes;
use hatate_connection::{
    ConnectionComposition, LookupBy, ReceiveEnd, RequestStreamRole, SendEnd, SharedConnection,
    TakeBy,
    protocol::stream_ends::{FindPartEnd, MatchCapability},
};
use nitori_call::Receiver;
use nitori_io::{ReceiveItem, SendItem};

use crate::{
    DatagramLimits, NoDatagramSemanticsError, Part,
    connection::{DatagramConnection, with_store},
    control::{
        DatagramControlError, DatagramLimitsAccess, HttpDatagramControl, StopReceivingDatagrams,
    },
    receive::{DatagramReceive, DatagramReceiver},
    send::{DatagramSend, DatagramSender},
};

/// A component that receives the datagrams of a request, or a complete
/// [`ReceiveEnd`], which does so through its component.
pub trait HttpDatagramReceiveComponent:
    Receiver<Family: ReceiveItem<Item = Bytes, Error = NoDatagramSemanticsError>>
    + StopReceivingDatagrams<Error = NoDatagramSemanticsError>
    + HttpDatagramControl
    + Unpin
{
    /// A copy, which receives for the same request.
    type ReceiverCopy: Receiver<
            Family: ReceiveItem<
                Item = Bytes,
                Metadata = <Self::Family as ReceiveItem>::Metadata,
                Error = NoDatagramSemanticsError,
            >,
        > + StopReceivingDatagrams<Error = NoDatagramSemanticsError>
        + Clone
        + Unpin;

    /// Makes a copy, for another task. This is not a use of the datagrams. The
    /// component is not exclusive again until the copies are gone.
    fn share_receiver(&mut self) -> Self::ReceiverCopy;

    /// How many datagrams of the request were dropped for want of room between
    /// the arrival of its stream and when the application was given it. On a
    /// client there are none.
    fn lost_before_accept(&self) -> u64;
}

/// A component that sends datagrams on a request, or a complete [`SendEnd`],
/// which does so through its component.
pub trait HttpDatagramSendComponent:
    Receiver<Family: SendItem<Bytes, (), Report = ()>>
    + DatagramLimitsAccess
    + HttpDatagramControl
    + Unpin
{
    /// A copy, which sends for the same request.
    type SenderCopy: Receiver<Family: SendItem<Bytes, (), Report = ()>>
        + DatagramLimitsAccess
        + Clone
        + Unpin;

    /// Makes a copy, for another task. This is not a use of the datagrams. The
    /// component is not exclusive again until the copies are gone.
    fn share_sender(&mut self) -> Self::SenderCopy;
}

impl<S: DatagramConnection> HttpDatagramReceiveComponent for DatagramReceive<S> {
    type ReceiverCopy = DatagramReceiver<S>;

    fn share_receiver(&mut self) -> DatagramReceiver<S> {
        self.copy()
    }
    fn lost_before_accept(&self) -> u64 {
        with_store(&self.connection, |store, _| {
            store.lost_before_accept(self.stream())
        })
    }
}

impl<S: DatagramConnection> HttpDatagramSendComponent for DatagramSend<S> {
    type SenderCopy = DatagramSender<S>;

    fn share_sender(&mut self) -> DatagramSender<S> {
        self.copy()
    }
}

/// Names the component that receives datagrams
/// ([`HttpDatagramReceiveComponent`]) among those of an end.
pub enum DatagramReceiveTag {}

/// Names the component that sends datagrams ([`HttpDatagramSendComponent`])
/// among those of an end.
pub enum DatagramSendTag {}

impl<C: HttpDatagramReceiveComponent> MatchCapability<C> for DatagramReceiveTag {}
impl<C: HttpDatagramSendComponent> MatchCapability<C> for DatagramSendTag {}

macro_rules! by_capability {
    ($(#[$docs:meta])+ $name:ident: $by:ident<$tag:ident>, $component:ident, $missing:literal) => {
        $(#[$docs])+
        #[diagnostic::on_unimplemented(message = $missing, label = "it has no such component")]
        pub trait $name<I>: $by<$tag, I, Item: $component> {}

        impl<E, I> $name<I> for E where E: $by<$tag, I, Item: $component> {}
    };
}
by_capability!(
    /// Borrows the component that receives datagrams from an end that has
    /// one, at the position `I`, which the compiler infers.
    LookupDatagramReceive: LookupBy<DatagramReceiveTag>,
    HttpDatagramReceiveComponent,
    "`{Self}` has no component that receives HTTP datagrams"
);
by_capability!(
    /// Takes the component that receives datagrams out of an end that has
    /// one, at the position `I`, which the compiler infers.
    TakeDatagramReceive: TakeBy<DatagramReceiveTag>,
    HttpDatagramReceiveComponent,
    "`{Self}` has no component that receives HTTP datagrams"
);
by_capability!(
    /// Borrows the component that sends datagrams from an end that has one, at
    /// the position `I`, which the compiler infers.
    LookupDatagramSend: LookupBy<DatagramSendTag>,
    HttpDatagramSendComponent,
    "`{Self}` has no component that sends HTTP datagrams"
);
by_capability!(
    /// Takes the component that sends datagrams out of an end that has one, at
    /// the position `I`, which the compiler infers.
    TakeDatagramSend: TakeBy<DatagramSendTag>,
    HttpDatagramSendComponent,
    "`{Self}` has no component that sends HTTP datagrams"
);

/// The protocol parts of the connection `S`.
type ProtocolOf<S> = <<S as SharedConnection>::Composition as ConnectionComposition>::Protocol;

macro_rules! forwards_control {
    ($end:ident) => {
        impl<S: DatagramConnection, R: RequestStreamRole> HttpDatagramControl for $end<S, R>
        where
            ProtocolOf<S>: FindPartEnd<S::Composition, Part>,
        {
            fn move_to_stream_queue(&self) -> Result<(), DatagramControlError> {
                self.part_end::<Part>().move_to_stream_queue()
            }
            fn disable_fallback(&self) -> Result<(), DatagramControlError> {
                self.part_end::<Part>().disable_fallback()
            }
            fn forbid_datagrams(&self) -> Result<(), DatagramControlError> {
                self.part_end::<Part>().forbid_datagrams()
            }
            fn close_datagrams(&self) -> Result<(), DatagramControlError> {
                self.part_end::<Part>().close_datagrams()
            }
        }
    };
}
forwards_control!(ReceiveEnd);
forwards_control!(SendEnd);

impl<S: DatagramConnection, R: RequestStreamRole> StopReceivingDatagrams for ReceiveEnd<S, R>
where
    ProtocolOf<S>: FindPartEnd<S::Composition, Part>,
{
    type Error = NoDatagramSemanticsError;

    fn stop_receiving(&self) -> Result<(), NoDatagramSemanticsError> {
        self.part_end::<Part>().stop_receiving()
    }
    fn drain(&self) -> Result<(), NoDatagramSemanticsError> {
        self.part_end::<Part>().drain()
    }
}

impl<S: DatagramConnection, R: RequestStreamRole> DatagramLimitsAccess for SendEnd<S, R>
where
    ProtocolOf<S>: FindPartEnd<S::Composition, Part>,
{
    type Error = <DatagramSend<S> as DatagramLimitsAccess>::Error;

    fn limits(&self) -> Result<Option<DatagramLimits>, Self::Error> {
        self.part_end::<Part>().limits()
    }
}

impl<S: DatagramConnection, R: RequestStreamRole> HttpDatagramReceiveComponent for ReceiveEnd<S, R>
where
    ProtocolOf<S>: FindPartEnd<S::Composition, Part>,
    Self: Receiver<
        Family: ReceiveItem<
            Item = Bytes,
            Metadata = <<DatagramReceive<S> as Receiver>::Family as ReceiveItem>::Metadata,
            Error = NoDatagramSemanticsError,
        >,
    >,
{
    type ReceiverCopy = DatagramReceiver<S>;

    fn share_receiver(&mut self) -> DatagramReceiver<S> {
        self.part_end_mut::<Part>().share_receiver()
    }
    fn lost_before_accept(&self) -> u64 {
        self.part_end::<Part>().lost_before_accept()
    }
}

impl<S: DatagramConnection, R: RequestStreamRole> HttpDatagramSendComponent for SendEnd<S, R>
where
    ProtocolOf<S>: FindPartEnd<S::Composition, Part>,
    Self: Receiver<Family: SendItem<Bytes, (), Report = ()>>,
{
    type SenderCopy = DatagramSender<S>;

    fn share_sender(&mut self) -> DatagramSender<S> {
        self.part_end_mut::<Part>().share_sender()
    }
}
