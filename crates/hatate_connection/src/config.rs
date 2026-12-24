//! Type choices and configuration for an HTTP/3 connection.
use core::{fmt, marker::PhantomData};

use nitori_buffer::record_queue::{
    IndexedRecordQueue, RecordQueue, WithByteCapacity, ring::RingRecordQueue,
};
use nitori_call::Receiver;
use nitori_io::{Combine, Read};
use sakuya_var_int::VarInt;

use crate::{
    EncoderEntryMeta,
    policy::{DynamicTablePolicy, NameListPolicy},
    quic::QuicLayer,
    reserved_values::{OneReservedSetting, ReservedValuePolicy},
};

/// Associated types that parameterize a [`ConnectionDriver`](crate::ConnectionDriver)
/// and its [`SharedConnection`](crate::SharedConnection).
///
/// Most callers can use [`LayerChoices<Y>`] for the default configuration,
/// [`LayerChoices<Y, P>`] to plug in a custom [`DynamicTablePolicy`], or
/// [`LayerChoices<Y, P, S>`] to also choose where the encoder's dynamic table
/// keeps the names and values of its entries. A fourth parameter selects
/// the state the decoder keeps for field origins, and a fifth the
/// [`ReservedValuePolicy`].
pub trait ConnectionChoices: 'static {
    /// The underlying QUIC layer. The reader combines metadata within
    /// fields and lends frames while retaining their headers in the stream.
    type Layer: QuicLayer<ReceiveStream: Receiver<Family: Read<Metadata: Combine + Clone + Unpin>>>
        + 'static;
    /// The QPACK encoder dynamic table policy.
    type EncoderPolicy: DynamicTablePolicy + 'static = NameListPolicy;
    /// Where the QPACK encoder dynamic table keeps its entries.
    ///
    /// The encoder copies the name and the value of a field it inserts into
    /// this queue, one record per entry, the name followed by the value, so
    /// that an entry holds nothing of the allocation its field arrived in. The
    /// queue is built for the table capacity negotiated with the peer, as its
    /// byte capacity, when the connection learns the capacity.
    ///
    /// Before an insertion evicts any entry, the encoder asks the queue,
    /// with [`fits_after_discard_front`](RecordQueue::fits_after_discard_front),
    /// whether the new entry fits once the entries to evict are discarded. If
    /// it does not, the encoder neither evicts nor inserts, leaves the table
    /// as it was, and writes the field as a literal.
    ///
    /// The default [`RingRecordQueue`] keeps the entries in one buffer that
    /// grows up to the table capacity; whenever the table has room for an
    /// entry, it takes the entry. A [`BlockRecordQueue`] counts each block in
    /// full, so its block size should not be larger than the table capacity
    /// (otherwise not even one entry is stored), and it reads a record by
    /// position in time linear in the number of its records, so that
    /// looking an entry up in the encoder slows down as the table holds more
    /// entries.
    ///
    /// A queue must answer `fits_after_discard_front` as
    /// [`push_with`](RecordQueue::push_with) would. One that does not can make
    /// the encoder stop inserting entries; it does not make it panic.
    ///
    /// [`BlockRecordQueue`]: nitori_buffer::record_queue::block::BlockRecordQueue
    type EncoderTableStorage: RecordQueue<Meta = EncoderEntryMeta>
        + IndexedRecordQueue
        + WithByteCapacity
        + 'static = RingRecordQueue<EncoderEntryMeta>;
    /// The [`DecoderOrigins`](crate::DecoderOrigins) implementation that
    /// attributes QPACK entries and fields to their sources. By default
    /// the decoder keeps no origin records or stream offsets.
    type DecoderOrigins: crate::DecoderOrigins<crate::quic::Metadata<Self::Layer>> + 'static = ();
    /// What the shared ends of a stream must allow, in a part that shares
    /// stream ends between the connection and the application, such as
    /// WebTransport: [`LocalShare`](nitori_sync::LocalShare),
    /// [`SendShare`](nitori_sync::SendShare) or
    /// [`SyncShare`](nitori_sync::SyncShare).
    ///
    /// The connection keeps one of the shared ends, so a connection that moves
    /// between threads needs at least `SendShare`, while one behind an
    /// `Rc<RefCell<…>>` needs no more than `LocalShare`. The default is the
    /// one that suits the layer ([`QuicLayer::DefaultShare`]).
    type StreamShare: 'static = <Self::Layer as QuicLayer>::DefaultShare;
    /// Which reserved settings and error codes this endpoint sends. The default
    /// sends one reserved setting; `()` sends nothing reserved.
    type ReservedValuePolicy: ReservedValuePolicy + 'static = OneReservedSetting;
}

/// A [`ConnectionChoices`] implementation pairing a QUIC layer `Y` with an
/// encoder dynamic table policy `P` (defaulting to [`NameListPolicy`]), the
/// storage `S` of the entries of the table (defaulting to a
/// [`RingRecordQueue`]), the decoder's state `D` for field origins
/// (defaulting to `()`), and the policy `V` for the reserved values to send
/// (defaulting to [`OneReservedSetting`]).
pub struct LayerChoices<
    Y,
    P = NameListPolicy,
    S = RingRecordQueue<EncoderEntryMeta>,
    D = (),
    V = OneReservedSetting,
>(PhantomData<Choice<Y, P, S, D, V>>);

/// What a [`LayerChoices`] names, without owning any of it.
type Choice<Y, P, S, D, V> = fn() -> (Y, P, S, D, V);

impl<Y, P, S, D, V> ConnectionChoices for LayerChoices<Y, P, S, D, V>
where
    Y: QuicLayer + 'static,
    crate::quic::Metadata<Y>: Combine + Clone + Unpin,
    P: DynamicTablePolicy + 'static,
    S: RecordQueue<Meta = EncoderEntryMeta> + IndexedRecordQueue + WithByteCapacity + 'static,
    D: crate::DecoderOrigins<crate::quic::Metadata<Y>> + 'static,
    V: ReservedValuePolicy + 'static,
{
    type Layer = Y;
    type EncoderPolicy = P;
    type EncoderTableStorage = S;
    type DecoderOrigins = D;
    type StreamShare = Y::DefaultShare;
    type ReservedValuePolicy = V;
}

/// The QUIC layer selected by `T`.
pub type LayerOf<T> = <T as ConnectionChoices>::Layer;

/// The QPACK encoder dynamic table policy selected by `T`.
pub type EncoderPolicyOf<T> = <T as ConnectionChoices>::EncoderPolicy;

/// The storage of the QPACK encoder dynamic table's entries selected by `T`.
pub type EncoderTableStorageOf<T> = <T as ConnectionChoices>::EncoderTableStorage;

/// The state selected by `T` for the QPACK decoder to track field origins.
pub type DecoderOriginsOf<T> = <T as ConnectionChoices>::DecoderOrigins;

/// The share requirement of stream ends selected by `T`.
pub type StreamShareOf<T> = <T as ConnectionChoices>::StreamShare;

/// The policy for the reserved values to send selected by `T`.
pub type ReservedValuePolicyOf<T> = <T as ConnectionChoices>::ReservedValuePolicy;

/// QPACK configuration for a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QpackConfig<P = NameListPolicy, D = ()> {
    /// Maximum dynamic table capacity the local encoder will negotiate,
    /// bounded further by the peer's `SETTINGS_QPACK_MAX_TABLE_CAPACITY`.
    pub encoder_table_capacity: VarInt,
    /// Policy controlling which fields the encoder inserts into its dynamic
    /// table and which entries its field sections refer to.
    pub encoder_policy: P,
    /// State for recording the origins of decoded fields. The connection
    /// takes ownership of it when it builds its QPACK tables.
    pub decoder_origins: D,
}

impl<P: Default, D: Default> Default for QpackConfig<P, D> {
    fn default() -> Self {
        Self {
            encoder_table_capacity: crate::MAXIMUM_TABLE_CAPACITY,
            encoder_policy: P::default(),
            decoder_origins: D::default(),
        }
    }
}

/// Configuration for a [`ConnectionDriver`](crate::ConnectionDriver) whose
/// type choices are `T`.
pub struct ConnectionConfig<T: ConnectionChoices> {
    /// QPACK configuration.
    pub qpack: QpackConfig<T::EncoderPolicy, T::DecoderOrigins>,
    /// Policy choosing the reserved settings and error codes to send.
    pub reserved_values: T::ReservedValuePolicy,
}

impl<T: ConnectionChoices> Clone for ConnectionConfig<T>
where
    T::EncoderPolicy: Clone,
    T::DecoderOrigins: Clone,
    T::ReservedValuePolicy: Clone,
{
    fn clone(&self) -> Self {
        Self {
            qpack: self.qpack.clone(),
            reserved_values: self.reserved_values.clone(),
        }
    }
}

impl<T: ConnectionChoices> fmt::Debug for ConnectionConfig<T>
where
    T::EncoderPolicy: fmt::Debug,
    T::DecoderOrigins: fmt::Debug,
    T::ReservedValuePolicy: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionConfig")
            .field("qpack", &self.qpack)
            .field("reserved_values", &self.reserved_values)
            .finish()
    }
}

impl<T: ConnectionChoices> PartialEq for ConnectionConfig<T>
where
    T::EncoderPolicy: PartialEq,
    T::DecoderOrigins: PartialEq,
    T::ReservedValuePolicy: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.qpack == other.qpack && self.reserved_values == other.reserved_values
    }
}

impl<T: ConnectionChoices> Eq for ConnectionConfig<T>
where
    T::EncoderPolicy: Eq,
    T::DecoderOrigins: Eq,
    T::ReservedValuePolicy: Eq,
{
}

impl<T: ConnectionChoices> Default for ConnectionConfig<T>
where
    T::EncoderPolicy: Default,
    T::DecoderOrigins: Default,
    T::ReservedValuePolicy: Default,
{
    fn default() -> Self {
        Self {
            qpack: QpackConfig::default(),
            reserved_values: T::ReservedValuePolicy::default(),
        }
    }
}
