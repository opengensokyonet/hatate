//! Type choices and configuration for an HTTP/3 connection.
use core::{fmt, marker::PhantomData};

use sakuya_var_int::VarInt;

use crate::{
    policy::{DynamicTablePolicy, NameListPolicy},
    quic::QuicLayer,
};

/// Associated types that parameterize a [`ConnectionDriver`](crate::ConnectionDriver)
/// and its [`SharedConnection`](crate::SharedConnection).
///
/// Most callers can use [`LayerChoices<Y>`] for the default configuration or
/// [`LayerChoices<Y, P>`] to plug in a custom [`DynamicTablePolicy`].
pub trait ConnectionChoices: 'static {
    /// The underlying QUIC layer.
    type Layer: QuicLayer + 'static;
    /// The QPACK encoder dynamic table insertion policy.
    type EncoderPolicy: DynamicTablePolicy + 'static = NameListPolicy;
}

/// A [`ConnectionChoices`] implementation pairing a QUIC layer `Y` with an
/// encoder dynamic table policy `P` (defaulting to [`NameListPolicy`]).
pub struct LayerChoices<Y, P = NameListPolicy>(PhantomData<fn() -> (Y, P)>);

impl<Y: QuicLayer + 'static, P: DynamicTablePolicy + 'static> ConnectionChoices
    for LayerChoices<Y, P>
{
    type Layer = Y;
    type EncoderPolicy = P;
}

/// The QUIC layer selected by `T`.
pub type LayerOf<T> = <T as ConnectionChoices>::Layer;

/// The QPACK encoder dynamic table policy selected by `T`.
pub type EncoderPolicyOf<T> = <T as ConnectionChoices>::EncoderPolicy;

/// QPACK configuration for a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QpackConfig<P = NameListPolicy> {
    /// Maximum dynamic table capacity the local encoder will negotiate,
    /// bounded further by the peer's `SETTINGS_QPACK_MAX_TABLE_CAPACITY`.
    pub encoder_table_capacity: VarInt,
    /// Policy controlling which fields the encoder inserts into its dynamic
    /// table.
    pub encoder_policy: P,
}

impl<P: Default> Default for QpackConfig<P> {
    fn default() -> Self {
        Self {
            encoder_table_capacity: crate::MAXIMUM_TABLE_CAPACITY,
            encoder_policy: P::default(),
        }
    }
}

/// Configuration for a [`ConnectionDriver`](crate::ConnectionDriver) whose
/// type choices are `T`.
pub struct ConnectionConfig<T: ConnectionChoices> {
    /// QPACK encoder configuration.
    pub qpack: QpackConfig<T::EncoderPolicy>,
}

impl<T: ConnectionChoices> Clone for ConnectionConfig<T>
where
    T::EncoderPolicy: Clone,
{
    fn clone(&self) -> Self {
        Self {
            qpack: self.qpack.clone(),
        }
    }
}

impl<T: ConnectionChoices> fmt::Debug for ConnectionConfig<T>
where
    T::EncoderPolicy: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionConfig")
            .field("qpack", &self.qpack)
            .finish()
    }
}

impl<T: ConnectionChoices> PartialEq for ConnectionConfig<T>
where
    T::EncoderPolicy: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.qpack == other.qpack
    }
}

impl<T: ConnectionChoices> Eq for ConnectionConfig<T> where T::EncoderPolicy: Eq {}

impl<T: ConnectionChoices> Default for ConnectionConfig<T>
where
    T::EncoderPolicy: Default,
{
    fn default() -> Self {
        Self {
            qpack: QpackConfig::default(),
        }
    }
}
