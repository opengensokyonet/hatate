//! Validate the local settings before creating the connection tree.
use super::*;
use crate::{
    ConnectionConfig,
    protocol::{CheckTransport, PartLocals, StartedParts, start_parts},
    quic::{LocalTransportError, QuicLayer},
    reserved_values::distinct_settings,
};
use hatate_wire::settings::{Setting, UnknownSetting};

impl<T: ConnectionComposition> ConnectionCore<T> {
    /// Returns the defaults for every part. Use [`PartLocals::part_mut`]
    /// to configure one part before calling [`Self::with_settings`].
    pub fn default_locals() -> PartLocals<T> {
        PartLocals::default()
    }
    /// A connection of an endpoint in `role` on `layer` with default
    /// [`ConnectionConfig`], which opens its control and QPACK streams and
    /// accepts the peer's when first polled.
    pub fn new(layer: LayerOf<T::Choices>, role: Role) -> Self
    where
        crate::EncoderPolicyOf<T::Choices>: Default,
        crate::DecoderOriginsOf<T::Choices>: Default,
        ReservedValuePolicyOf<T::Choices>: Default,
    {
        Self::with_config(layer, role, ConnectionConfig::default())
    }

    /// A connection of an endpoint in `role` on `layer` with `config`.
    pub fn with_config(
        layer: LayerOf<T::Choices>,
        role: Role,
        config: ConnectionConfig<T::Choices>,
    ) -> Self {
        Self::build(
            layer,
            role,
            config,
            start_parts::<T>(Self::default_locals(), role),
        )
    }

    /// Start a connection with the parameters of its protocol parts.
    ///
    /// `local` holds the [`PartStart::Local`] of every part, in the order
    /// of the composition's parts, and `HTTP/3` itself takes `()`. Each part
    /// fills its settings from its parameters and the `role` of this
    /// endpoint; the SETTINGS frame holds the settings of HTTP/3 followed by
    /// those of the parts, in the order of the parts, and the reserved ones
    /// that the [`ReservedValuePolicy`] of `config` gives. A part that fills no
    /// slot, such as extended CONNECT on a client, adds no setting. A part
    /// that brings a driver part builds it from its share of its parameters
    /// ([`PartStart::DriverArgs`]).
    ///
    /// # Errors
    ///
    /// Returns the first missing local transport parameter or layer failure
    /// before building the driver, its stream state or extension queues.
    ///
    /// [`ReservedValuePolicy`]: crate::ReservedValuePolicy
    /// [`PartStart::Local`]: crate::protocol::PartStart::Local
    /// [`PartStart::DriverArgs`]: crate::protocol::PartStart::DriverArgs
    pub fn with_settings(
        layer: LayerOf<T::Choices>,
        role: Role,
        config: ConnectionConfig<T::Choices>,
        local: PartLocals<T>,
    ) -> Result<Self, LocalTransportError<<LayerOf<T::Choices> as QuicLayer>::Error>> {
        T::Protocol::check_transport(&layer, &local.0)?;
        Ok(Self::build(
            layer,
            role,
            config,
            start_parts::<T>(local, role),
        ))
    }

    fn build(
        layer: LayerOf<T::Choices>,
        role: Role,
        config: ConnectionConfig<T::Choices>,
        parts: StartedParts<T>,
    ) -> Self {
        let StartedParts {
            mut settings,
            driver_args,
        } = parts;
        let mut reserved_values = config.reserved_values;
        settings
            .frame
            .extend(distinct_settings(&mut reserved_values).into_iter().map(
                |(identifier, value)| Setting::Unknown(UnknownSetting::reserved(identifier, value)),
            ));
        let wakes = Wakes::of_connection();
        let start = ConnectionStart::new(
            layer.clone(),
            role,
            config.qpack,
            settings.frame,
            reserved_values,
            wakes.sibling(),
        );
        Self {
            local_settings: settings.table,
            layer: Some(layer),
            tree: None,
            host: DriverHost::new(
                Driver::new(
                    NoClock,
                    start,
                    T::Driver::driver_args(driver_args),
                    WakePriority::Ordinary,
                ),
                Lifecycle::default(),
            ),
            role,
            queues: Queues::default(),
            released: Kept::new(wakes),
            parts_later: false,
            entered: false,
            held: 0,
            unwound: false,
        }
    }
}
