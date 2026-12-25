//! What an end looks for among its components: the first that has a
//! capability ([`StreamEndCapabilities`]).
use super::parts::StreamEndCapabilities;
use crate::protocol::positions::Query;

/// The component that names its connection.
pub enum Connected {}

impl<H: StreamEndCapabilities> Query<H> for Connected {
    type Out = H::HasConnection;
}

/// The component that receives items.
pub enum ReceivesItems {}

impl<H: StreamEndCapabilities> Query<H> for ReceivesItems {
    type Out = H::ProvidesReceiveItem;
}

/// The component that sends items.
pub enum SendsItems {}

impl<H: StreamEndCapabilities> Query<H> for SendsItems {
    type Out = H::ProvidesSendItem;
}
