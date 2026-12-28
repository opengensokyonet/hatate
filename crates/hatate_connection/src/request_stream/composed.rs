use nitori_driver::nitori_hetero::list::{List0, List1};

use super::{HttpReceive, HttpSend};
use crate::{
    ConnectionComposition, ReceiveEnd, RequestStreamRole, SendEnd, SharedConnection,
    protocol::stream_ends::{Component, ReceiveStart, SendStart, StreamEndsOf},
    stream_ends::StreamEndParts,
};

/// HTTP/3 puts an [`HttpReceive`] and an [`HttpSend`] in the ends.
pub enum HttpStreamEnds {}

impl<T: ConnectionComposition> StreamEndsOf<T, crate::Http> for HttpStreamEnds {
    type Receive<S, R>
        = List1<HttpReceive<S, R>>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    type Send<S, R>
        = List1<HttpSend<S, R>>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;

    fn receive<S, R>(start: &mut ReceiveStart<S>) -> List1<HttpReceive<S, R>>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        List1(HttpReceive::start(start), List0)
    }
    fn send<S, R>(start: &mut SendStart<S>) -> List1<HttpSend<S, R>>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        List1(HttpSend::start(start), List0)
    }
}

impl<S, R, P> SendEnd<S, R, P>
where
    S: SharedConnection,
    R: RequestStreamRole,
    P: StreamEndParts<S> + Component<S, crate::Http, Item = HttpSend<S, R>>,
{
    /// Whether this is the sending end of the request whose receiving end is
    /// `receive`: of the same stream of the same connection. Two connections
    /// can use the same stream identifier.
    ///
    /// The ends of opposite roles are no pair, and have different types:
    ///
    /// ```compile_fail,E0308
    /// # use std::{cell::RefCell, rc::Rc};
    /// use hatate_connection::{Client, ReceiveEnd, SendEnd, Server};
    /// # use hatate_connection::{ConnectionDriver, LayerChoices, test_support::MemoryLayer};
    /// # type Shared = Rc<RefCell<ConnectionDriver<LayerChoices<MemoryLayer>>>>;
    /// fn pair(send: &SendEnd<Shared, Client>, receive: &ReceiveEnd<Shared, Server>) -> bool {
    ///     send.is_paired_with(receive)
    /// }
    /// ```
    pub fn is_paired_with<Q>(&self, receive: &ReceiveEnd<S, R, Q>) -> bool
    where
        Q: StreamEndParts<S> + Component<S, crate::Http, Item = HttpReceive<S, R>>,
    {
        self.part::<crate::Http>()
            .is_paired_with(receive.part::<crate::Http>())
    }
}
