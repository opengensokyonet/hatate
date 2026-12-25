//! The HTTP components in the ends made of one component for each protocol
//! part: how the connection makes them, and how the end lends its first
//! component, to which it adds nothing.
use core::pin::Pin;

use nitori_call::Receiver;
use nitori_driver::id::{False, True};

use super::{
    receive::{HttpReceive, HttpReceiveView, LendHttpReceive},
    send::{HttpSend, HttpSendView, LendHttpSend},
};
use crate::{
    ConnectionComposition, ReceiveEnd, RequestStreamRole, SendEnd, SharedConnection,
    protocol::{
        positions::ListSlot,
        stream_ends::{ReceiveStart, SendStart, StreamEndsOf},
    },
    stream_ends::{
        First, ReceiveEndFamily, SendEndFamily, StreamEndCapabilities, StreamEndParts,
        StreamEndView,
    },
};

/// HTTP/3 puts an [`HttpReceive`] and an [`HttpSend`] in the ends.
pub enum HttpStreamEnds {}

impl<T: ConnectionComposition> StreamEndsOf<T> for HttpStreamEnds {
    type Receive<S, R>
        = HttpReceive<S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;
    type Send<S, R>
        = HttpSend<S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole;

    fn receive<S, R>(start: &mut ReceiveStart<S>) -> HttpReceive<S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        HttpReceive::start(start)
    }
    fn send<S, R>(start: &mut SendStart<S>) -> HttpSend<S, R>
    where
        S: SharedConnection<Choices = T::Choices, Composition = T>,
        R: RequestStreamRole,
    {
        HttpSend::start(start)
    }
}

impl<S, R, P> SendEnd<S, R, P>
where
    S: SharedConnection,
    R: RequestStreamRole,
    P: StreamEndParts<S> + ListSlot<First, Item = HttpSend<S, R>>,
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
        Q: StreamEndParts<S> + ListSlot<First, Item = HttpReceive<S, R>>,
    {
        self.parts().slot().is_paired_with(receive.parts().slot())
    }
}

/// The family of the first of the components `P`.
type FirstFamily<P> = <<P as ListSlot<First>>::Item as Receiver>::Family;

macro_rules! http_component {
    ($component:ident $view:ident; $lend:ident $lent:ident; $family:ident) => {
        impl<S: SharedConnection, R: RequestStreamRole> StreamEndCapabilities for $component<S, R> {
            type ProvidesReceiveItem = False;
            type ProvidesSendItem = False;
            type HasConnection = True;
        }

        /// HTTP/3 is the first protocol part of a connection, so its component
        /// is the first of an end.
        impl<S, R, P> $lend for $family<S, R, P>
        where
            S: SharedConnection,
            R: RequestStreamRole,
            P: StreamEndParts<S> + ListSlot<First, Item: Receiver<Family: $lend> + Unpin>,
        {
            type Connection = <FirstFamily<P> as $lend>::Connection;
            type Role = <FirstFamily<P> as $lend>::Role;

            fn $lent<'v>(view: StreamEndView<'v, P>) -> $view<'v, Self::Connection, Self::Role>
            where
                Self: 'v,
            {
                FirstFamily::<P>::$lent(Pin::new(view.into_first()).view())
            }
        }
    };
}
http_component!(HttpReceive HttpReceiveView; LendHttpReceive http_receive; ReceiveEndFamily);
http_component!(HttpSend HttpSendView; LendHttpSend http_send; SendEndFamily);
