//! The HTTP components in the ends made of one component for each protocol
//! part: the end lends its first component, and adds nothing.
use core::pin::Pin;

use nitori_call::Receiver;
use nitori_driver::id::{False, True};

use super::{
    receive::{HttpReceive, HttpReceiveView, LendHttpReceive},
    send::{HttpSend, HttpSendView, LendHttpSend},
};
use crate::{
    RequestStreamRole, SharedConnection,
    protocol::positions::ListSlot,
    stream_ends::{
        First, ReceiveEndFamily, SendEndFamily, StreamEndCapabilities, StreamEndParts,
        StreamEndView,
    },
};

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
