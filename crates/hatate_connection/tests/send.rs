//! The connection is `Send` when the layer and its streams are.
mod common;

use common::played;
use hatate_wire::Role;

fn assert_send<T: Send>(_: &T) {}

#[test]
fn the_driver_of_a_connection_is_send() {
    let mut played = played(Role::Server);
    assert_send(&played.driver);
    // Also once its calls have started, which hold the streams.
    played.settle();
    assert_send(&played.driver);
}
