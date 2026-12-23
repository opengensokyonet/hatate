//! Something that happens in the middle of an operation.
use alloc::boxed::Box;
use core::cell::RefCell;

struct Armed {
    /// The operations on streams that come before the event.
    before: usize,
    event: Box<dyn FnOnce()>,
}

std::thread_local! {
    static ARMED: RefCell<Option<Armed>> = const { RefCell::new(None) };
}

/// An event right before one read or write of a stream of this thread, as
/// another thread could bring it while an operation of HTTP/3 runs. Dropping
/// this calls the event off.
#[must_use = "dropping this calls the event off"]
pub struct Interruption(());

impl Interruption {
    /// Has `event` happen once `before` more reads and writes began.
    pub fn after(before: usize, event: impl FnOnce() + 'static) -> Self {
        ARMED.set(Some(Armed {
            before,
            event: Box::new(event),
        }));
        Self(())
    }
}

impl Drop for Interruption {
    fn drop(&mut self) {
        ARMED.set(None);
    }
}

/// A read or a write of a stream begins, with nothing locked.
pub(super) fn operation_begins() {
    let due = ARMED.with_borrow_mut(|armed| {
        let waiting = armed.as_mut()?;
        if waiting.before == 0 {
            return armed.take();
        }
        waiting.before -= 1;
        None
    });
    if let Some(armed) = due {
        (armed.event)();
    }
}
