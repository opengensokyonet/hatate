//! Lets go of borrowed state before a panic goes on.
//!
//! An operation that unwinds while a lock is held poisons the lock, which the
//! host may then refuse to take, and what the operation leaves to do is done
//! while it unwinds, when a second panic aborts the process. With the `std`
//! feature, an operation catches the panic inside the borrow, and lets it go
//! on once nothing is borrowed and what it left is done.
use core::fmt;

#[cfg(test)]
mod tests;

/// A panic that was caught. Without the `std` feature there is none. Not
/// stable.
#[must_use = "the panic goes on only when it is resumed"]
pub struct Panic(
    #[cfg(feature = "std")] Payload,
    #[cfg(not(feature = "std"))] !,
    // Match the Send but non-Sync panic payload even when no panic is caught.
    #[cfg(not(feature = "std"))] core::marker::PhantomData<core::cell::Cell<()>>,
);

#[cfg(feature = "std")]
type Payload = alloc::boxed::Box<dyn core::any::Any + Send>;

impl Panic {
    /// Lets the panic go on. The panic hook does not run again.
    pub fn resume(self) -> ! {
        #[cfg(feature = "std")]
        std::panic::resume_unwind(self.0);
        #[cfg(not(feature = "std"))]
        match self.0 {}
    }
}

impl fmt::Debug for Panic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Panic").finish_non_exhaustive()
    }
}

/// Runs `op`, and gives its panic to a caller that resumes it. Without the
/// `std` feature a panic unwinds through this. Not stable.
///
/// # Errors
///
/// The panic of `op`.
pub fn catch<R>(op: impl FnOnce() -> R) -> Result<R, Panic> {
    // Unwind safe: the caller resumes the panic, and what `op` borrowed notes
    // for itself that it unwound.
    #[cfg(feature = "std")]
    return std::panic::catch_unwind(core::panic::AssertUnwindSafe(op)).map_err(Panic);
    #[cfg(not(feature = "std"))]
    Ok(op())
}

/// Things to do that may each run code of the application, which may panic.
/// The others are done all the same, and the first panic goes on after the
/// last of them. Without the `std` feature a panic unwinds through this, and
/// ends it. Not stable.
#[derive(Debug, Default)]
#[must_use = "the first panic goes on when this finishes"]
pub struct Steps(Option<Panic>);

impl Steps {
    /// None is done yet.
    pub const fn new() -> Self {
        Self(None)
    }

    /// Does `step`.
    pub fn run(&mut self, step: impl FnOnce()) {
        if let Err(panic) = catch(step) {
            self.0.get_or_insert(panic);
        }
    }

    /// Lets the first panic go on. In a destructor that runs while the thread
    /// unwinds, the panic that goes on already is the first, and a second one
    /// would abort the process.
    pub fn finish(self) {
        self.finish_with(Ok(()));
    }

    /// As [`finish`](Self::finish), after an operation that gave `output`
    /// before any step. When the panic of a step goes on, `output` is dropped
    /// before, as one more step.
    pub fn finish_with<R>(mut self, output: Result<R, Panic>) -> R {
        let output = output.unwrap_or_else(|panic| panic.resume());
        if self.0.is_none() {
            return output;
        }
        #[cfg(feature = "std")]
        if std::thread::panicking() {
            return output;
        }
        self.run(|| drop(output));
        match self.0 {
            Some(panic) => panic.resume(),
            None => unreachable!("no step takes the panic of another"),
        }
    }
}

// Compile in library builds too: the test-support dev-dependency enables std
// even for cargo test --no-default-features.
const _: fn() = panic_and_steps_are_send_but_not_sync;

fn panic_and_steps_are_send_but_not_sync() {
    fn send<T: Send>() {}
    send::<Panic>();
    send::<Steps>();

    // A Sync type would have two possible implementations for the inferred tag.
    trait Check<Tag> {
        fn check() {}
    }
    impl<T> Check<()> for T {}
    impl<T: Sync> Check<u8> for T {}
    <Panic as Check<_>>::check();
    <Steps as Check<_>>::check();
}

#[test]
fn panic_and_steps_keep_their_thread_traits() {
    panic_and_steps_are_send_but_not_sync();
}
