//! A future whose output is turned into another type by a function pointer,
//! which gives it a type that can be named.
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, ready},
};

pin_project_lite::pin_project! {
    /// `future`, with its output passed through `map`.
    #[must_use = "futures do nothing unless polled"]
    pub struct Mapped<F, U>
    where
        F: Future,
    {
        #[pin]
        future: F,
        map: fn(F::Output) -> U,
    }
}

impl<F: Future, U> Mapped<F, U> {
    pub(crate) fn new(future: F, map: fn(F::Output) -> U) -> Self {
        Self { future, map }
    }
}

impl<F: Future, U> Future for Mapped<F, U> {
    type Output = U;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<U> {
        let this = self.project();
        let output = ready!(this.future.poll(cx));
        Poll::Ready((this.map)(output))
    }
}
