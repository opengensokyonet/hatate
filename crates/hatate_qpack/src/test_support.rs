//! Constructors for literals whose lengths are known without waiting.
use crate::string_literal::StringLiteral;
use bytes::Buf;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use nitori_codec::{KnownLen, Widen};

/// Run a future that completes without waiting.
pub(crate) fn now<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the future waited"),
    }
}

/// A raw literal with the shortest length prefix.
pub(crate) fn raw<S: KnownLen<Length: Widen<u128>>, H>(bytes: S) -> StringLiteral<S, H> {
    StringLiteral::raw(bytes).expect("a test literal has a length")
}

/// A Huffman literal with the shortest length prefix.
pub(crate) fn huffman<S, H: Buf + Clone>(decoded: H) -> StringLiteral<S, H> {
    StringLiteral::huffman(decoded).expect("a test literal has a length")
}
