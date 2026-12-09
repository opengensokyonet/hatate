//! Constructors for literals whose lengths are known without waiting.
#![allow(dead_code)]
use bytes::Buf;
use hatate_qpack::string_literal::StringLiteral;
use nitori_codec::{KnownLen, Widen};

/// A raw literal with the shortest length prefix.
pub fn raw<S: KnownLen<Length: Widen<u128>>, H>(bytes: S) -> StringLiteral<S, H> {
    StringLiteral::raw(bytes).expect("a test literal has a length")
}

/// A Huffman literal with the shortest length prefix.
pub fn huffman<S, H: Buf + Clone>(decoded: H) -> StringLiteral<S, H> {
    StringLiteral::huffman(decoded).expect("a test literal has a length")
}
