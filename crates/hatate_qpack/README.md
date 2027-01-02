# hatate_qpack

QPACK field sections and instruction streams for HTTP/3 (RFC 9204).

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2027-01-02`. The API may change.

## Installation

```toml
[dependencies]
hatate_qpack = "0.1.0-alpha.1"
```

## Reading a field section

Use `section::read_section` with the decoded prefix, remaining bytes and dynamic table to resolve field names and values. For individual representations, use `field_line::read_field_line`. Dynamic references remain relative to the Base, and `field_line::write_field_line` preserves the original encoding.

[API documentation](https://docs.rs/hatate_qpack/0.1.0-alpha.1) · [hatate repository](https://github.com/opengensokyonet/hatate)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. The QPACK static table and Huffman test vectors carry the IETF notices for [RFC 9204](LICENSE-RFC9204) and [RFC 7541](tests/LICENSE-RFC7541). Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
