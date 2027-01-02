# hatate_wire

HTTP/3 frames, settings and unidirectional stream types (RFC 9114).

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2027-01-02`. The API may change.

## Installation

```toml
[dependencies]
hatate_wire = "0.1.0-alpha.1"
```

## Reading HTTP/3 streams

Start with `hatate_wire::Part` for HTTP/3 and QPACK. Add a part for each extension you want to recognize, then use `assert_claims_valid!` to check for conflicting or reserved values. On streams that carry frames, `FrameStream` checks each frame against the stream kind and endpoint role.

[API documentation](https://docs.rs/hatate_wire/0.1.0-alpha.1) · [hatate repository](https://github.com/opengensokyonet/hatate)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
