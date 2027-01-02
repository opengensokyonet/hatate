# hatate_wire_qpack

QPACK settings, stream types, error codes and critical streams for HTTP/3 (RFC 9204).

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2027-01-02`. The API may change.

## Installation

```toml
[dependencies]
hatate_wire_qpack = "0.1.0-alpha.1"
```

## Handling QPACK streams

Use the `stream` module to handle the encoder and decoder streams as critical HTTP/3 streams. It builds on the instruction codecs in `hatate_qpack`. The base `hatate_wire::Part` already includes the QPACK registry entries.

[API documentation](https://docs.rs/hatate_wire_qpack/0.1.0-alpha.1) · [hatate repository](https://github.com/opengensokyonet/hatate)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
