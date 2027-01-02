# hatate_wire_datagram

HTTP/3 datagram payloads and the SETTINGS_H3_DATAGRAM setting (RFC 9297).

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
hatate_wire_datagram = "0.1.0-alpha.1"
```

## Reading a datagram

Add `hatate_wire_datagram::Part` to the wire parts to recognize `SETTINGS_H3_DATAGRAM`. Pass a complete QUIC DATAGRAM payload to `read_datagram` to separate the Quarter Stream ID from the HTTP Datagram Payload. Use `write_datagram` to encode both fields.

[API documentation](https://docs.rs/hatate_wire_datagram/0.1.0-alpha.1) · [hatate repository](https://github.com/opengensokyonet/hatate)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
