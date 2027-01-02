# hatate_wire_web_transport

WebTransport over HTTP/3 settings, stream headers and error codes (draft-ietf-webtrans-http3-17).

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
hatate_wire_web_transport = "0.1.0-alpha.1"
```

## Identifying session streams

Add `hatate_wire_web_transport::Part` to recognize WebTransport settings and stream headers. The header starts with a stream type on a unidirectional stream or a signal on a bidirectional stream. In both cases the following CONNECT stream ID identifies the session.

[API documentation](https://docs.rs/hatate_wire_web_transport/0.1.0-alpha.1) · [hatate repository](https://github.com/opengensokyonet/hatate)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
