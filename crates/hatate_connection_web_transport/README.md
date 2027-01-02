# hatate_connection_web_transport

WebTransport sessions, streams and datagrams over HTTP/3 (draft-ietf-webtrans-http3-17).

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2027-01-02`. The API may change.

## Installation

```toml
[dependencies]
hatate_connection_web_transport = "0.1.0-alpha.1"
```

## Starting a session

Include HTTP Datagrams and place `hatate_connection_web_transport::Part` after Extended CONNECT. Draft 17 requires QUIC datagrams and `reset_stream_at`. After `Handshake::Established(core)`, call `core.run_local()` for single-threaded delivery. Each connection supports one session at a time.

[API documentation](https://docs.rs/hatate_connection_web_transport/0.1.0-alpha.1) · [hatate repository](https://github.com/opengensokyonet/hatate)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
