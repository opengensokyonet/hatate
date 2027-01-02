# hatate_connection_datagram

HTTP Datagrams on the request streams of an HTTP/3 connection (RFC 9297).

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
hatate_connection_datagram = "0.1.0-alpha.1"
```

## Enabling datagrams

Use a QUIC layer that implements `DatagramLayer`. Include `hatate_connection_datagram::Part` after `Http` and set `Config::enabled()` on both endpoints. Once both advertise support, use `DatagramSend` and `DatagramReceive` on the corresponding request stream.

[API documentation](https://docs.rs/hatate_connection_datagram/0.1.0-alpha.1) · [hatate repository](https://github.com/opengensokyonet/hatate)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
