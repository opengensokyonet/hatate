# hatate_connection_extended_connect

Extended CONNECT negotiation and request handling for HTTP/3 (RFC 9220).

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2027-01-02`. The API may change.

## Installation

```toml
[dependencies]
hatate_connection_extended_connect = "0.1.0-alpha.1"
```

## Negotiating Extended CONNECT

Include `hatate_connection_extended_connect::Part` after `Http` and use `Settings::enabled()` on the server. On the client, check `ConnectProtocolExt::peer_enable_connect_protocol` before sending a request. If the peer settings are still pending, retry on the same stream once they arrive.

[API documentation](https://docs.rs/hatate_connection_extended_connect/0.1.0-alpha.1) · [hatate repository](https://github.com/opengensokyonet/hatate)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
