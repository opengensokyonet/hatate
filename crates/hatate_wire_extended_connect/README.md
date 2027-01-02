# hatate_wire_extended_connect

The SETTINGS_ENABLE_CONNECT_PROTOCOL setting for Extended CONNECT over HTTP/3 (RFC 9220).

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
hatate_wire_extended_connect = "0.1.0-alpha.1"
```

## Reading the server setting

Include `hatate_wire_extended_connect::Part` alongside `hatate_wire::Part` to recognize `SETTINGS_ENABLE_CONNECT_PROTOCOL` in a SETTINGS frame. A value of 1 allows the client to send Extended CONNECT requests. Use `hatate_connection_extended_connect` for request handling.

[API documentation](https://docs.rs/hatate_wire_extended_connect/0.1.0-alpha.1) · [hatate repository](https://github.com/opengensokyonet/hatate)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
