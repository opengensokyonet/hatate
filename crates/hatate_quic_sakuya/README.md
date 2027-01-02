# hatate_quic_sakuya

QUIC adapter for running hatate HTTP/3 over an established sakuya connection.

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
hatate_quic_sakuya = "0.1.0-alpha.1"
```

## Adapting a QUIC layer

Pass the established layer handle to `LayerAdapter::new` for ordinary HTTP/3. For HTTP Datagrams, use `LayerAdapter::try_with_datagrams` to check the local datagram limit and obtain the datagram handles. Pass the adapter to `hatate_connection` as its `QuicLayer`.

[API documentation](https://docs.rs/hatate_quic_sakuya/0.1.0-alpha.1) · [hatate repository](https://github.com/opengensokyonet/hatate)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
