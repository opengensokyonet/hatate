# hatate_connection

HTTP/3 connection driver and request and response handles over a QUIC interface (RFC 9114).

**Early preview `0.1.0-alpha.1`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
hatate_connection = "0.1.0-alpha.1"
```

## Driving a connection

Build a `ConnectionCore` over a `QuicLayer` and put it in shared storage. Call `ConnectionDriver::new` before creating a `ConnectionHandle`. Keep polling the driver while the application uses the handle to open or accept requests.

[API documentation](https://docs.rs/hatate_connection/0.1.0-alpha.1) · [hatate repository](https://github.com/opengensokyonet/hatate)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
