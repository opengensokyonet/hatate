# hatate

hatate implements HTTP/3 for Open Gensokyo Network, administratively supported by Starspun Works. It currently provides the QPACK field compression, the HTTP/3 wire format, an HTTP/3 connection over a QUIC interface, and the extensions for HTTP Datagrams, Extended CONNECT and WebTransport. For the early preview on crates.io, use version `0.1.0-alpha.1` of the packages listed below with Rust `nightly-2027-01-02`. The APIs are experimental and may change.

## Layout

Each package documents itself in its crate documentation; `cargo doc --workspace --no-deps --open` builds it.

| Package | What it is | `no_std` |
| --- | --- | --- |
| **QPACK** | | |
| [`crates/hatate_qpack`](crates/hatate_qpack/src/lib.rs) | QPACK field sections, field lines and instruction streams. | yes |
| **Wire format** | | |
| [`crates/hatate_wire`](crates/hatate_wire/src/lib.rs) | HTTP/3 frames, settings and unidirectional stream types, composed of parts. | yes |
| [`crates/hatate_wire_qpack`](crates/hatate_wire_qpack/src/lib.rs) | QPACK's entries in the HTTP/3 registries and its two streams. | yes |
| [`crates/hatate_wire_datagram`](crates/hatate_wire_datagram/src/lib.rs) | The wire part of HTTP Datagrams. | yes |
| [`crates/hatate_wire_extended_connect`](crates/hatate_wire_extended_connect/src/lib.rs) | The wire part of Extended CONNECT. | yes |
| [`crates/hatate_wire_web_transport`](crates/hatate_wire_web_transport/src/lib.rs) | The wire part of WebTransport over HTTP/3. | yes |
| **Connection** | | |
| [`crates/hatate_connection`](crates/hatate_connection/src/lib.rs) | An HTTP/3 connection as a nitori driver. | yes |
| [`crates/hatate_connection_datagram`](crates/hatate_connection_datagram/src/lib.rs) | HTTP Datagrams on the request streams of a connection. | yes |
| [`crates/hatate_connection_extended_connect`](crates/hatate_connection_extended_connect/src/lib.rs) | Extended CONNECT for a connection. | yes |
| [`crates/hatate_connection_web_transport`](crates/hatate_connection_web_transport/src/lib.rs) | WebTransport sessions on a connection. | yes |
| **QUIC** | | |
| [`crates/hatate_quic_sakuya`](crates/hatate_quic_sakuya/src/lib.rs) | The QUIC interface of a connection on an established layer of a sakuya connection. | no |

## Specifications

hatate implements the following RFCs and Internet-Drafts in its own code. Specifications that it uses only through other packages, such as the HTTP semantics of iku and the QUIC transport of sakuya, are not listed.

| Specification | Status | Packages | Notes |
| --- | --- | --- | --- |
| [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114) HTTP/3 | Implemented | `hatate_wire`, `hatate_connection` | Server push is not used: a server sends no PUSH_PROMISE, a client sends no MAX_PUSH_ID, and a push stream, PUSH_PROMISE or CANCEL_PUSH from the peer closes the connection. Requests can go in 0-RTT; the application decides which, and a client does not remember the settings of a server. |
| [RFC 9204](https://www.rfc-editor.org/rfc/rfc9204) QPACK: Field Compression for HTTP/3 | Implemented | `hatate_qpack`, `hatate_wire_qpack`, `hatate_connection` | The decoder with its dynamic table, and the encoder and decoder streams in both directions, are complete. The encoder references only entries the peer has acknowledged, so it never blocks a stream, and it sends no Duplicate instruction. QPACK string literals use the [RFC 7541](https://www.rfc-editor.org/rfc/rfc7541) prefixed integer and Huffman codecs re-exported from `iku_field_coding`. |
| [RFC 9220](https://www.rfc-editor.org/rfc/rfc9220) Bootstrapping WebSockets with HTTP/3 | Implemented | `hatate_wire_extended_connect`, `hatate_connection_extended_connect` | The SETTINGS_ENABLE_CONNECT_PROTOCOL setting and the Extended CONNECT request form. The WebSocket protocol itself is left to the application. |
| [RFC 9297](https://www.rfc-editor.org/rfc/rfc9297) HTTP Datagrams and the Capsule Protocol | Implemented | `hatate_wire_datagram`, `hatate_connection_datagram`, `hatate_connection`, `hatate_connection_web_transport` | HTTP Datagrams and the data stream of a request. The capsule format comes from iku, and capsules are read and written only on WebTransport sessions, which do not interpret DATAGRAM capsules. |
| [draft-ietf-webtrans-http3-17](https://datatracker.ietf.org/doc/draft-ietf-webtrans-http3/17/) WebTransport over HTTP/3 | In progress | `hatate_wire_web_transport`, `hatate_connection_web_transport` | Sessions support unidirectional and bidirectional streams, HTTP Datagrams, and drain and close capsules. The default limit is one. Once both endpoints advertise a nonzero initial flow-control limit, each can call `hatate_connection_web_transport::set_max_sessions` to allow concurrent sessions. GOAWAY leaves established sessions usable during shutdown. |

## Driving connections and sessions

Store a `ConnectionCore` in shared storage such as `Rc<RefCell<_>>`. Claim it with `ConnectionDriver::new(state.clone())` before calling `ConnectionHandle::new(state)`. Both constructors return a `Result`. Poll the driver for the lifetime of the connection. For an exclusively driven core, pass `nitori_sync::Exclusive::new(core)` to the same driver constructor.

A successful WebTransport handshake returns `Handshake::Established(core)`. Use `core.run_local()` for single-threaded delivery or `core.run_with(wrap)` to choose the storage. To claim roles individually, construct the optional reader before the driver and writers after it. Dropping a capsule value skips its unread bytes. Dropping the reader leaves the driver responsible for processing the remaining capsules.

The allocator-only packages enable `std` by default. Disable default features for a `no_std` build. The `test-util` feature of `hatate_connection` and `hatate_wire` exposes their test fixtures.

## Extension settings and browser interoperability

The default settings omit extended CONNECT, HTTP Datagrams and WebTransport. To advertise them, supply `hatate_connection_extended_connect::Settings::enabled()` on the server and `hatate_connection_datagram::Config::enabled()` and `hatate_connection_web_transport::Config::enabled()` on both endpoints. See the [connection setup](crates/hatate_connection_web_transport/src/lib.rs).

Use `LayerAdapter::try_with_datagrams` for a sakuya layer with datagrams. It checks for a nonzero local `max_datagram_frame_size` before obtaining the handles. `ConnectionCore::with_settings` returns a `Result` and checks the enabled extensions before building the connection. Advertising draft-17 `WT_ENABLED` also requires local `reset_stream_at`. Ordinary HTTP/3 uses `LayerAdapter::new` and `ConnectionCore::new`.

The [browser example](crates/hatate_quic_sakuya/examples/browser_interop.rs) serves both draft-17 and the draft-02/07 browser handshake. It advertises the two browser settings separately and checks the CONNECT protocol before declaring a session. For `webtransport-h3`, `Session::declare` requires `reset_stream_at`. For `webtransport`, the server explicitly calls `Session::declare_draft02` and uses plain resets, which can discard the stream header. A browser-only server without `reset_stream_at` leaves draft-17 `WT_ENABLED` unset. Both versions require HTTP datagrams and nonzero local and peer QUIC datagram limits. Extended CONNECT accepts one case-sensitive token for `:protocol`, so a value such as `webtransport-h3/1` is invalid.

The browser example is available in the repository and excluded from the crates.io package. With the development prerequisites below and OpenSSL 3, run from the repository root and open the printed loopback HTTP URL to run the six browser checks.

```sh
cargo run --locked -p hatate_quic_sakuya --example browser_interop
```

Append `-- --self-test-memory` to run over an in-memory QUIC network without a browser or listening sockets. The self-test exercises streams and datagrams with both protocol tokens, then checks a browser handshake with no client `reset_stream_at`.

## Development

Install [rustup](https://rustup.rs/) and Python 3. The repository pins `nightly-2027-01-02` with rustfmt, Clippy and the `x86_64-unknown-none` target in `rust-toolchain.toml`. Run commands from the repository root so rustup selects this toolchain. Nightly language features are required: `impl_trait_in_assoc_type` in most packages, and also `associated_type_defaults` in `hatate_connection`. The `no_std` packages are checked on `x86_64-unknown-none`.

Cargo resolves `nitori_snafu` (imported as `snafu`), nitori, iku, kasen and the published sakuya packages from crates.io. The tests, browser example and interoperability programs also use `sakuya_test_support` from a pinned Git revision of [sakuya](https://github.com/opengensokyonet/sakuya). Cargo fetches it automatically. The root and interoperability workspaces use `[patch]` to share the same crates.io versions of the sakuya libraries with the test helper.

The tests of `hatate_quic_sakuya` also use `nitori_crypto_aws_lc`, which builds aws-lc-rs from C sources and needs a C compiler and CMake, and on Windows x86-64 also NASM, or `AWS_LC_SYS_PREBUILT_NASM=1` in the environment to use the object files that come with aws-lc-sys.

From the repository root:

```sh
scripts/check.sh
```

It checks the locked Git revision of `sakuya_test_support` against `Cargo.toml` and checks formatting. It runs Clippy and workspace tests with default features and again with all features, runs doctests and builds the documentation with warnings denied. For each package whose `lib.rs` declares `no_std`, it also builds the package and runs Clippy without default features on `x86_64-unknown-none`. It runs every item even after a failure and exits 1 at the end if any failed. Cargo reads the usual environment variables, for example `CARGO_NET_OFFLINE=true`, `CARGO_BUILD_JOBS`, `RUST_TEST_THREADS` and `CARGO_TARGET_DIR`.

For local development, use `[patch.crates-io]` in an ignored `.cargo/config.toml` to try local checkouts of registry dependencies. Keep local overrides and the resulting lockfile changes out of commits.

## Fuzzing

The separate [verification/qpack-fuzz](verification/qpack-fuzz) workspace exercises the public QPACK APIs with cargo-fuzz and libFuzzer. The `integer` target compares decoding and byte consumption with a 128-bit reference calculation. The `huffman` target checks accepted wire encodings, segmented input and output bounds. The `field_line` target reads arbitrary wire sequences and constructs valid field lines to exercise the writer. The `section` target compares complete field sections, read against an empty table and against a dynamic table built from the input, with single-line decoding, an independent reconstruction of the Required Insert Count and Base, independent resolution of references and independent size accounting. The `decoder_instruction` target compares decoder-stream reads with a reference decoding, including padded integers and wire limits, and checks that each instruction written back gives its original bytes. The `encoder_instruction` target reads instructions from segmented input and compares them with in-memory decoding under wire and decoded limits, checks that each one written back gives its original bytes, and writes constructed insertions against independently encoded bytes, including padded integers and length prefixes, under limits taken from the input or derived from a table capacity. The `wire_frames` target walks a `FrameStream` of a request, control or push stream over segmented input and checks that every frame it reads completely is written back to the same bytes, including DATA, HEADERS, unknown frames, SETTINGS and PUSH_PROMISE. The `wire_received_frames` target walks the same streams with `next_frame` or `next_known_frame`, on a host that skips and on one that only reads, and checks the frames, the failure and its code against an independent reading of the stream, and that every frame written back whole gives its original bytes. The `wire_streams` target reads the start of unidirectional and bidirectional streams with `ReceivedUnidirectionalStream` and `ReceivedBidirectionalStream` from segmented input, and HTTP/3 datagrams, and checks both against an independent decoding of the first integer (and of the reserved and unknown frames and the first frame head after it) and against their written-back bytes. The `connection_head` target reads arbitrary field sections as the `Headers` of `hatate_connection` (request headers, response headers and trailers), as the reader of a request stream reads them, against the empty table and against a dynamic table built from the input, and checks that headers that were read have a section within the size limit by an independent count of their decoded lines, and that they write back, as the writer of a request stream writes them, to a section that reads as the same headers. The `encoder_dynamic` target drives two `ConnectionCore` instances over `MemoryLayer` with arbitrary `FieldIndexing` flags, table capacities, policies, concurrent streams and cancellations, checking QPACK dynamic table round-trips without panics or deadlocks. The `connection_streams` target runs one endpoint against a peer that keeps no rule: it opens, cuts, ends and resets control, QPACK, push and unknown streams, blocks requests on the dynamic table and withholds room for decoder instructions, and compares whether the connection goes on, its error code and the number of blocked requests with an independent model, as long as the bytes are not arbitrary. The `request_streams` target gives one endpoint requests, or responses to its own requests, from frames that are whole or cut, reads them by frames, as one data stream or by both in turn, with reads and readers dropped at any point, and compares the headers, each octet of content, and the end of each stream and of the connection with an independent reading of the frames. The `web_transport` target runs one endpoint, in either role, in a WebTransport session with a peer that keeps no rule: capsules that are whole, cut, malformed or arbitrary, responses of every kind, and data streams of this and other sessions before, during and after it. It compares the events, the end of the session, the codes on every stream and the content of the streams with an independent model. The `hostile_peer` target runs one endpoint, in either role, with extended CONNECT, HTTP Datagrams and WebTransport at once, and an application that serves, sends, holds and drops requests, against a peer that keeps no rule and repeats what it does thousands of times. It checks what has to hold whatever the peer does: the connection fails only with a code that the peer gave a reason for, a request that keeps the rules is answered as long as the connection lives, the memory for each stream and at rest is bounded, the end of a stream or of the connection wakes every task that waits on it, and nothing is left afterwards. The regular test suite also exhausts one- and two-octet Huffman payloads against an independent canonical-code decoder.

Cargo generates the lockfile of `verification/qpack-fuzz` locally. Its Git dependencies use the same versions and revisions as the root workspace. With the pinned nightly toolchain and cargo-fuzz installed, run these commands from the repository root to build all targets and replay the checked-in seeds once each.

```sh
set -e
fuzz_dir=verification/qpack-fuzz
cargo fuzz build --fuzz-dir "$fuzz_dir"
targets=$(cargo fuzz list --fuzz-dir "$fuzz_dir")
for target in $targets; do
    cargo fuzz run --fuzz-dir "$fuzz_dir" "$target" "$fuzz_dir/seeds/$target"/* -- -runs=1
done
```

For longer runs, use a writable corpus directory first so the checked-in seeds remain available for repeat runs.

```sh
fuzz_dir=verification/qpack-fuzz
for target in integer huffman field_line section decoder_instruction encoder_instruction wire_frames wire_received_frames wire_streams connection_head encoder_dynamic connection_streams request_streams web_transport hostile_peer; do
    mkdir -p "$fuzz_dir/corpus/$target"
    cargo fuzz run --fuzz-dir "$fuzz_dir" "$target" "$fuzz_dir/corpus/$target" "$fuzz_dir/seeds/$target" -- -max_total_time=60
done
```

To replay a saved input, pass its file path after the target, for example `cargo fuzz run --fuzz-dir verification/qpack-fuzz huffman verification/qpack-fuzz/seeds/huffman/rfc-host`.

## Interoperability

The separate [verification/h3-interop](verification/h3-interop) workspace has an HTTP/3 server and an HTTP/3 client that run hatate through `hatate_quic_sakuya` on the UDP endpoint of sakuya. It also has a WebTransport server and a WebTransport client, for the test cases of the runner's `webtransport.md`; they use one session at a time on a connection. All four read the environment that the [QUIC interop runner](https://github.com/quic-interop/quic-interop-runner) gives an implementation, for runs with other implementations, and a few variables of their own for runs without it, which [`src/environment.rs`](verification/h3-interop/src/environment.rs) and [`src/web_transport/environment.rs`](verification/h3-interop/src/web_transport/environment.rs) list. From the repository root, build them, and run the servers against the clients and the HTTP/3 server against curl:

```sh
cargo build --release --locked --manifest-path verification/h3-interop/Cargo.toml
verification/h3-interop/self-test.sh verification/h3-interop/target/release
```

The self-test needs OpenSSL's `openssl` and a curl with HTTP/3, `/usr/bin/curl` unless `CURL` names another.

Building the programs needs a C compiler and CMake for aws-lc-rs, as the tests of `hatate_quic_sakuya` do (see Development above).

See the [independent peer and Firefox checks](verification/h3-interop/README.md) for the bidirectional matrix and its pass criteria. `scripts/check.sh` does not build this workspace (CI runs Clippy and tests on it separately, and the on-demand interop workflow runs the external matrix), so build it and run its self-test after a change to an API it uses. Its lockfile is committed. Keep shared dependency versions, the `sakuya_test_support` revision and the sakuya patches in sync with the root `Cargo.toml`. Update both lockfiles when these dependencies change.

## License

The software and code examples are available under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT). The QPACK static table and the Huffman test vectors carry the IETF notices for [RFC 9204](crates/hatate_qpack/LICENSE-RFC9204) and [RFC 7541](crates/hatate_qpack/tests/LICENSE-RFC7541). Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
