# HTTP/3 and WebTransport interoperability

Run these commands from the repository root. Use isolated test networks and
disposable file trees. The runner clients verify CertificateVerify with the
leaf key but skip chain, name and validity checks. Keep captures, temporary
keys and TLS key logs private.

## Profiles and evidence

| Endpoint | Protocol | What to check |
| --- | --- | --- |
| `hatate-interop-{client,server}` | QUIC v1, ALPN `h3`, WT off | HTTP/3 requests and byte-for-byte file transfers |
| `hatate-wt-interop-{client,server}` | [draft-ietf-webtrans-http3-17](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17), Extended CONNECT with `:protocol=webtransport-h3` | SETTINGS, HTTP Datagrams, `reset_stream_at`, application protocol selection and one session at a time |
| `browser_interop` server | draft-17 plus a separate draft-02/07 compatibility path | Look for `selected=` after CONNECT. The legacy token `webtransport` uses plain resets, which can discard stream headers. The draft02 response header appears only on request. |

The shared legacy token alone cannot identify a particular browser draft.
The runner endpoints never fall back to that token. A draft mismatch can
therefore fail the external handshake.

The four programs accept [runner variables](src/environment.rs) and
[WT variables](src/web_transport/environment.rs). Set `QLOGDIR` to a writable
directory and `SSLKEYLOGFILE` to a private file for development traces.
Both the example and the programs classify diagnostics by operation and
connection close reason. Look for `layer=transport` (UDP, QUIC, handshake
timeouts and idle timeouts), `layer=tls` (certificates and TLS alerts), `layer=h3`
(HTTP/3 startup, requests, frames, QPACK and `H3_DATAGRAM_ERROR`),
`layer=wt` (session, streams and WT datagrams)
and `layer=app` (arguments, files and payload checks). Normal closes also
carry a layer tag. Read the code and cause chain for the outcome.

## Local and browser checks

Use the [development toolchain](../../README.md#development), OpenSSL 3,
a curl with HTTP/3, Node.js 22+ and Firefox with WebDriver BiDi and WebTransport.
Set `FIREFOX` to choose a Firefox executable. Use the same lock file for every
run sharing the daemon, including runs from other checkouts. The example uses
`flock interop-peers/runner.lock` on a host with a shared `interop-peers`
directory. Set `LOCK` to its absolute path when that directory is elsewhere.

```bash
set -euo pipefail
V=verification/h3-interop
B=crates/hatate_quic_sakuya/examples/browser_interop
LOCK=${LOCK:-"$PWD/interop-peers/runner.lock"}
mkdir -p "$(dirname "$LOCK")" target
cargo test --locked --manifest-path "$V/Cargo.toml"
cargo test --locked -p hatate_quic_sakuya --example browser_interop
cargo build --locked --release --manifest-path "$V/Cargo.toml"
cargo build --locked --release -p hatate_quic_sakuya --example browser_interop
example=${CARGO_TARGET_DIR:-target}/release/examples/browser_interop
flock "$LOCK" "$V/self-test.sh" "${CARGO_TARGET_DIR:-$V/target}/release"
flock "$LOCK" "$example" --self-test-memory
flock "$LOCK" "$example" --self-test --quic-listen 127.0.0.1:0
flock "$LOCK" node "$B/check.cjs" "$example"
```

The shell test checks curl, transfer contents, both directions of WT close
capsules, diagnostics, qlogs and TLS key logs. The two Rust self-tests exercise
both CONNECT tokens and a handshake without reliable reset. Only the last
command starts a real browser. It uses ephemeral loopback ports, a temporary
Firefox profile and the page's certificate hash. All six checks must pass in
one run, including the reverse stream reply before FIN, both datagram sizes
and the server's close code `0x42` and reason. The script prints the browser
version and selected profile and fails after 90 seconds. For a manual run,
launch `flock "$LOCK" "$example"`, visit the printed HTTP URL and run all six
checks. Record the browser version and the server's selected profile.

## Independent peers

Follow the [runner prerequisites](../interop-runner/README.md#running-locally)
for Docker, Compose, tshark and Python 3.12 or 3.13. The fixed matrix runs
`http3` with quic-go and aioquic, then handshake and all six transfer cases
with ngtcp2. Each peer runs in each role, for four HTTP/3 and fourteen
WebTransport results. Use `ghcr.io/ngtcp2/ngtcp2-interop-webtransport:latest`
for WT. The HTTP/3 image is separate.

The tested `webtransport-go` (`martenseemann/webtransport-go-interop:latest`,
commit `dc0f064c`) and `flupke-webtransport`
(`peterdoornbosch/flupke-webtransport-interop:latest`) server images did not
advertise draft-17 `SETTINGS_WT_ENABLED` (`0x20b8933b`). The draft-17 client
requires that setting before sending CONNECT. Tags can move, so record image
IDs when comparing results.

Reuse the shell variables above. Check for active containers before taking
the lock. Leave other runs alone. Optionally export `RUNNER_REPO` as the
absolute path of an existing quic-interop-runner clone containing the
[pinned revision](../interop-runner/run.sh). The script clones into a fresh
output directory and registers the two endpoint images only in that copy.
The checkout always ends in `quic-interop-runner` so Docker Compose reuses
the same project name for the simulator's fixed subnets.

```bash
python3 -B "$V/test_external_matrix.py"
python3.12 -m venv target/runner-venv
target/runner-venv/bin/python -m pip install -r verification/interop-runner/requirements.txt
export PYTHON="$PWD/target/runner-venv/bin/python"
active=$(docker ps --format '{{.Names}}')
if grep -Eq '^(sim|server|client|iperf|iperf_server|iperf_client)$' <<<"$active"; then
    echo "Runner containers are active" >&2
    exit 1
fi
out=$(mktemp -d "$PWD/target/interop.XXXXXXXX")
(
    flock 9
    for profile in h3 wt; do
        docker build --target "$profile" -f verification/interop-runner/Dockerfile \
          -t "hatate-$profile-interop:runner" .
    done
    for image in martenseemann/quic-network-simulator martenseemann/quic-go-interop \
                 aiortc/aioquic-qns ghcr.io/ngtcp2/ngtcp2-interop-webtransport; do
        docker image inspect "$image:latest" >/dev/null 2>&1 || docker pull "$image:latest"
        docker image inspect --format '{{.Id}} {{.RepoDigests}}' "$image:latest"
    done
    "$V/external_matrix.py" run "$out/matrix"
) 9>"$LOCK" 2>&1 | tee "$out/run.log"
"$V/external_matrix.py" check "$out/matrix"
```

The `check` command works offline. It requires every expected result to be
`succeeded`. Missing directions, unsupported cases, invalid JSON and duplicate
cases fail. Inspect `matrix/{quic,webtransport}/logs/<server>_<client>/` for
individual failures. The runner checks negotiation and transferred files.
Use the local capsule checks and the browser close assertion for explicit
close evidence. A connection-only close is logged separately. This matrix
does not exercise controlled loss, reordering, duplication, path MTU changes
or migration.
