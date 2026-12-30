# interop-runner

Runs of the [QUIC Interop Runner](https://github.com/quic-interop/quic-interop-runner)
between hatate (HTTP/3 and WebTransport on sakuya) and other implementations,
through the runner's network simulator, with hatate's endpoint images built from
this repository. The `Interop runner` workflow runs on demand
(`workflow_dispatch`); it does not gate pushes, and a failed test case does not
fail the workflow. Nothing in this directory is a member of the hatate Cargo
workspace (the endpoint binaries live in the standalone workspace
`verification/h3-interop/`).

hatate is not in the runner's public matrix: its endpoint images are built
inside the workflow, kept as artifacts of the run for a day and pushed to no
registry, and hatate is added to `implementations_quic.json` and
`implementations_webtransport.json` only in the workflow's checkout of the
runner.

`run.sh` pins `quic-interop-runner` at commit
`f4d1e9350e24e394cf0d795908a1ef4a041e4a77` (2026-11-10), matching sakuya's
interop runner. When bumping `RUNNER_COMMIT`, check that the patch anchors in
`pages.py` and the Python dependencies in `requirements.txt` still match.

## Results

- **The workflow run's summary**: one Markdown matrix per protocol that ran
  (HTTP/3 and/or WebTransport), split into hatate as the server and hatate as
  the client, with one row per peer and one column per test case: ✓ passed, ✗
  failed (with the test case's log directory `<server>_<client>/<test case>`),
  – unsupported (the program ended with exit code 127), ? no result. The peers'
  image digests are listed with each matrix.
- **The artifacts of the run**:
  - `runner-logs-quic-<shard>` and `runner-logs-webtransport-<peer>`: the
    runner's full logs of every test case it ran, including the simulator's
    packet captures and TLS key logs (kept for 14 days).
  - `runner-results-quic-<shard>` and `runner-results-webtransport-<peer>`:
    the runner's JSON results and size-capped web logs (kept for 14 days).
  - `runner-pages`: a static preview of the runner's web pages for this run
    with protocol switching between HTTP/3 and WebTransport (kept for 7 days;
    not published to a public site yet).

## Protocols, peers, and test cases

### HTTP/3 (`PROTOCOL=quic`)

In the runner's `--protocol quic` suite, only `http3` uses HTTP/3 (ALPN `h3`);
all other test cases use HTTP/0.9 (`hq-interop`), which sakuya's own interop
workflow already covers at the QUIC transport layer. Because
`hatate-interop-{server,client}` speak HTTP/3 only, `run_endpoint.sh` exits
with `127` for any `TESTCASE` other than `http3` unless
`HATATE_ALLOW_NON_H3_TESTS=1` is set (for hatate-against-hatate runs).

The default HTTP/3 peer list currently includes all 18 implementations from
`implementations_quic.json` (plus hatate against itself): `quic-go`, `ngtcp2`,
`quiche`, `neqo`, `aioquic`, `lsquic`, `mvfst`, `xquic`, `picoquic`, `kwik`,
`nginx` (server only), `haproxy` (server only), `chrome` (client only), `rama`,
`msquic`, `quinn`, `s2n-quic`, and `go-x-net`. Pure QUIC transport
implementations that consistently report `http3` as unsupported (`127`) can be
pruned from the default list after initial CI runs are observed.

### WebTransport (`PROTOCOL=webtransport`)

`hatate-wt-interop-{server,client}` implement `draft-ietf-webtrans-http3-17`
(`:protocol=webtransport-h3`, `SETTINGS_WT_ENABLED`, `WT-Available-Protocols` /
`WT-Protocol`, and `reset_stream_at`). `run.sh` runs all seven runner test
cases by default: `handshake`, `transfer-unidirectional-receive`,
`transfer-unidirectional-send`, `transfer-bidirectional-receive`,
`transfer-bidirectional-send`, `transfer-datagram-receive`, and
`transfer-datagram-send`.

The default WebTransport peer list includes all 7 implementations from
`implementations_webtransport.json` (plus hatate against itself):
`webtransport-go`, `ngtcp2`, `flupke-webtransport`, `xquic`, `aiopquic`,
`chrome` (client only), and `firefox` (client only). Peers whose published
images still speak an older WebTransport draft (`draft-02` / `draft-07`) may
fail handshake against draft-17; their outcomes are reported as observed.

## Files

- `Dockerfile`: multi-stage build sharing one `AS build` stage on Ubuntu 24.04
  (compiling all four binaries in `verification/h3-interop/Cargo.toml` with the
  toolchain pinned by `rust-toolchain.toml`) and producing two endpoint targets
  on `martenseemann/quic-network-simulator-endpoint` (both base images pinned
  by digest): `--target h3` (`HATATE_PROTOCOL=h3`) and `--target wt`
  (`HATATE_PROTOCOL=wt`). `Dockerfile.dockerignore` keeps `**/target`,
  `.cargo`, and `.git` out of the build context so a local `.cargo/config.toml`
  does not override locked Git dependencies.
- `run_endpoint.sh`: the endpoint images' entry point. It runs `/setup.sh`,
  creates `/logs/qlog` (and `$QLOGDIR` if set), enforces the `http3`-only guard
  for the `h3` target unless `HATATE_ALLOW_NON_H3_TESTS=1`, waits for
  `sim:57832` in the `client` role, starts the matching server or client binary,
  and forwards `SIGTERM`/`SIGINT`.
- `run.sh`: checks out the runner at `RUNNER_COMMIT`, registers `hatate` in
  both `implementations_quic.json` and `implementations_webtransport.json`, and
  runs the runner against one or more peers for `PROTOCOL=quic` or
  `PROTOCOL=webtransport` (default output directory `./runner-out-<protocol>`).
- `summarize.py`: reads `*_results.json` files from `run.sh` and writes a
  Markdown matrix and a combined `result.json` in the runner's format.
- `pages.py`: builds a static preview site from the runner's `web/` directory
  supporting `quic` (HTTP/3) and/or `webtransport` results via `?protocol=`.
- `requirements.txt`: the runner's Python dependencies, pinned.

## Running locally

Prerequisites: Docker with Docker Engine 28.1 or newer and Docker Compose 2.36
or newer (usable without `sudo`); `tshark` 4.5.0 or newer; Python 3.12 or 3.13
(`pyshark 0.6` does not run on 3.14); `git`.

From the repository root:

```sh
# Build the HTTP/3 and WebTransport endpoint images (they share the Rust build layer)
docker build --target h3 -f verification/interop-runner/Dockerfile -t hatate-h3-interop:runner .
docker build --target wt -f verification/interop-runner/Dockerfile -t hatate-wt-interop:runner .

python3 -m venv target/runner-venv
target/runner-venv/bin/pip install -r verification/interop-runner/requirements.txt

export RUNNER_DIR=$PWD/target/quic-interop-runner
export PYTHON=$PWD/target/runner-venv/bin/python

# HTTP/3 runs (hatate against itself, then against quic-go and chrome)
PROTOCOL=quic OUT=$PWD/target/runner-out/quic \
  verification/interop-runner/run.sh hatate quic-go chrome

# WebTransport runs (hatate against itself, then against webtransport-go)
PROTOCOL=webtransport OUT=$PWD/target/runner-out/webtransport \
  verification/interop-runner/run.sh hatate webtransport-go

# Summarize and preview the static web pages locally
verification/interop-runner/summarize.py --self hatate --title "HTTP/3" \
  --results target/runner-out/quic/results --run local \
  --result target/runner-out/result-quic.json \
  --implementations "$RUNNER_DIR/implementations_quic.json"
verification/interop-runner/summarize.py --self hatate --title "WebTransport" \
  --results target/runner-out/webtransport/results --run local \
  --result target/runner-out/result-wt.json \
  --implementations "$RUNNER_DIR/implementations_webtransport.json"

verification/interop-runner/pages.py logs target/runner-out/quic/logs target/runner-out/quic/pages-logs
verification/interop-runner/pages.py logs target/runner-out/webtransport/logs target/runner-out/webtransport/pages-logs
verification/interop-runner/pages.py site --web "$RUNNER_DIR/web" \
  --quic-result target/runner-out/result-quic.json \
  --quic-logs target/runner-out/quic/pages-logs \
  --wt-result target/runner-out/result-wt.json \
  --wt-logs target/runner-out/webtransport/pages-logs \
  --out target/runner-out/site
(cd target/runner-out/site && python3 -m http.server 8000)   # http://localhost:8000/
```

The runner names its containers `sim`, `server`, and `client`, so only one run
at a time can use a Docker daemon; `run.sh` aborts if any of them are already
running.

## On GitHub's hosted runners

The workflow runs on `ubuntu-24.04`:

- The hosted image's Docker Engine (28.0.4) is older than the runner's
  `docker-compose.yml` requires (`interface_name`), so each runner job installs
  Docker Engine `v28.3.0` with `docker/setup-docker-action@v5` before loading
  any image.
- The runner's networks use IPv6, so each runner job runs
  `sudo modprobe ip6table_filter`.
- `tshark` 4.5.0 or newer is downloaded once from the Wireshark stable PPA in
  the `image` job (with retries against Launchpad 503 responses) and handed to
  runner jobs as the `tshark-debs` artifact.
- The workflow accepts `protocol` (`both`, `quic`, or `webtransport`) together
  with separate `quic_peers` / `quic_tests` and `wt_peers` / `wt_tests` inputs
  so custom HTTP/3 and WebTransport selections never conflict when `protocol`
  is `both`.
- HTTP/3 peers are sharded (up to 4 peers per job) to amortize per-VM setup
  over the short `http3` test case, while WebTransport runs one peer per job so
  each peer's 7 test cases stay isolated in `runner-logs-webtransport-<peer>`.
- Files larger than 50 MB under `runner-out/logs` are compressed with `zstd`
  before artifact upload; web preview logs omit files larger than 2 MiB.
- A failed runner job leaves its peers without results in the matrix; the
  summary and preview site are still built from the remaining jobs.
