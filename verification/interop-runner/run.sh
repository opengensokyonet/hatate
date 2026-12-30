#!/usr/bin/env bash
# Runs the QUIC interop runner between hatate and one or more peers, for either
# HTTP/3 (`PROTOCOL=quic`) or WebTransport (`PROTOCOL=webtransport`).
#
# Usage: run.sh checkout
#        run.sh <peer...>
#
#   checkout  clone the runner at RUNNER_COMMIT into RUNNER_DIR, when it is
#             not there yet, and check that it is at that commit
#   <peer...> one or more peer names (space- or comma-separated) in the
#             runner's implementations_<protocol>.json, or hatate. For each
#             peer, runs hatate's server against the peer's client and the
#             peer's server against hatate's client, in the roles the peer
#             has; for hatate, one run of hatate against itself.
#
# Environment:
#   PROTOCOL          quic (default, HTTP/3) or webtransport
#   RUNNER_DIR        the runner's checkout (default ./quic-interop-runner)
#   RUNNER_REPO       where to clone it from (default the runner on GitHub)
#   HATATE_H3_IMAGE   the tag of hatate's HTTP/3 endpoint image, built with
#                     `--target h3` (default hatate-h3-interop:runner)
#   HATATE_WT_IMAGE   the tag of hatate's WebTransport endpoint image, built
#                     with `--target wt` (default hatate-wt-interop:runner)
#   TESTS             comma-separated test cases (default `http3` for quic,
#                     or all seven WebTransport test cases for webtransport)
#   OUT               output directory (default ./runner-out-<protocol>). Each
#                     run of a server and a client writes
#                     results/<server>_<client>_results.json, the runner's
#                     result, and logs/<server>_<client>/: the runner's logs
#                     of each test case it ran, and output.txt
#   PYTHON            a Python with requirements.txt installed (default python3)
#
# hatate is added to both implementations_quic.json (with HATATE_H3_IMAGE) and
# implementations_webtransport.json (with HATATE_WT_IMAGE) in the runner's
# checkout; the peers' images are the tags those files name at RUNNER_COMMIT.
# The runner uses the fixed container names sim, server and client, so only
# one run at a time can use a docker daemon.
#
# The exit status is 0 when the runner wrote a valid result for every run,
# whether or not the test cases passed, and 1 otherwise; 2 is a usage error.
set -euo pipefail

# quic-interop-runner, 2026-11-10.
RUNNER_COMMIT=f4d1e9350e24e394cf0d795908a1ef4a041e4a77
DEFAULT_QUIC_TESTS=http3
DEFAULT_WT_TESTS=handshake,transfer-unidirectional-receive,transfer-unidirectional-send,transfer-bidirectional-receive,transfer-bidirectional-send,transfer-datagram-receive,transfer-datagram-send

if [ $# -lt 1 ]; then
  echo "usage: $0 checkout | <peer...>" >&2
  exit 2
fi

protocol=${PROTOCOL:-quic}
runner_dir=${RUNNER_DIR:-./quic-interop-runner}
runner_repo=${RUNNER_REPO:-https://github.com/quic-interop/quic-interop-runner.git}
hatate_h3_image=${HATATE_H3_IMAGE:-hatate-h3-interop:runner}
hatate_wt_image=${HATATE_WT_IMAGE:-hatate-wt-interop:runner}
python=${PYTHON:-python3}

checkout() {
  if [ ! -d "$runner_dir/.git" ]; then
    git clone --quiet "$runner_repo" "$runner_dir"
    git -C "$runner_dir" checkout --quiet --detach "$RUNNER_COMMIT"
  fi
  local head
  head=$(git -C "$runner_dir" rev-parse HEAD)
  if [ "$head" != "$RUNNER_COMMIT" ]; then
    echo "$runner_dir is at $head, not $RUNNER_COMMIT" >&2
    exit 1
  fi
}

if [ "$1" = checkout ]; then
  if [ $# -ne 1 ]; then
    echo "usage: $0 checkout" >&2
    exit 2
  fi
  checkout
  exit 0
fi

case "$protocol" in
  quic)
    default_tests=$DEFAULT_QUIC_TESTS
    ;;
  webtransport)
    default_tests=$DEFAULT_WT_TESTS
    ;;
  *)
    echo "unknown PROTOCOL: $protocol (expected quic or webtransport)" >&2
    exit 2
    ;;
esac

tests=${TESTS:-$default_tests}

checkout
runner_dir=$(cd "$runner_dir" && pwd)
out=${OUT:-./runner-out-$protocol}
mkdir -p "$out/results" "$out/logs"
out=$(cd "$out" && pwd)

# Register hatate in both implementation files, validate every requested peer
# against the active protocol's file, and capture "<server> <client>" pairs.
if ! raw_pairs=$("$python" - \
  "$runner_dir/implementations_quic.json" \
  "$runner_dir/implementations_webtransport.json" \
  "$hatate_h3_image" \
  "$hatate_wt_image" \
  "$protocol" \
  "$@" <<'PY'
import json
import sys

quic_path, wt_path, h3_image, wt_image, protocol = sys.argv[1:6]
raw_args = sys.argv[6:]

def register(path, image):
    with open(path) as f:
        data = json.load(f)
    data["hatate"] = {
        "image": image,
        "url": "https://github.com/opengensokyonet/hatate",
        "role": "both",
    }
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    return data

quic_impls = register(quic_path, h3_image)
wt_impls = register(wt_path, wt_image)
active = quic_impls if protocol == "quic" else wt_impls

peers = []
for arg in raw_args:
    for item in arg.split(","):
        peer = item.strip()
        if peer and peer not in peers:
            peers.append(peer)

if not peers:
    sys.exit("no peers specified")

for peer in peers:
    if peer not in active:
        sys.exit(f"unknown {protocol} implementation: {peer}")

for peer in peers:
    if peer == "hatate":
        print("hatate hatate")
        continue
    role = active[peer]["role"]
    if role in ("both", "client"):
        print(f"hatate {peer}")
    if role in ("both", "server"):
        print(f"{peer} hatate")
PY
); then
  exit 2
fi

if [ -z "$raw_pairs" ]; then
  echo "no server/client pairs generated" >&2
  exit 2
fi
mapfile -t pairs <<< "$raw_pairs"

# One run of the runner: <server> <client>.
# Called with `|| status=1`, which disables `set -e` inside this function, so
# every infrastructure command checks its exit status explicitly.
run_pair() {
  local server=$1 client=$2
  local name=${server}_${client}
  local json=$out/results/${name}_results.json
  local logs=$out/logs/$name
  # The runner refuses a log directory that exists.
  local run_logs=$out/runner-logs-$name
  # The runner stops its containers at the end of a test case and leaves
  # them; running ones belong to a run that is not over.
  local running
  if ! running=$(docker ps --quiet --filter name='^(sim|server|client)$'); then
    echo "failed to inspect running docker containers" >&2
    return 1
  fi
  if [ -n "$running" ]; then
    echo "a container named sim, server or client is running; another run is using this docker daemon" >&2
    return 1
  fi
  if ! rm -rf "$json" "$logs" "$run_logs" || ! mkdir -p "$logs"; then
    echo "failed to prepare output directories for $name" >&2
    return 1
  fi
  echo "== [$protocol] $server (server) and $client (client): $tests"
  local tee_status=0
  (cd "$runner_dir" && "$python" run.py --protocol "$protocol" --server "$server" --client "$client" \
    --test "$tests" --log-dir "$run_logs" --json "$json") 2>&1 | tee "$logs/output.txt" || tee_status=${PIPESTATUS[1]}
  if [ "$tee_status" -ne 0 ]; then
    echo "failed to write $logs/output.txt; keeping raw logs in $run_logs" >&2
    return 1
  fi
  if [ -d "$run_logs/$name" ]; then
    if ! cp -a "$run_logs/$name/." "$logs/"; then
      echo "failed to copy logs for $name; keeping raw logs in $run_logs" >&2
      return 1
    fi
  fi
  if ! rm -rf "$run_logs"; then
    echo "failed to remove temporary log directory $run_logs" >&2
    return 1
  fi
  if [ ! -f "$json" ]; then
    echo "the runner wrote no result for $name" >&2
    return 1
  fi
  if ! "$python" - "$json" "$server" "$client" <<'PY'
import json
import sys

path, expected_server, expected_client = sys.argv[1:4]
try:
    with open(path) as f:
        data = json.load(f)
except (OSError, ValueError) as exc:
    sys.exit(f"{path}: invalid JSON ({exc})")

if not isinstance(data, dict):
    sys.exit(f"{path}: top-level JSON is not an object")
if data.get("servers") != [expected_server] or data.get("clients") != [expected_client]:
    sys.exit(
        f"{path}: unexpected servers/clients {data.get('servers')!r}/{data.get('clients')!r}"
    )
results = data.get("results")
if not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], list):
    sys.exit(f"{path}: malformed results list")
for item in results[0]:
    if (
        not isinstance(item, dict)
        or not isinstance(item.get("abbr"), str)
        or not isinstance(item.get("name"), str)
        or "result" not in item
        or (item["result"] is not None and not isinstance(item["result"], str))
    ):
        sys.exit(f"{path}: malformed test case entry")
for key in ("start_time", "end_time"):
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        sys.exit(f"{path}: missing numeric {key}")
PY
  then
    echo "the runner wrote a malformed result for $name; keeping $json for inspection" >&2
    return 1
  fi
}

status=0
for pair in "${pairs[@]}"; do
  # shellcheck disable=SC2086 # two words, a server and a client
  run_pair $pair || status=1
done
exit $status
