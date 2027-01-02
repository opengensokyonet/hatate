#!/usr/bin/env python3
"""Run the fixed, bidirectional HTTP/3 and WebTransport matrix or check its JSON.

Use a shared flock around 'run' on hosts where runners share a Docker daemon.
The output directory must be new. It retains the runner checkout and logs,
including packet captures and TLS key logs.
"""

import argparse
import json
import math
import os
from pathlib import Path
import subprocess
import sys

RUNNER = Path(__file__).resolve().parents[1] / "interop-runner" / "run.sh"
# The runner reports full case names even where one endpoint sees "transfer".
SUITES = {
    "quic": (("quic-go", "aioquic"), {"http3": "3"}),
    "webtransport": (
        ("ngtcp2",),
        {
            "handshake": "H",
            "transfer-unidirectional-receive": "UR",
            "transfer-unidirectional-send": "US",
            "transfer-bidirectional-receive": "BR",
            "transfer-bidirectional-send": "BS",
            "transfer-datagram-receive": "DR",
            "transfer-datagram-send": "DS",
        },
    ),
}


def run(directory):
    # run.sh registers hatate by editing both implementation files in place.
    # Never reuse an inherited checkout or mix results from different runs.
    directory.mkdir(mode=0o700, parents=True)
    for protocol, (peers, cases) in SUITES.items():
        env = dict(
            os.environ,
            PYTHON=os.environ.get("PYTHON") or sys.executable,
            # Compose uses the checkout basename as its project name. Keep the
            # same project across runs so its fixed subnets are reused.
            RUNNER_DIR=str(directory / "quic-interop-runner"),
            PROTOCOL=protocol,
            TESTS=",".join(cases),
            OUT=str(directory / protocol),
        )
        subprocess.run([RUNNER, *peers], env=env, check=True)


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def check_pair(path, server, client, cases):
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    if data.get("servers") != [server] or data.get("clients") != [client]:
        raise ValueError(f"expected server {server} and client {client}")
    for field in ("start_time", "end_time"):
        value = data.get(field)
        if type(value) not in (int, float) or not math.isfinite(value):
            raise ValueError(f"invalid {field}")
    if data["end_time"] < data["start_time"]:
        raise ValueError("end_time precedes start_time")

    rows = data.get("results")
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], list):
        raise ValueError("expected one server/client row")
    remaining = cases.copy()
    for entry in rows[0]:
        if not isinstance(entry, dict):
            raise ValueError("expected a test case object")
        name = entry.get("name")
        if not isinstance(name, str) or name not in remaining:
            raise ValueError(f"unexpected or duplicate case {name!r}")
        if entry.get("abbr") != remaining.pop(name):
            raise ValueError(f"{name} has incorrect abbreviation")
        if entry.get("result") != "succeeded":
            raise ValueError(f"{name} reported {entry.get('result')!r}")
    if remaining:
        raise ValueError(f"missing cases {', '.join(remaining)}")


def check(directory):
    failed = False
    for protocol, (peers, cases) in SUITES.items():
        results = directory / protocol / "results"
        if not results.is_dir():
            print(f"{results}: missing results directory", file=sys.stderr)
            failed = True
            continue
        expected = set()
        for peer in peers:
            for server, client in (("hatate", peer), (peer, "hatate")):
                path = results / f"{server}_{client}_results.json"
                expected.add(path)
                try:
                    check_pair(path, server, client, cases)
                except (OSError, ValueError, OverflowError) as exc:
                    print(f"{path}: {exc}", file=sys.stderr)
                    failed = True
                else:
                    print(f"[{protocol}] {client} -> {server}: {len(cases)} passed")
        for path in sorted(set(results.glob("*_results.json")) - expected):
            print(f"{path}: unexpected result file", file=sys.stderr)
            failed = True
    return not failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "check"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    directory = args.directory.absolute()
    try:
        if args.action == "run":
            run(directory)
        # run.sh checks infrastructure and JSON structure, not case outcomes.
        return 0 if check(directory) else 1
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"{directory}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
