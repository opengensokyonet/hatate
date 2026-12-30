#!/usr/bin/env python3
"""Reads the runner's results of the runs of run.sh and writes them as one
Markdown matrix and as one result in the runner's format.

Usage: summarize.py --results DIR --run NAME [--self NAME] [--title TEXT]
                    [--peers LIST] [--markdown FILE] [--result FILE]
                    [--implementations FILE] [--note TEXT]...
                    [--images FILE...] [--run-url URL]

  --results   directory with <server>_<client>_results.json files, the
              runner's --json output of each run
  --run       the name of the run; the result's log directory, and the name
              the web pages give it
  --self      the implementation under test (default: hatate)
  --title     optional protocol label placed in the Markdown heading
  --peers     comma-separated implementations, in the order of the
              matrix's rows after --self; each has a row in both tables,
              of "?" where it has no run. Implementations with runs that
              are not listed follow by name
  --markdown  where to write the Markdown matrix (default standard output)
  --result    where to write the result in the runner's format: every server
              and client of the runs, a list of results for each pair of
              them (client by client, server by server, empty for a pair
              that did not run), as the runner's web pages read it
  --implementations
              the runner's implementations_<protocol>.json: a peer that is
              only a server or only a client has a row only in the table
              where it has that role
  --note      a line to write under the Markdown heading; may be repeated
  --images    files with an image reference on each line, listed under
              the notes
  --run-url   the web address of the workflow run, written into the result
              as run_url; `pages.py history` keeps an earlier run only when
              its result has one, so runs made elsewhere are not kept

Corrupt or truncated result JSON files are skipped with a warning (and reported
in the Markdown summary) rather than aborting the whole matrix, as long as at
least one valid result exists. The exit status is 0 whether or not test cases
failed.
"""

import argparse
import json
import sys
from pathlib import Path

DEFAULT_SELF = "hatate"
MARKS = {"succeeded": "✓", "failed": "✗", "unsupported": "–"}


def is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate_run_data(data):
    """Return an error description if `data` is not a valid single-pair runner JSON."""
    if not isinstance(data, dict):
        return "top-level JSON is not an object"
    servers = data.get("servers")
    clients = data.get("clients")
    if (
        not isinstance(servers, list)
        or len(servers) != 1
        or not isinstance(servers[0], str)
        or not isinstance(clients, list)
        or len(clients) != 1
        or not isinstance(clients[0], str)
    ):
        return "expected one server and one client"
    results = data.get("results")
    if not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], list):
        return "malformed results list"
    for item in results[0]:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("abbr"), str)
            or not isinstance(item.get("name"), str)
            or "result" not in item
            or (item["result"] is not None and not isinstance(item["result"], str))
        ):
            return "malformed test case entry"
    if not is_number(data.get("start_time")) or not is_number(data.get("end_time")):
        return "missing numeric start_time/end_time"
    if "measurements" in data:
        measurements = data["measurements"]
        if not isinstance(measurements, list) or (
            measurements and not isinstance(measurements[0], list)
        ):
            return "malformed measurements list"
    for key in ("tests", "urls"):
        if key in data and not isinstance(data[key], dict):
            return f"malformed {key} mapping"
    return None


def read_runs(directory):
    """Return (runs by (server, client), list of (filename, reason) for invalid files)."""
    runs = {}
    invalid = []
    for path in sorted(Path(directory).glob("*_results.json")):
        try:
            with open(path) as f:
                data = json.load(f)
        except (OSError, ValueError) as exc:
            reason = f"invalid JSON ({exc})"
            print(f"warning: skipping {path}: {reason}", file=sys.stderr)
            invalid.append((path.name, reason))
            continue
        reason = validate_run_data(data)
        if reason is not None:
            print(f"warning: skipping {path}: {reason}", file=sys.stderr)
            invalid.append((path.name, reason))
            continue
        runs[(data["servers"][0], data["clients"][0])] = data
    if not runs:
        detail = ""
        if invalid:
            detail = " (" + "; ".join(f"{name}: {reason}" for name, reason in invalid) + ")"
        sys.exit(f"no valid results in {directory}{detail}")
    return runs, invalid


def test_order(runs):
    """The test cases as (abbreviation, name), in the order of the runs."""
    order = []
    for data in runs.values():
        for item in data["results"][0]:
            entry = (item["abbr"], item["name"])
            if entry not in order:
                order.append(entry)
    return order


def cell_outcome(data, server, client, abbr):
    """Return (count_key, rendered_cell). count_key is None for missing (`?`),
    a result string, or False when the test case was not part of the run."""
    if data is None:
        return None, "?"
    for item in data["results"][0]:
        if item["abbr"] == abbr:
            res = item["result"]
            if res is None:
                return None, "?"
            mark = MARKS.get(res, res)
            if res == "failed":
                mark += f" `{server}_{client}/{item['name']}`"
            return res, mark
    return False, " "


def markdown(runs, peers, run, self_name, title, notes, images, roles, invalid):
    tests = test_order(runs)
    tables = []
    for section_title, role, pair in (
        (f"{self_name} as the server", "client", lambda peer: (self_name, peer)),
        (f"{self_name} as the client", "server", lambda peer: (peer, self_name)),
    ):
        # A peer without a run in this role has a row of "?", unless it
        # does not take the role.
        rows = [peer for peer in peers if roles.get(peer, "both") in ("both", role)]
        if role == "server":
            # self against itself is in the first table.
            rows = [peer for peer in rows if peer != self_name]
        if rows:
            tables.append((section_title, role, pair, rows))

    counts = {}
    rendered_tables = []
    for section_title, role, pair, rows in tables:
        rendered_rows = []
        for peer in rows:
            server, client = pair(peer)
            data = runs.get((server, client))
            cells = []
            for abbr, _ in tests:
                key, mark = cell_outcome(data, server, client, abbr)
                if key is not False:
                    counts[key] = counts.get(key, 0) + 1
                cells.append(mark)
            rendered_rows.append((peer, cells))
        rendered_tables.append((section_title, role, rendered_rows))

    heading = f"## Interop runner ({title}): {run}" if title else f"## Interop runner: {run}"
    lines = [heading, ""]
    for note in notes:
        lines += [note, ""]
    if invalid:
        bad_list = ", ".join(f"`{name}` ({reason})" for name, reason in invalid)
        lines += [
            f"> **Warning (infrastructure error):** skipped {len(invalid)} invalid result file(s): {bad_list}. Affected pairs are shown as `?`.",
            "",
        ]
    if images:
        lines += ["Images: " + ", ".join(f"`{image}`" for image in images) + ".", ""]
    lines += [
        "✓ passed, ✗ failed (with the test case's log directory in the run's"
        " logs), – unsupported (the program ended with exit code 127),"
        " ? no result (the runner skipped it or did not finish).",
        "",
        f"{counts.get('succeeded', 0)} passed, {counts.get('failed', 0)} failed,"
        f" {counts.get('unsupported', 0)} unsupported,"
        f" {counts.get(None, 0)} without a result.",
        "",
    ]
    header = "| | " + " | ".join(abbr for abbr, _ in tests) + " |"
    rule = "| --- |" + " --- |" * len(tests)
    for section_title, role, rendered_rows in rendered_tables:
        lines += [f"### {section_title}", "", header.replace("| |", f"| {role} |", 1), rule]
        for peer, cells in rendered_rows:
            lines.append(f"| {peer} | " + " | ".join(cells) + " |")
        lines.append("")
    lines.append(
        "Test cases: " + ", ".join(f"{abbr} {name}" for abbr, name in tests) + "."
    )
    return "\n".join(lines) + "\n"


def result(runs, peers, run, run_url):
    servers = [p for p in peers if any(s == p for s, _ in runs)]
    clients = [p for p in peers if any(c == p for _, c in runs)]
    out = {
        "servers": servers,
        "clients": clients,
        "log_dir": run,
        "start_time": min(d["start_time"] for d in runs.values()),
        "end_time": max(d["end_time"] for d in runs.values()),
        "results": [],
        "measurements": [],
        "tests": {},
        "urls": {},
    }
    if run_url:
        out["run_url"] = run_url
    for data in runs.values():
        out["tests"].update(data.get("tests", {}))
        out["urls"].update(data.get("urls", {}))
        if "quic_version" in data:
            out["quic_version"] = data["quic_version"]
    for client in clients:
        for server in servers:
            data = runs.get((server, client))
            out["results"].append(data["results"][0] if data else [])
            measurements = data.get("measurements") if data else None
            out["measurements"].append(measurements[0] if measurements else [])
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--self", dest="self_name", default=DEFAULT_SELF)
    parser.add_argument("--title")
    parser.add_argument("--peers")
    parser.add_argument("--markdown")
    parser.add_argument("--result")
    parser.add_argument("--note", action="append", default=[])
    parser.add_argument("--images", nargs="*", default=[])
    parser.add_argument("--implementations")
    parser.add_argument("--run-url")
    args = parser.parse_args()

    self_name = args.self_name
    runs, invalid = read_runs(args.results)
    names = sorted({name for pair in runs for name in pair} - {self_name})
    peers = [self_name]
    if args.peers:
        for p in args.peers.split(","):
            p = p.strip()
            if p and p != self_name and p not in peers:
                peers.append(p)
    peers += [p for p in names if p not in peers]

    images = []
    for path in args.images:
        # An unmatched glob reaches here as itself.
        if not Path(path).is_file():
            continue
        for line in Path(path).read_text().splitlines():
            if line.strip() and line.strip() not in images:
                images.append(line.strip())
    roles = {}
    if args.implementations:
        with open(args.implementations) as f:
            roles = {name: value["role"] for name, value in json.load(f).items()}
    text = markdown(
        runs, peers, args.run, self_name, args.title, args.note, sorted(images), roles, invalid
    )
    if args.markdown:
        Path(args.markdown).write_text(text)
    else:
        sys.stdout.write(text)
    if args.result:
        with open(args.result, "w") as f:
            json.dump(result(runs, peers, args.run, args.run_url), f)


if __name__ == "__main__":
    main()
