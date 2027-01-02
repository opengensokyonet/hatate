"""Offline tests for external_matrix.py. No runner checkout or Docker required."""

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import external_matrix as matrix


class MatrixTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.output = Path(tmp.name) / "output"

    def invoke(self, action):
        with (
            patch.object(sys, "argv", ["external_matrix.py", action, str(self.output)]),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()) as errors,
        ):
            status = matrix.main()
        return status, errors.getvalue()

    def runner(self, command, *, env, check):
        self.assertTrue(check)
        self.assertEqual(command[0].name, "run.sh")
        self.assertTrue(os.access(command[0], os.X_OK))
        self.assertEqual(Path(env["RUNNER_DIR"]), self.output / "quic-interop-runner")
        self.assertEqual(env["RUNNER_REPO"], "local-source")
        protocol = env["PROTOCOL"]
        results = Path(env["OUT"]) / "results"
        self.assertEqual(results, self.output / protocol / "results")
        results.mkdir(parents=True)
        if protocol == "quic":
            self.assertCountEqual(command[1:], ["quic-go", "aioquic"])
            cases = {"http3": "3"}
        else:
            self.assertEqual(protocol, "webtransport")
            self.assertEqual(command[1:], ["ngtcp2"])
            cases = {"handshake": "H"}
            for carrier in ("unidirectional", "bidirectional", "datagram"):
                for direction in ("receive", "send"):
                    name = f"transfer-{carrier}-{direction}"
                    cases[name] = (carrier[0] + direction[0]).upper()
        self.assertCountEqual(env["TESTS"].split(","), cases.keys())
        for peer in command[1:]:
            for server, client in (("hatate", peer), (peer, "hatate")):
                row = [
                    {"name": name, "abbr": abbr, "result": "succeeded"}
                    for name, abbr in reversed(cases.items())
                ]
                data = {
                    "servers": [server],
                    "clients": [client],
                    "start_time": 10.5,
                    "end_time": 11.2,
                    "results": [row],
                }
                path = results / f"{server}_{client}_results.json"
                path.write_text(json.dumps(data))

    def run_fixture(self):
        with (
            patch.dict(
                os.environ,
                RUNNER_REPO="local-source",
                RUNNER_DIR="shared",
                OUT="old",
                TESTS="handshake",
                PROTOCOL="quic",
            ),
            patch.object(subprocess, "run", side_effect=self.runner) as run,
        ):
            status, errors = self.invoke("run")
            self.assertEqual(status, 0, errors)
            self.assertEqual(run.call_count, 2)
        return self.output / "webtransport/results/hatate_ngtcp2_results.json"

    def test_recheck_and_refuse_stale_output(self):
        path = self.run_fixture()
        with patch.object(subprocess, "run") as run:
            self.assertEqual(self.invoke("check"), (0, ""))
            self.assertEqual(self.invoke("run")[0], 1)
            path.with_name("old_results.json").write_bytes(path.read_bytes())
            self.assertEqual(self.invoke("check")[0], 1)
            run.assert_not_called()

    def test_runner_error(self):
        error = subprocess.CalledProcessError(1, "run.sh")
        with patch.object(subprocess, "run", side_effect=error):
            self.assertEqual(self.invoke("run")[0], 1)

    def test_incomplete_run(self):
        with patch.object(subprocess, "run"):
            self.assertEqual(self.invoke("run")[0], 1)

    def test_missing_direction(self):
        self.run_fixture()
        path = self.output / "quic/results/aioquic_hatate_results.json"
        path.unlink()
        status, errors = self.invoke("check")
        self.assertEqual(status, 1)
        self.assertIn(path.name, errors)

    def test_missing_results_directory(self):
        self.run_fixture()
        for protocol in ("quic", "webtransport"):
            with self.subTest(protocol=protocol):
                results = self.output / protocol / "results"
                moved = results.rename(results.with_name("saved"))
                status, errors = self.invoke("check")
                moved.rename(results)
                self.assertEqual(status, 1)
                self.assertIn(f"{results}: missing results directory", errors)

    def test_end_time_precedes_start_time(self):
        path = self.run_fixture()
        data = json.loads(path.read_text())
        data["end_time"] = 10.0
        path.write_text(json.dumps(data))
        status, errors = self.invoke("check")
        self.assertEqual(status, 1)
        self.assertIn(f"{path}: end_time precedes start_time", errors)

    def test_non_success(self):
        path = self.run_fixture()
        data = json.loads(path.read_text())
        entry = data["results"][0][0]
        for result in ("failed", "unsupported", None, "success", True):
            with self.subTest(result=result):
                entry["result"] = result
                path.write_text(json.dumps(data))
                status, errors = self.invoke("check")
                self.assertEqual(status, 1)
                self.assertIn(entry["name"], errors)

    def test_invalid_results(self):
        path = self.run_fixture()
        data = json.loads(path.read_text())
        row = data["results"][0]
        for changes in (
            {"servers": ["ngtcp2"]},
            {"clients": ["hatate"]},
            {"results": [[]]},
            {"results": [row, row]},
            {"results": [row[:-1]]},
            {"results": [row[:-1] + [row[0]]]},
            {"results": [row[:-1] + [dict(row[-1], abbr="?")]]},
            {"results": [row[:-1] + [dict(row[-1], name="unexpected")]]},
            {"start_time": True},
            {"end_time": float("nan")},
        ):
            with self.subTest(changes=changes):
                path.write_text(json.dumps({**data, **changes}))
                self.assertEqual(self.invoke("check")[0], 1)
        path.write_text('{"results":')
        self.assertEqual(self.invoke("check")[0], 1)
        path.write_text('{"results": [],' + json.dumps(data)[1:])
        self.assertEqual(self.invoke("check")[0], 1)


if __name__ == "__main__":
    unittest.main()
