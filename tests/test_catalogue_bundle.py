# SPDX-License-Identifier: AGPL-3.0-only
"""The catalogue bundle builder agrees with Core (internal/appcatalogue) and refuses what Core refuses."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from _support import ROOT, load_module

FIXTURE = ROOT / "internal/appcatalogue/testdata"
bundle = load_module("scripts/catalogue-bundle.py")

COMMIT = "0123456789abcdef0123456789abcdef01234567"
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 40


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = bundle.main([str(arg) for arg in argv])
    return code, out.getvalue() + err.getvalue()


class FixtureTests(unittest.TestCase):
    def test_fixture_digests_match_go_and_a_fresh_build(self):
        document = json.loads((FIXTURE / "bundle/index.json").read_text())
        # The same values TestPythonBuiltFixture asserts in Go.
        self.assertEqual({app["id"]: app["digest"] for app in document["apps"]}, {
            "demo-db": "e80ceaf6e8a220f199e900fcb14dccda197b25b9f4f1e88ce936ec53551c2ef6",
            "demo-web": "9f46c83d5e7500a84e4e4e6427e5da8b29ffde57aaa3b1d0dec0f7f97c58c129",
        })
        bundle.check_index((FIXTURE / "bundle/index.json").read_bytes())
        with tempfile.TemporaryDirectory() as scratch:
            code, output = run("build", FIXTURE / "repo", Path(scratch) / "out", "--commit", COMMIT)
            self.assertEqual(code, 0, output)
            rebuilt = json.loads((Path(scratch) / "out/index.json").read_text())
        self.assertEqual(rebuilt["apps"], document["apps"])

        self.assertEqual(rebuilt["shelf"], document["shelf"])
        self.assertEqual(rebuilt["sets"], document["sets"])

    def test_fixture_integrity_verifies(self):
        code, output = run("verify", FIXTURE / "bundle")
        self.assertEqual(code, 0, output)


class BuildTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.scratch)
        self.repo = self.scratch / "repo"
        self.app = self.repo / "apps/demo"
        (self.app / "screenshots").mkdir(parents=True)
        (self.app / "nex.yaml").write_text("name: Demo\n")
        (self.app / "icon.svg").write_text("<svg/>")
        (self.app / "screenshots/a.png").write_bytes(PNG)

    def build(self, name="out"):
        return run("build", self.repo, self.scratch / name, "--commit", COMMIT)

    def test_build_verify_round_trip_and_tamper(self):
        (self.repo / "tested.txt").write_text("# tested\ndemo\n")
        self.assertEqual(self.build()[0], 0)
        out = self.scratch / "out"
        self.assertEqual((out / "apps/demo/screenshots/a.png").read_bytes(), PNG)
        self.assertTrue(json.loads((out / "index.json").read_text())["apps"][0]["tested"])
        code, output = run("verify", out)
        self.assertEqual(code, 0, output)
        self.assertEqual(sorted(path.name for path in out.iterdir()), ["apps", "index.json"])

        (out / "apps/demo/screenshots/a.png").write_bytes(PNG + b"x")
        self.assertIn("does not match the index", run("verify", out)[1])
        (out / "apps/demo/screenshots/a.png").unlink()
        self.assertIn("missing", run("verify", out)[1])
        (out / "apps/demo/screenshots/a.png").write_bytes(PNG)
        index = out / "index.json"
        index.write_text(index.read_text().replace("Demo", "Dem0"))
        self.assertIn("do not match its digest", run("verify", out)[1])
        index.write_text("{")
        self.assertEqual(run("verify", out)[0], 1)

    def test_verify_rejects_oversize_index(self):
        self.assertEqual(self.build()[0], 0)
        out = self.scratch / "out"
        (out / "index.json").write_bytes(b" " * (bundle.INDEX_LIMIT + 1))
        self.assertIn("over 16 MiB", run("verify", out)[1])

    def test_build_and_verify_more_than_two_thousand_apps(self):
        for number in range(2000):
            package = self.app.parent / f"demo-{number}"
            package.mkdir()
            os.link(self.app / "nex.yaml", package / "nex.yaml")
            os.link(self.app / "icon.svg", package / "icon.svg")
        code, output = self.build()
        self.assertEqual(code, 0, output)
        out = self.scratch / "out"
        code, output = run("verify", out)
        self.assertEqual(code, 0, output)
        self.assertEqual(len(json.loads((out / "index.json").read_text())["apps"]), 2001)

    def test_digest_detects_any_changed_field(self):
        shots = [{"path": "screenshots/a.png", "sha256": "0" * 64}]
        base = bundle.digest(b"m", b"l", "image/png", shots)
        self.assertNotEqual(base, bundle.digest(b"m", b"l", "image/svg+xml", shots))
        self.assertNotEqual(base, bundle.digest(b"ml", b"", "image/png", shots))
        self.assertNotEqual(base, bundle.digest(b"m", b"l", "image/png", []))

    def test_limit_refusals(self):
        cases = {
            "nex.yaml is empty or over 32 KiB": lambda: (self.app / "nex.yaml").write_text("x" * (32 * 1024 + 1)),
            "icon.svg is empty or over 32 KiB": lambda: (self.app / "icon.svg").write_bytes(b"x" * (32 * 1024 + 1)),
            "exactly one of icon.svg or icon.png": lambda: (self.app / "icon.png").write_bytes(PNG),
            "more than 5 screenshots": lambda: [(self.app / f"screenshots/{i}.png").write_bytes(PNG) for i in range(5)],
            "over 2 MiB": lambda: (self.app / "screenshots/a.png").write_bytes(PNG + b"\0" * (2 << 20)),
            "not the image type its name says": lambda: (self.app / "screenshots/b.webp").write_bytes(PNG),
            "must be a plain": lambda: (self.app / "screenshots/notes.txt").write_text("x"),
            "not a valid package ID": lambda: (self.repo / "apps/Bad_ID").mkdir(),
            "tested.txt names apps that do not exist": lambda: (self.repo / "tested.txt").write_text("other\n"),
        }
        for want, damage in cases.items():
            with self.subTest(want):
                self.setUp()
                damage()
                code, output = self.build()
                self.assertEqual(code, 1, output)
                self.assertIn(want, output)
                self.assertFalse((self.scratch / "out/index.json").exists())
        self.assertIn("40-character", run("build", self.repo, self.scratch / "x", "--commit", "abc")[1])

    def test_curation_is_built_and_checked(self):
        shutil.copytree(self.app, self.repo / "apps/other")
        (self.repo / "shelf.json").write_text(json.dumps({"title": "Start here", "apps": ["other", "demo"]}))
        (self.repo / "sets.json").write_text(json.dumps([{"id": "pair", "name": "Pair", "apps": ["demo", "other"],
                                                          "folders": [{"id": "media", "label": "Media", "apps": {"demo": "MEDIA", "other": "LIBRARY"}}]}]))
        self.assertEqual(self.build()[0], 0)
        document = json.loads((self.scratch / "out/index.json").read_text())
        self.assertEqual(document["shelf"]["apps"], ["other", "demo"])
        self.assertEqual(document["sets"][0]["folders"][0]["apps"]["other"], "LIBRARY")
        self.assertEqual(run("verify", self.scratch / "out")[0], 0)
        cases = {
            "1 to 24 different apps": lambda: (self.repo / "shelf.json").write_text('{"title": "Start here", "apps": ["missing"]}'),
            "2 to 12 different apps": lambda: (self.repo / "sets.json").write_text('[{"id": "pair", "name": "Pair", "apps": ["demo"]}]'),
            "not an app of the set": lambda: (self.repo / "sets.json").write_text(
                '[{"id": "pair", "name": "Pair", "apps": ["demo", "other"], "folders": [{"id": "m", "label": "M", "apps": {"x": "M"}}]}]'),
        }
        for want, damage in cases.items():
            with self.subTest(want):
                shutil.rmtree(self.scratch / "out", ignore_errors=True)
                (self.repo / "shelf.json").unlink(missing_ok=True)
                (self.repo / "sets.json").unlink(missing_ok=True)
                damage()
                code, output = self.build()
                self.assertEqual(code, 1, output)
                self.assertIn(want, output)
        damaged = dict(document, shelf={"title": "", "apps": ["demo"]})
        with self.assertRaises(bundle.BundleError):
            bundle.check_index(json.dumps(damaged).encode())

    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_git_dates(self):
        env = {"GIT_AUTHOR_NAME": "Example", "GIT_AUTHOR_EMAIL": "contributor@example.com", "GIT_COMMITTER_NAME": "Example",
               "GIT_COMMITTER_EMAIL": "contributor@example.com", "HOME": str(self.scratch)}

        def git(*argv, when):
            subprocess.run(["git", "-C", self.repo, *argv], check=True, capture_output=True,
                           env={**os.environ, **env, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when})

        git("init", "-q", when="2026-10-01T10:00:00+02:00")
        git("add", ".", when="2026-10-01T10:00:00+02:00")
        git("commit", "-qm", "add demo", when="2026-10-01T10:00:00+02:00")
        (self.app / "nex.yaml").write_text("name: Demo 2\n")
        git("commit", "-qam", "update demo", when="2026-11-02T08:30:00+00:00")
        self.assertEqual(run("build", self.repo, self.scratch / "out", "--commit", COMMIT, "--git-dates")[0], 0)
        entry = json.loads((self.scratch / "out/index.json").read_text())["apps"][0]
        self.assertEqual((entry["added"], entry["updated"]), ("2026-10-01T08:00:00Z", "2026-11-02T08:30:00Z"))
        code, output = run("build", self.scratch, self.scratch / "other", "--commit", COMMIT, "--git-dates")
        self.assertEqual(code, 0, output)  # no apps, nothing to date

    def test_refuses_a_non_empty_output_directory(self):
        (self.scratch / "out").mkdir()
        (self.scratch / "out/stale").write_text("x")
        self.assertIn("not empty", self.build()[1])

    def test_check_index_refuses_what_core_refuses(self):
        self.assertEqual(self.build()[0], 0)
        good = json.loads((self.scratch / "out/index.json").read_text())
        damaged = {
            "digest": lambda d: d["apps"][0].update(manifest="name: Other\n"),
            "repeated": lambda d: d["apps"].append(dict(d["apps"][0])),
            "commit": lambda d: d.update(commit="abc"),
            "format": lambda d: d.update(format=2),
            "screenshot": lambda d: d["apps"][0]["screenshots"][0].update(path="screenshots/../x.png"),
        }
        for name, damage in damaged.items():
            with self.subTest(name):
                document = json.loads(json.dumps(good))
                damage(document)
                with self.assertRaises(bundle.BundleError):
                    bundle.check_index(json.dumps(document).encode())


if __name__ == "__main__":
    unittest.main()
