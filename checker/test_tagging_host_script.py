# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/tagging-host-check.sh: what it refuses before it runs a single step.

The self-check is the part that decides whether a host is fit to cut a tag, so it is tested here on both BSD and GNU tools:
a registry token (or a credential file, or a token in cargo's config) must stop it with exit 2, and a clean host must pass
the `self` step on its own.

Run with the rest: python3 -m unittest discover -s checker -p 'test_*.py'
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "tagging-host-check.sh"


@unittest.skipIf(shutil.which("cargo") is None or shutil.which("sh") is None, "the self-check needs cargo and sh")
class SelfCheck(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tagging-host-")
        self.home = Path(self._tmp.name) / "cargo-home"
        self.home.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_script(self, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
        clean = {k: v for k, v in os.environ.items() if not (k.startswith("CARGO_") and ("TOKEN" in k or "CREDENTIAL" in k))}
        clean["CARGO_HOME"] = str(self.home)
        clean.update(env or {})
        return subprocess.run(["sh", str(SCRIPT), *args], capture_output=True, text=True, env=clean, timeout=300)

    def test_a_clean_cargo_home_passes_the_self_check_on_its_own(self) -> None:
        proc = self.run_script("--steps", "self")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("cargo stayed offline in the probe", proc.stdout)
        self.assertIn("tagging-host-check: all selected steps passed (self)", proc.stdout)

    def test_a_registry_token_in_the_environment_is_refused(self) -> None:
        for var in ("CARGO_REGISTRY_TOKEN", "CARGO_REGISTRIES_MINE_TOKEN", "CARGO_REGISTRIES_MY_OTHER_1_TOKEN"):
            with self.subTest(var):
                proc = self.run_script("--steps", "self", env={var: "fake"})
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn(f"refusing: {var} is set", proc.stderr)
                self.assertIn("tagging-host-check: refusing to run", proc.stderr)

    def test_a_credential_provider_in_the_environment_is_refused(self) -> None:
        for var in ("CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS", "CARGO_REGISTRIES_MINE_CREDENTIAL_PROVIDER"):
            with self.subTest(var):
                proc = self.run_script("--steps", "self", env={var: "cargo:token"})
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn(f"refusing: {var} is set", proc.stderr)

    def test_a_credentials_file_or_a_token_in_cargos_config_is_refused(self) -> None:
        (self.home / "credentials.toml").write_text('[registry]\ntoken = "fake"\n')
        proc = self.run_script("--steps", "self")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("holds registry credentials", proc.stderr)
        (self.home / "credentials.toml").unlink()
        (self.home / "credentials.toml").write_text("")  # an empty file holds nothing
        self.assertEqual(self.run_script("--steps", "self").returncode, 0)
        for name in ("config.toml", "config"):
            for text in ('[registry]\ntoken = "fake"\n', '[registries.mine]\n  token="fake"\n'):
                with self.subTest((name, text)):
                    (self.home / name).write_text(text)
                    proc = self.run_script("--steps", "self")
                    self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                    self.assertIn("sets a registry token", proc.stderr)
                    (self.home / name).unlink()
        (self.home / "config.toml").write_text('[net]\nretry = 1\n[http]\n# token = "in a comment"\n')
        self.assertEqual(self.run_script("--steps", "self").returncode, 0)

    def test_bad_invocations_are_exit_2_before_anything_runs(self) -> None:
        for args, needle in (
            (("--steps", "nope"), "unknown step 'nope'"),
            (("--steps", "strict"), "the strict step needs --src-root DIR"),
            (("--bogus",), "unknown argument"),
            (("--steps",), "--steps needs a list"),
        ):
            with self.subTest(args):
                proc = self.run_script(*args)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn(needle, proc.stderr)


if __name__ == "__main__":
    unittest.main()
