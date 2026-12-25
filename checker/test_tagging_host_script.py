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
        self.assertIn("tagging-host-check: PARTIAL RUN, NOT THE GATE: the selected steps passed (self)", proc.stdout)
        self.assertNotIn("GATE PASSED", proc.stdout)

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

    def test_a_credentials_file_is_refused_and_an_empty_one_is_not(self) -> None:
        (self.home / "credentials.toml").write_text('[registry]\ntoken = "fake"\n')
        proc = self.run_script("--steps", "self")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("holds registry credentials", proc.stderr)
        (self.home / "credentials.toml").write_text("")  # an empty file holds nothing
        self.assertEqual(self.run_script("--steps", "self").returncode, 0)

    def test_every_spelling_of_a_token_or_a_credential_provider_in_cargos_config_is_refused(self) -> None:
        for text in (
            '[registry]\ntoken = "x"\n',
            '[registries.mine]\n  token="x"\n',
            'registry.token = "x"\n',
            'registries.nexus.token = "x"\n',
            'registry = { token = "x" }\n',
            '[registries.x]\nindex = "sparse+https://example.invalid/"\ncredential-provider = "cargo:token"\n',
            'registries.x.credential-provider = ["cargo-credential-example"]\n',
            '[registry]\nglobal-credential-providers = ["cargo:token"]\n',
            '[registry]\ncredential-provider = "cargo:token"\n',
            '[net]\nretry = 1\n[a.b.c]\nd = { e = { token = "deep" } }\n',
            "this is [not toml\n",
        ):
            for name in ("config.toml", "config"):
                with self.subTest((name, text)):
                    (self.home / name).write_text(text)
                    proc = self.run_script("--steps", "self")
                    self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                    self.assertIn(f"refusing: {self.home / name} sets or may set registry credentials", proc.stderr)
                    (self.home / name).unlink()

    def test_an_ordinary_cargo_config_is_not_refused(self) -> None:
        (self.home / "config.toml").write_text(
            '[net]\nretry = 1\n[http]\n# token = "in a comment"\n[build]\njobs = 2\n[registries.mine]\nindex = "sparse+https://example.invalid/"\n'
            '[env]\nNOT_A_TOKEN = "token = x"\n'
        )
        self.assertEqual(self.run_script("--steps", "self").returncode, 0)

    def test_only_a_run_with_no_steps_and_no_shard_can_say_the_gate_passed(self) -> None:
        for args in (("--steps", "self"), ("--steps", "self,deny"), ("--steps", "self", "--shard", "0/6")):
            with self.subTest(args):
                proc = self.run_script(*args)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("PARTIAL RUN, NOT THE GATE", proc.stdout)
                self.assertNotIn("GATE PASSED", proc.stdout)
        # With no --steps the summary names every step; reaching it needs the suite and the sweep, so it is read from the text.
        text = SCRIPT.read_text()
        self.assertIn("GATE PASSED, every step", text)
        self.assertIn('steps="self,suite,sweep,audit,deny,ratchet"', text)  # the default run includes the audit of the equivalents
        self.assertIn("partial=1", text)

    def test_the_strict_step_warns_about_directories_it_cannot_read_and_does_not_refuse(self) -> None:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root can list every directory, so there is nothing to warn about")
        src = Path(self._tmp.name) / "src"
        (src / "owner" / "locked").mkdir(parents=True)
        (src / "owner" / "open").mkdir()
        (src / "owner" / "locked").chmod(0o000)
        try:
            proc = self.run_script("--steps", "self,strict", "--src-root", str(src))
        finally:
            (src / "owner" / "locked").chmod(0o755)
        self.assertIn("pre-flight: directories under", proc.stdout)
        self.assertIn("WARNING: the strict check may fail closed on these directories", proc.stdout)
        self.assertIn(f"  {src / 'owner' / 'locked'}", proc.stdout)
        self.assertNotIn(f"  {src / 'owner' / 'open'}", proc.stdout)
        self.assertNotIn("refusing", proc.stderr)  # a warning: the strict check itself still ran
        self.assertIn("strict check of every registered root", proc.stdout)
        clean = self.run_script("--steps", "self,strict", "--src-root", str(src))
        self.assertIn("none found", clean.stdout)
        self.assertNotIn("WARNING", clean.stdout)

    def test_help_lists_every_step_and_the_default_ones(self) -> None:
        proc = self.run_script("--help")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        for step in ("self", "suite", "sweep", "audit", "deny", "ratchet", "strict"):
            self.assertRegex(proc.stdout, rf"(?m)^\s*{step}\s")
        self.assertIn("default: self,suite,sweep,audit,deny,ratchet", proc.stdout)
        self.assertIn("PARTIAL RUN, NOT THE GATE", proc.stdout)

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
