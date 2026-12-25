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
        clean = {k: v for k, v in os.environ.items() if k != "RATCHET_BASE" and not (k.startswith("CARGO_") and ("TOKEN" in k or "CREDENTIAL" in k))}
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


@unittest.skipIf(shutil.which("cargo") is None or shutil.which("sh") is None, "the self-check needs cargo and sh")
class Arguments(unittest.TestCase):
    """The script's own arguments, and what a hostile value cannot do. The script runs from a throw-away copy of a project (its
    own `scripts/` and stand-ins for the checker, the sweep and a one-test suite), with a sentinel file next to them: a value
    that a command reads as an option (`find -delete`) would remove the sentinel, and every case checks that it is still there."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tagging-args-")
        self.base = Path(self._tmp.name).resolve()
        self.proj = self.base / "proj"
        (self.proj / "scripts").mkdir(parents=True)
        (self.proj / "checker").mkdir()
        shutil.copy(SCRIPT, self.proj / "scripts" / "tagging-host-check.sh")
        (self.proj / "checker" / "deps_check.py").write_text(
            "import sys\nopen(sys.argv[0] + '.calls', 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        )
        (self.proj / "checker" / "mutation_sweep.py").write_text(
            "import sys\nopen(sys.argv[0] + '.calls', 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        )
        (self.proj / "checker" / "test_stub.py").write_text(
            "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n        pass\n"
        )
        (self.proj / "sentinel.txt").write_text("must survive\n")
        self.work = self.base / "work"
        self.work.mkdir()
        self.home = self.base / "cargo-home"
        self.home.mkdir()
        self.is_root = hasattr(os, "geteuid") and os.geteuid() == 0

    def tearDown(self) -> None:
        for d in self.base.rglob("*"):
            if d.is_dir() and not d.is_symlink():
                d.chmod(0o755)
        self._tmp.cleanup()

    def run_script(self, *args: str, cwd: Path | None = None, env: dict | None = None) -> subprocess.CompletedProcess:
        clean = {k: v for k, v in os.environ.items() if k != "RATCHET_BASE" and not (k.startswith("CARGO_") and ("TOKEN" in k or "CREDENTIAL" in k))}
        clean["CARGO_HOME"] = str(self.home)
        clean.update(env or {})
        return subprocess.run(
            ["sh", str(self.proj / "scripts" / "tagging-host-check.sh"), *args],
            capture_output=True, text=True, env=clean, cwd=str(cwd or self.proj), timeout=300,
        )

    def calls(self, name: str) -> list[str]:
        f = self.proj / "checker" / f"{name}.py.calls"
        return f.read_text().splitlines() if f.exists() else []

    def assertIntact(self) -> None:
        self.assertEqual((self.proj / "sentinel.txt").read_text(), "must survive\n")
        for name in ("deps_check.py", "mutation_sweep.py", "test_stub.py"):
            self.assertTrue((self.proj / "checker" / name).is_file(), name)

    def locked(self, parent: Path, name: str) -> Path:
        d = parent / name
        d.mkdir(parents=True)
        d.chmod(0o000)
        return d

    def test_a_source_root_that_looks_like_an_option_is_refused_and_deletes_nothing(self) -> None:
        for value in ("-delete", "-exec", "-print", "-newer", "-fprint", "-o", "--", "-"):
            with self.subTest(value):
                for steps in ("strict", "self,strict"):
                    proc = self.run_script("--steps", steps, "--src-root", value)
                    self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                    self.assertIn("cannot start with '-'", proc.stderr)
                    self.assertIntact()
        # The same value as a directory that really exists: it is still an option-shaped name and is refused.
        (self.proj / "-delete").mkdir()
        proc = self.run_script("--steps", "strict", "--src-root", "-delete")
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIntact()
        # `./-delete` is a plain path to that directory and is accepted.
        proc = self.run_script("--steps", "strict", "--src-root", "./-delete")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIntact()

    def test_a_source_root_that_is_not_a_directory_is_refused(self) -> None:
        (self.base / "a-file").write_text("x")
        for value in (str(self.base / "missing"), "missing", str(self.base / "a-file"), ""):
            with self.subTest(value):
                proc = self.run_script("--steps", "strict", "--src-root", value)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertRegex(proc.stderr, r"--src-root is not an existing directory|the strict step needs --src-root")
                self.assertIntact()

    def test_a_source_root_with_spaces_or_behind_a_symlink_is_walked_and_a_locked_directory_in_it_is_a_warning(self) -> None:
        if self.is_root:
            self.skipTest("root can list every directory")
        real = self.base / "source root" / "with space"
        locked = self.locked(real / "owner", "locked dir")
        (real / "owner" / "open").mkdir()
        link = self.base / "link to root"
        link.symlink_to(real, target_is_directory=True)
        for label, root in (("spaces", real), ("a symlinked root", link)):
            with self.subTest(label):
                proc = self.run_script("--steps", "strict", "--src-root", str(root))
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("WARNING: the strict check may fail closed", proc.stdout)
                self.assertIn(f"  {root}/owner/{locked.name}", proc.stdout)
                self.assertNotIn(f"  {root}/owner/open", proc.stdout)
                self.assertIn(f"check --all --src-root={root} --mode strict", self.calls("deps_check")[-1])
                self.assertIntact()
        # A relative root is relative to where the script was started, not to the checkout it moves into.
        (self.work / "rel root" / "owner" / "open").mkdir(parents=True)
        self.locked(self.work / "rel root" / "owner", "locked dir")
        proc = self.run_script("--steps", "strict", "--src-root", "rel root", cwd=self.work)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(f"  {self.work}/rel root/owner/locked dir", proc.stdout)
        self.assertIntact()

    def test_the_warning_shows_at_most_twenty_directories(self) -> None:
        if self.is_root:
            self.skipTest("root can list every directory")
        src = self.base / "src"
        for i in range(25):
            self.locked(src / "owner", f"d{i:02d}")
        proc = self.run_script("--steps", "strict", "--src-root", str(src))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        shown = [l for l in proc.stdout.splitlines() if l.startswith(f"  {src}/owner/d")]
        self.assertEqual(len(shown), 20, proc.stdout)
        self.assertEqual(len(set(shown)), 20)

    def test_other_values_are_checked_too(self) -> None:
        for args, needle in (
            (("--base", "-x"), "--base must be a git ref"),
            (("--base", "--all"), "--base must be a git ref"),
            (("--base", ""), "--base must be a git ref"),
            (("--jobs", "0"), "--jobs must be a positive number"),
            (("--jobs", "-1"), "--jobs must be a positive number"),
            (("--jobs", "a"), "--jobs must be a positive number"),
            (("--jobs", "1;ls"), "--jobs must be a positive number"),
            (("--shard", "1"), "--shard must look like K/N"),
            (("--shard", "x/y"), "--shard must look like K/N"),
            (("--shard", "1/2/3"), "--shard must look like K/N"),
            (("--shard", "-1/2"), "--shard must look like K/N"),
            (("--shard", "1/"), "--shard must look like K/N"),
            (("--shard", "/2"), "--shard must look like K/N"),
        ):
            with self.subTest(args):
                proc = self.run_script("--steps", "self", *args)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn(needle, proc.stderr)
                self.assertIntact()
        self.assertEqual(self.run_script("--steps", "self", "--jobs", "4", "--shard", "0/6").returncode, 0)
        env_proc = self.run_script("--steps", "self", env={"RATCHET_BASE": "-x"})
        self.assertEqual(env_proc.returncode, 2, env_proc.stdout + env_proc.stderr)
        self.assertIn("--base must be a git ref", env_proc.stderr)

    def test_a_shard_alone_is_a_partial_run_and_only_a_run_with_neither_option_is_the_gate(self) -> None:
        for args in (("--shard", "0/6"), ("--shard", "3/6", "--jobs", "2")):
            with self.subTest(args):
                proc = self.run_script(*args)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("PARTIAL RUN, NOT THE GATE", proc.stdout)
                self.assertIn(f"shard {args[1]}", proc.stdout)
                self.assertNotIn("GATE PASSED", proc.stdout)
                self.assertTrue(any(f"--shard {args[1]}" in c for c in self.calls("mutation_sweep")), self.calls("mutation_sweep"))
        for f in ("deps_check", "mutation_sweep"):
            (self.proj / "checker" / f"{f}.py.calls").unlink(missing_ok=True)
        proc = self.run_script()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("GATE PASSED, every step: self,suite,sweep,audit,deny,ratchet", proc.stdout)
        self.assertNotIn("PARTIAL", proc.stdout)
        self.assertEqual(self.calls("mutation_sweep"), ["", "--only-equivalents"])  # the sweep, then the audit of the equivalents
        self.assertEqual(self.calls("deps_check"), ["generate-deny --check", "ratchet --base=origin/main"])
        # An explicit list, even one naming every default step, is partial.
        proc = self.run_script("--steps", "self,suite,sweep,audit,deny,ratchet")
        self.assertIn("PARTIAL RUN, NOT THE GATE", proc.stdout)
        self.assertIntact()


if __name__ == "__main__":
    unittest.main()
