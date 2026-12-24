# SPDX-License-Identifier: Apache-2.0
"""The control-character name scan also walks target/ and node_modules/ (never .git).

In an export (a `git archive`, a tarball: no .git, so no index to read the names from) a directory whose name holds a
newline under target/ or node_modules/ used to be skipped by the scan, and only other findings failed the run. These
tests pin that the name is refused by its own finding, on the unit and through the whole checker.

Run: python3 -m unittest discover -s checker -p 'test_*.py' -v   (needs only python3 >= 3.11 and cargo)
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import deps_check
from test_gate_proof import Fixture, codes, write

ODD = "pkg)|\nforged"  # a newline in a directory name: what splits a `cargo tree` line into two


def _unsafe(findings: list[dict]) -> list[str]:
    return sorted(f["crate"] for f in findings if f["code"] == "unsafe-path-name")


class ScanUnit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-ctrl-")
        self.repo = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def make(self, rel: str) -> None:
        try:
            write(self.repo / rel / "f.txt", "x\n")
        except OSError as exc:
            self.skipTest(f"cannot create {rel!r}: {exc}")

    def found(self) -> list[str]:
        return [f.crate for f in deps_check._scan_control_names(self.repo, "r", None)]

    def test_a_target_and_node_modules_are_walked_at_any_depth(self) -> None:
        for rel in ["target", "node_modules", "crates/app/target", "web/node_modules", "target/debug/build"]:
            with self.subTest(under=rel):
                self.make(f"{rel}/{ODD}")
                self.assertEqual(self.found(), [f"{rel}/{ODD}"])
                shutil.rmtree(self.repo / rel.split("/")[0])

    def test_b_a_control_character_file_name_under_target_is_found_too(self) -> None:
        try:
            write(self.repo / "target" / "debug" / "f\ng.d", "x\n")
        except OSError as exc:
            self.skipTest(f"cannot create a newline file name: {exc}")
        self.assertEqual(self.found(), ["target/debug/f\ng.d"])

    def test_c_git_is_never_entered(self) -> None:
        self.make(f".git/{ODD}")
        self.make(f"sub/.git/{ODD}")
        self.make(f".git/modules/x/{ODD}")
        self.assertEqual(self.found(), [])

    def test_d_control_ordinary_names_under_target_are_clean(self) -> None:
        for rel in ["target/debug/deps", "node_modules/left-pad", "target/café dir"]:
            self.make(rel)
        self.assertEqual(self.found(), [])

    def test_e_the_other_scans_still_skip_target(self) -> None:
        # Only the name scan widened: a Cargo.toml under target/ is still not a manifest the checker reads.
        write(self.repo / "target" / "Cargo.toml", "[package]\n")
        write(self.repo / "node_modules" / "Cargo.lock", "x\n")
        self.assertEqual(deps_check._walk_files(self.repo, {"Cargo.toml", "Cargo.lock"}), [])


@unittest.skipIf(shutil.which("cargo") is None, "cargo is required for the gate-proof suite")
class ExportThroughTheChecker(unittest.TestCase):
    """The fixture repo has no .git: it is an export. The only thing wrong with it is the name, so the name's own finding is
    the one thing that can fail the run."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-ctrl-")
        self.fx = Fixture(Path(self._tmp.name))
        self.assertFalse((self.fx.repo / ".git").exists())

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def plant(self, rel: str) -> None:
        try:
            write(self.fx.repo / rel / "f.txt", "x\n")
        except OSError as exc:
            self.skipTest(f"cannot create {rel!r}: {exc}")

    def test_f_control_ordinary_build_directories_pass_strict(self) -> None:
        self.plant("target/debug/deps")
        self.plant("node_modules/left-pad")
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        self.assertEqual(findings, [], out)

    def test_g_a_newline_directory_under_target_fails_by_name_in_an_export(self) -> None:
        self.plant(f"target/{ODD}")
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"unsafe-path-name"}, out)
        self.assertEqual(_unsafe(findings), [f"target/{ODD}"], out)

    def test_h_a_newline_directory_under_node_modules_fails_by_name_in_an_export(self) -> None:
        self.plant(f"node_modules/{ODD}")
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"unsafe-path-name"}, out)
        self.assertEqual(_unsafe(findings), [f"node_modules/{ODD}"], out)

    def test_i_a_checkout_does_not_read_the_name_inside_dot_git(self) -> None:
        env = {"GIT_CONFIG_NOSYSTEM": "1", "PATH": __import__("os").environ["PATH"], "HOME": self._tmp.name}
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.fx.repo)], check=True, capture_output=True, env=env)
        self.plant(f".git/{ODD}")
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(_unsafe(findings), [], out)


if __name__ == "__main__":
    unittest.main()
