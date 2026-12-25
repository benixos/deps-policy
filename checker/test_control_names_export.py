# SPDX-License-Identifier: Apache-2.0
"""The control-character name scan also walks target/ and node_modules/ (never .git).

In an export (a `git archive`, a tarball: no .git, so no index to read the names from) a directory whose name holds a
newline under target/ or node_modules/ used to be skipped by the scan, and only other findings failed the run. These
tests pin that the name is refused by its own finding, on the unit and through the whole checker.

Run: python3 -m unittest discover -s checker -p 'test_*.py' -v   (needs only python3 >= 3.11 and cargo)
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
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


    def test_f_every_bad_name_is_reported_and_in_sorted_order(self) -> None:
        # Planted so that the order os.walk meets them in (the top level first) is not the sorted order, in different
        # directories, under target/ and node_modules/ and outside them, as directories and as a file.
        expect = [
            f"zz\nlast",
            f"crates/app/target/{ODD}",
            f"node_modules/{ODD}",
            "a/b/c\rd",
            "docs/f\ng.txt",
            f"target/debug/{ODD}",
        ]
        for rel in expect[:-2]:
            self.make(rel)
        write(self.repo / "docs" / "f\ng.txt", "x\n")
        self.make(expect[-1])
        self.make("ordinary/dir")
        self.assertEqual(self.found(), sorted(expect))
        self.assertEqual(len(self.found()), len(expect))

    def test_g_symlinks_under_node_modules_are_listed_but_never_followed(self) -> None:
        # pnpm and yarn lay node_modules out with symlinks: one back to its own parent (a loop), one to a directory
        # outside the tree. Neither may be entered; a real directory next to them is still read.
        outside = Path(self._tmp.name + "-outside")
        self.addCleanup(shutil.rmtree, outside, True)
        write(outside / ODD / "f.txt", "x\n")
        self.make(f"node_modules/real/{ODD}")
        try:
            os.symlink("../node_modules", self.repo / "node_modules" / "loop")
            os.symlink(outside, self.repo / "node_modules" / "ext")
            os.symlink("real", self.repo / "node_modules" / "s\nlink")  # a symlink whose own name is bad: listed, by name
            os.symlink("../.pnpm/x", self.repo / "node_modules" / "dangling")
        except OSError as exc:
            self.skipTest(f"cannot symlink: {exc}")
        # A daemon thread with a deadline: a scan that followed the loop must fail this test, not hang the suite.
        result: list[list[str]] = []
        worker = threading.Thread(target=lambda: result.append(self.found()), daemon=True)
        worker.start()
        worker.join(20)
        self.assertFalse(worker.is_alive(), "the scan did not finish: it followed a symlink loop")
        (found,) = result
        self.assertEqual(found, sorted([f"node_modules/real/{ODD}", "node_modules/s\nlink"]))

    def test_h_a_directory_that_cannot_be_listed_is_a_finding_not_silence(self) -> None:
        locked = self.repo / "target" / "locked"
        write(locked / ODD / "f.txt", "x\n")
        os.chmod(locked, 0o111)
        try:
            if os.geteuid() == 0 or os.access(locked, os.R_OK):
                self.skipTest("this user can list a mode 0111 directory")
            (f,) = deps_check._scan_control_names(self.repo, "r", None)
        finally:
            os.chmod(locked, 0o755)  # tearDown must be able to delete it
        self.assertEqual((f.code, f.crate), ("unreadable-dir", "target/locked"))
        self.assertIn("fail closed", f.message)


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

    def test_j_every_bad_name_fails_by_name_and_is_listed_in_order(self) -> None:
        for rel in [f"target/{ODD}", f"node_modules/{ODD}", "crates/app/q\nr", "a\nb"]:
            self.plant(rel)
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        listed = [f["crate"] for f in findings if f["code"] == "unsafe-path-name"]
        self.assertEqual(listed, sorted([f"target/{ODD}", f"node_modules/{ODD}", "crates/app/q\nr", "a\nb"]), out)

    def test_k_a_directory_that_cannot_be_listed_fails_strict(self) -> None:
        locked = self.fx.repo / "target" / "locked"
        self.plant("target/locked/" + ODD)
        os.chmod(locked, 0o111)
        try:
            if os.geteuid() == 0 or os.access(locked, os.R_OK):
                self.skipTest("this user can list a mode 0111 directory")
            rc, findings, out = self.fx.check("strict")
        finally:
            os.chmod(locked, 0o755)  # tearDown must be able to delete it
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"unreadable-dir"}, out)

    # The `.git` skip: the name scan never looks inside `.git`. What a planted `.git` can and cannot do to a tarball.
    def test_l_a_planted_dot_git_that_is_not_a_repository_fails_by_another_finding(self) -> None:
        self.plant(f".git/{ODD}")
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"git-unreadable"}, out)

    def test_m_a_dependency_that_reaches_into_a_planted_dot_git_still_fails(self) -> None:
        env = {"GIT_CONFIG_NOSYSTEM": "1", "PATH": os.environ["PATH"], "HOME": self._tmp.name}
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.fx.repo)], check=True, capture_output=True, env=env)
        odd_dir = self.fx.repo / ".git" / ODD
        try:
            write(odd_dir / "Cargo.toml", '[package]\nname = "evilpkg"\nversion = "0.3.0"\nedition = "2021"\n')
            write(odd_dir / "src" / "lib.rs", "// forged\n")
        except OSError as exc:
            self.skipTest(f"cannot create {ODD!r}: {exc}")
        self.fx.app_deps["evilpkg"] = "{ path = " + json.dumps(f"../../.git/{ODD}") + " }"
        self.fx.write_app()
        self.fx.lock()
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertNotIn("unsafe-path-name", codes(findings), "the name scan is blind inside .git by design")
        self.assertLessEqual({"cargo-tree-failed", "path-not-first-party"}, codes(findings), out)


if __name__ == "__main__":
    unittest.main()
