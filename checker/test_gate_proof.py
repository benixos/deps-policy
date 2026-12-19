# SPDX-License-Identifier: Apache-2.0
"""Gate-proof suite for deps_check.py (0.3 row 24).

Every test builds a synthetic, hermetic fixture: a Cargo workspace whose crates.io dependencies resolve from a
vendored directory source created on the fly, an isolated CARGO_HOME, and its own policy files. Nothing touches the
network or any sibling repository. The unmutated control must pass --mode strict; each injected case must fail closed
with the expected finding code.

Run: python3 -m unittest discover -s checker -p 'test_*.py' -v   (needs only python3 >= 3.11 and cargo)
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECKER = HERE / "deps_check.py"
REPO_ROOT = HERE.parent
TODAY = "2026-12-17"
FUTURE = "2027-12-31"
PAST = "2026-01-01"
TARGET = "x86_64-unknown-linux-gnu"

sys.path.insert(0, str(HERE))
import deps_check  # noqa: E402


def pkgsum(name: str, version: str) -> str:
    return hashlib.sha256(f"fixture:{name}-{version}".encode()).hexdigest()


# name, version -> spec. deps / build_deps: name -> version requirement.
VENDORED = {
    ("alpha", "1.0.0"): {"deps": {"gamma": "1"}},
    ("gamma", "1.0.0"): {},
    ("gamma", "2.0.0"): {},
    ("delta", "1.0.0"): {"deps": {"gamma": "2"}},
    ("beta", "1.0.0"): {},
    ("omega", "1.0.0"): {},
    ("macro-a", "1.0.0"): {"proc_macro": True},
    ("rogue-macro", "1.0.0"): {"proc_macro": True},
    ("buildy", "1.0.0"): {"build_rs": True},
    ("devonly", "1.0.0"): {},
    ("cc", "1.0.0"): {},
    ("zlibish-sys", "1.0.0"): {"links": "z", "build_rs": True, "build_deps": {"cc": "1"}},
    ("blake3", "1.0.0"): {"build_rs": True, "build_deps": {"cc": "1"}},
    ("sighook", "0.3.18"): {
        "build_rs": True,
        "extra_toml": '[features]\ndefault = ["channel"]\nchannel = []\nextended-siginfo-raw = ["dep:cc"]\n[build-dependencies]\ncc = { version = "1.0.0", optional = true }\n',
    },
}


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip(), encoding="utf-8")


def make_vendor(vendor: Path) -> None:
    for (name, ver), spec in VENDORED.items():
        d = vendor / f"{name}-{ver}"
        lines = ["[package]", f'name = "{name}"', f'version = "{ver}"', 'edition = "2021"']
        if spec.get("links"):
            lines.append(f'links = "{spec["links"]}"')
        if spec.get("build_rs"):
            lines.append('build = "build.rs"')
        if spec.get("proc_macro"):
            lines += ["", "[lib]", "proc-macro = true"]
        if spec.get("deps"):
            lines += ["", "[dependencies]"] + [f'{k} = "{v}"' for k, v in spec["deps"].items()]
        if spec.get("build_deps"):
            lines += ["", "[build-dependencies]"] + [f'{k} = "{v}"' for k, v in spec["build_deps"].items()]
        if spec.get("extra_toml"):
            lines += ["", spec["extra_toml"].rstrip()]
        write(d / "Cargo.toml", "\n".join(lines) + "\n")
        write(d / "src" / "lib.rs", "// fixture\n")
        if spec.get("build_rs"):
            write(d / "build.rs", "fn main() {}\n")
        files = {
            str(p.relative_to(d)).replace("\\", "/"): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(d.rglob("*"))
            if p.is_file()
        }
        (d / ".cargo-checksum.json").write_text(json.dumps({"files": files, "package": pkgsum(name, ver)}))


def entry(name, ver, scopes, *, build_script=False, features=None):
    s = [
        "[[crate]]",
        f'name = "{name}"',
        f'version = "{ver}"',
        f'checksum = "{pkgsum(name, ver)}"',
        "scopes = [" + ", ".join(f'"{x}"' for x in scopes) + "]",
    ]
    if build_script:
        s.append("build_script = true")
    if features is not None:
        s.append("allowed_features = [" + ", ".join(f'"{f}"' for f in features) + "]")
    s += ['reason = "fixture"', 'owner = "test"']
    return "\n".join(s)


CONTROL_FOUNDATION = [
    entry("alpha", "1.0.0", ["runtime"], features=[]),
    entry("gamma", "1.0.0", ["runtime"], features=[]),
    entry("gamma", "2.0.0", ["runtime"], features=[]),
    entry("delta", "1.0.0", ["runtime"], features=[]),
    entry("beta", "1.0.0", ["runtime"], features=[]),
    entry("macro-a", "1.0.0", ["proc-macro"], features=[]),
    entry("devonly", "1.0.0", ["dev"]),
    entry("cc", "1.0.0", ["build"], features=[]),
    entry("zlibish-sys", "1.0.0", ["runtime"], build_script=True, features=[]),
    entry("blake3", "1.0.0", ["runtime"], build_script=True, features=[]),
]


class Fixture:
    def __init__(self, base: Path):
        self.base = base
        self.vendor = base / "vendor"
        self.repo = base / "repo"
        self.policy = base / "policy"
        self.cargo_home = base / "cargo-home"
        self.cargo_home.mkdir()
        make_vendor(self.vendor)
        write(
            self.repo / "Cargo.toml",
            """
            [workspace]
            resolver = "2"
            members = ["crates/app"]
            """,
        )
        self.app_manifest = self.repo / "crates" / "app" / "Cargo.toml"
        self.app_deps = {"alpha": '"1"', "macro-a": '"1"', "beta": '{ version = "1", optional = true }'}
        self.app_dev = {"devonly": '"1"'}
        self.app_build: dict[str, str] = {}
        self.app_default: list[str] = []
        self.write_app()
        write(self.repo / "crates" / "app" / "src" / "lib.rs", "// app\n")
        write(self.repo / ".github" / "CODEOWNERS", "* @fixture-owner\n")
        self.foundation = list(CONTROL_FOUNDATION)
        self.exceptions: list[str] = []
        self.patches: list[str] = []
        self.skips: list[str] = []
        self.native_allow: list[str] = []
        self.native_deny: list[str] = []
        self.first_party = [("app", "crates/app")]
        self.budget = 3  # alpha, gamma 1, macro-a
        self.write_policy()
        self.lock()

    # -- repo
    def write_app(self) -> None:
        lines = ["[package]", 'name = "app"', 'version = "0.1.0"', 'edition = "2021"', "", "[dependencies]"]
        lines += [f"{k} = {v}" for k, v in self.app_deps.items()]
        lines += ["", "[dev-dependencies]"] + [f"{k} = {v}" for k, v in self.app_dev.items()]
        if self.app_build:
            lines += ["", "[build-dependencies]"] + [f"{k} = {v}" for k, v in self.app_build.items()]
        lines += ["", "[features]", "default = [" + ", ".join(f'"{f}"' for f in self.app_default) + "]", 'extra = ["dep:beta"]']
        write(self.app_manifest, "\n".join(lines) + "\n")

    def env(self) -> dict:
        env = dict(os.environ)
        env["CARGO_HOME"] = str(self.cargo_home)
        env["CARGO_NET_OFFLINE"] = "true"
        env.pop("RUSTC_WRAPPER", None)
        return env

    def lock(self) -> None:
        cmd = [
            "cargo", "generate-lockfile", "--offline", "--manifest-path", str(self.repo / "Cargo.toml"),
            "--config", 'source.crates-io.replace-with="fixture-vendor"',
            "--config", f'source.fixture-vendor.directory="{self.vendor.as_posix()}"',
        ]
        proc = subprocess.run(cmd, cwd=self.base, env=self.env(), capture_output=True, text=True)
        if proc.returncode != 0:
            raise AssertionError(f"fixture lock failed: {proc.stderr}")

    # -- policy
    def write_policy(self) -> None:
        fp = ", ".join(f'{{ name = "{n}", path = "{p}" }}' for n, p in self.first_party)
        write(
            self.policy / "roots.toml",
            f"""
            schema = 1
            [[root]]
            id = "fixture"
            repo = "fixture/repo"
            targets = ["{TARGET}"]
            first_party = [{fp}]
            """,
        )
        write(
            self.policy / "budgets.toml",
            f"""
            schema = 1
            [[artifact]]
            id = "app"
            root = "fixture"
            package = "app"
            privileged = true
            baseline = {self.budget}
            ceiling = {self.budget}
            """,
        )
        (self.policy / "foundation.toml").write_text("schema = 1\n\n" + "\n\n".join(self.foundation) + "\n")
        (self.policy / "exceptions.toml").write_text("schema = 1\n\n" + "\n\n".join(self.exceptions + self.patches) + "\n")
        (self.policy / "skip.toml").write_text("schema = 1\n\n" + "\n\n".join(self.skips) + "\n")
        (self.policy / "native.toml").write_text(
            'schema = 1\n\n[detect]\nbuild_dependencies = ["cc", "cmake", "bindgen"]\nsource_extensions = [".c", ".S", ".a"]\n\n'
            + "\n\n".join(self.native_allow + self.native_deny)
            + "\n"
        )

    # -- run
    def run(self, *args: str) -> subprocess.CompletedProcess:
        cmd = [sys.executable, str(CHECKER), "--policy-dir", str(self.policy), *args]
        return subprocess.run(cmd, cwd=self.base, env=self.env(), capture_output=True, text=True)

    def check(self, mode: str = "strict") -> tuple[int, list[dict], str]:
        proc = self.run(
            "check", "--mode", mode, "--repo", str(self.repo), "--root", "fixture",
            "--vendor-dir", str(self.vendor), "--today", TODAY, "--json",
        )
        if proc.returncode == deps_check.EXIT_ERROR:
            raise AssertionError(f"policy error: {proc.stderr}")
        doc = json.loads(proc.stdout)
        findings = [f for r in doc["roots"] for f in r["findings"]]
        return proc.returncode, findings, proc.stdout


def codes(findings: list[dict]) -> set[str]:
    return {f["code"] for f in findings}


@unittest.skipIf(shutil.which("cargo") is None, "cargo is required for the gate-proof suite")
class GateProof(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-gate-")
        self.fx = Fixture(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def assertFailsClosed(self, expected_code: str, crate: str | None = None) -> list[dict]:
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, f"expected strict failure, got rc={rc}\n{out}")
        self.assertIn(expected_code, codes(findings), out)
        if crate is not None:
            self.assertTrue(
                any(f["code"] == expected_code and crate in (f["crate"] + f["message"]) for f in findings), out
            )
        # Advisory mode reports the same findings but does not block (0.2 behaviour).
        rc_adv, findings_adv, _ = self.fx.check("advisory")
        self.assertEqual(rc_adv, deps_check.EXIT_OK)
        self.assertIn(expected_code, codes(findings_adv))
        return findings

    def add_dep(self, name: str, spec: str = '"1"', table: str = "deps") -> None:
        getattr(self.fx, {"deps": "app_deps", "dev": "app_dev", "build": "app_build"}[table])[name] = spec
        self.fx.write_app()

    # 1
    def test_01_unmutated_control_passes_strict(self) -> None:
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        self.assertEqual(findings, [], out)

    # 2
    def test_02_unlisted_crate_fails(self) -> None:
        self.add_dep("omega")
        self.fx.lock()
        self.assertFailsClosed("unlisted", "omega@1.0.0")

    # 3
    def test_03_second_semver_version_fails_unless_skipped(self) -> None:
        self.add_dep("delta")  # delta -> gamma 2, alpha -> gamma 1
        self.fx.budget = 5
        self.fx.write_policy()
        self.fx.lock()
        self.assertFailsClosed("duplicate-version", "gamma")
        # A dated, unexpired skip entry for the transitive version clears it ...
        self.fx.skips.append(
            f'[[skip]]\nroot = "fixture"\nname = "gamma"\nversion = "1.0.0"\nreason = "fixture"\nexpires = {FUTURE}'
        )
        self.fx.write_policy()
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        # ... but a direct crate can never be skipped.
        self.add_dep("gamma", '"2"')
        self.fx.lock()
        self.assertFailsClosed("duplicate-direct", "gamma")

    # 4
    def test_04_expired_exception_or_skip_fails(self) -> None:
        self.add_dep("omega")
        self.fx.lock()
        exc = (
            '[[exception]]\nname = "omega"\nversion = "1.0.0"\nchecksum = "{ck}"\nroot = "fixture"\n'
            'artifacts = ["app"]\nscopes = ["runtime"]\nallowed_features = []\nreason = "fixture T2"\nruled_by = "test"\nexpires = {exp}'
        )
        self.fx.budget = 4
        self.fx.exceptions = [exc.format(ck=pkgsum("omega", "1.0.0"), exp=FUTURE)]
        self.fx.write_policy()
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        self.fx.exceptions = [exc.format(ck=pkgsum("omega", "1.0.0"), exp=PAST)]
        self.fx.write_policy()
        self.assertFailsClosed("exception-expired", "omega")
        # Expired skip entry.
        self.fx.exceptions = [exc.format(ck=pkgsum("omega", "1.0.0"), exp=FUTURE)]
        self.fx.skips = [f'[[skip]]\nroot = "fixture"\nname = "gamma"\nversion = "1.0.0"\nreason = "fixture"\nexpires = {PAST}']
        self.fx.write_policy()
        self.assertFailsClosed("skip-expired", "gamma")

    def test_04b_exception_without_reason_or_expiry_is_a_policy_error(self) -> None:
        self.fx.exceptions = [
            f'[[exception]]\nname = "omega"\nversion = "1.0.0"\nchecksum = "{pkgsum("omega", "1.0.0")}"\nroot = "fixture"\n'
            'artifacts = ["app"]\nscopes = ["runtime"]\nreason = ""\nruled_by = "test"\nexpires = 2027-01-01'
        ]
        self.fx.write_policy()
        proc = self.fx.run("check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture")
        self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)

    # 5
    def test_05_git_source_fails(self) -> None:
        self.add_dep("omega", '{ git = "https://example.invalid/omega.git" }')
        self.assertFailsClosed("source-git", "omega")
        # Lock-only injection (manifest untouched) is caught as well.
        self.fx.app_deps.pop("omega")
        self.fx.write_app()
        self.fx.lock()
        with (self.fx.repo / "Cargo.lock").open("a") as fh:
            fh.write('\n[[package]]\nname = "omega"\nversion = "1.0.0"\nsource = "git+https://example.invalid/omega.git#0123456789abcdef"\n')
        self.assertFailsClosed("source-git", "omega@1.0.0")

    # 6
    def test_06_private_registry_source_fails(self) -> None:
        self.add_dep("omega", '{ version = "1", registry = "private" }')
        self.assertFailsClosed("source-registry", "omega")
        self.fx.app_deps.pop("omega")
        self.fx.write_app()
        self.fx.lock()
        with (self.fx.repo / "Cargo.lock").open("a") as fh:
            fh.write(
                '\n[[package]]\nname = "omega"\nversion = "1.0.0"\nsource = "sparse+https://registry.example.invalid/index/"\n'
                f'checksum = "{pkgsum("omega", "1.0.0")}"\n'
            )
        self.assertFailsClosed("source-registry", "omega@1.0.0")

    # 7
    def test_07_unlisted_build_script_crate_fails(self) -> None:
        self.add_dep("buildy", table="build")
        self.fx.budget = 4
        self.fx.write_policy()
        self.fx.lock()
        findings = self.assertFailsClosed("unlisted", "buildy@1.0.0")
        self.assertTrue(any("build scope" in f["message"] for f in findings if f["code"] == "unlisted"))
        # Listing it without build_script = true still fails: the build script itself must be declared.
        self.fx.foundation.append(entry("buildy", "1.0.0", ["build"], features=[]))
        self.fx.write_policy()
        self.assertFailsClosed("build-script-unlisted", "buildy@1.0.0")
        # A runtime-only listed crate used at build time fails on scope.
        self.fx.foundation[-1] = entry("buildy", "1.0.0", ["build"], build_script=True, features=[])
        self.add_dep("omega", table="build")
        self.fx.foundation.append(entry("omega", "1.0.0", ["runtime"], features=[]))
        self.fx.budget = 5
        self.fx.write_policy()
        self.fx.lock()
        self.assertFailsClosed("scope-unlisted", "omega@1.0.0")

    # 8
    def test_08_feature_over_budget_fails(self) -> None:
        self.fx.app_default = ["extra"]  # pulls beta: 4 > ceiling 3
        self.fx.write_app()
        self.fx.lock()
        self.assertFailsClosed("budget-exceeded", "app")

    def test_08b_ceiling_above_baseline_is_refused(self) -> None:
        text = (self.fx.policy / "budgets.toml").read_text().replace("ceiling = 3", "ceiling = 4")
        (self.fx.policy / "budgets.toml").write_text(text)
        proc = self.fx.run("check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture")
        self.assertEqual(proc.returncode, deps_check.EXIT_ERROR)
        self.assertIn("ratchet-only", proc.stderr)

    # 9
    def test_09_unlisted_native_crate_fails(self) -> None:
        self.add_dep("zlibish-sys")
        self.fx.budget = 5
        self.fx.write_policy()
        self.fx.lock()
        findings = self.assertFailsClosed("native-unruled", "zlibish-sys@1.0.0")
        msg = next(f["message"] for f in findings if f["code"] == "native-unruled")
        self.assertIn("-sys name", msg)
        self.assertIn("links", msg)
        self.assertIn("build-dependency on cc", msg)
        # A ruling in native.toml clears it; a deny always wins.
        self.fx.native_allow = ['[[allow]]\nname = "zlibish-sys"\nreason = "fixture ruling"']
        self.fx.write_policy()
        rc, _, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        self.fx.native_deny = ['[[deny]]\nname = "zlibish-sys"\nreason = "fixture deny"']
        self.fx.write_policy()
        self.assertFailsClosed("native-denied", "zlibish-sys@1.0.0")

    def test_09b_blake3_is_detected_through_its_cc_build_dependency(self) -> None:
        self.add_dep("blake3")
        self.fx.budget = 5
        self.fx.write_policy()
        self.fx.lock()
        self.assertFailsClosed("native-unruled", "blake3@1.0.0")

    def test_09c_native_allow_forbid_build_dep_and_feature_catch_non_privileged(self) -> None:
        # Even on a non-privileged artifact (where foundation.toml allowed_features is not checked),
        # enabling a forbidden feature or pulling a forbidden build-dependency on an allowed native
        # crate (like signal-hook/extended-siginfo-raw -> cc) must fail closed.
        self.fx.foundation.append(entry("sighook", "0.3.18", ["runtime"], build_script=True))
        self.fx.native_allow = [
            '[[allow]]\nname = "sighook"\nversions = ["0.3.18"]\nforbid_build_dependencies = ["cc"]\nforbid_features = ["extended-siginfo-raw"]\nreason = "fixture no-C rule"'
        ]
        self.fx.budget = 6
        self.add_dep("sighook", '{ version = "0.3.18", default-features = false, features = ["channel"] }')
        self.fx.write_policy()
        # Explicitly mark `app` non-privileged so only native.toml guards can catch the escalation.
        bp = self.fx.policy / "budgets.toml"
        bp.write_text(bp.read_text().replace("privileged = true", "privileged = false"))
        self.fx.lock()
        rc, _, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        # Enabling the forbidden feature on the non-privileged artifact trips both guards.
        self.fx.app_deps["sighook"] = '{ version = "0.3.18", default-features = false, features = ["channel", "extended-siginfo-raw"] }'
        self.fx.write_app()
        self.fx.lock()
        findings = self.assertFailsClosed("native-forbidden-feature", "sighook@0.3.18")
        codes = {f["code"] for f in findings}
        self.assertIn("native-forbidden-build-dep", codes)

    # 10
    def test_10_vendored_path_crate_outside_first_party_fails(self) -> None:
        write(self.fx.repo / "vendored" / "libfoo" / "Cargo.toml", '[package]\nname = "libfoo"\nversion = "0.1.0"\nedition = "2021"\n')
        write(self.fx.repo / "vendored" / "libfoo" / "src" / "lib.rs", "// vendored\n")
        self.add_dep("libfoo", '{ path = "../../vendored/libfoo" }')
        self.fx.lock()
        self.assertFailsClosed("path-not-first-party", "vendored/libfoo")
        # Listed but not covered by CODEOWNERS also fails.
        self.fx.first_party.append(("libfoo", "vendored/libfoo"))
        self.fx.write_policy()
        write(self.fx.repo / ".github" / "CODEOWNERS", "/crates/ @fixture-owner\n")
        self.assertFailsClosed("codeowners", "libfoo")

    # 11
    def test_11_unlisted_proc_macro_fails(self) -> None:
        self.add_dep("rogue-macro")
        self.fx.budget = 4
        self.fx.write_policy()
        self.fx.lock()
        findings = self.assertFailsClosed("unlisted", "rogue-macro@1.0.0")
        self.assertTrue(any("proc-macro scope" in f["message"] for f in findings if f["code"] == "unlisted"))

    # 12
    def test_12_patch_section_fails(self) -> None:
        write(self.fx.repo / "patched" / "alpha" / "Cargo.toml", '[package]\nname = "alpha"\nversion = "1.0.0"\nedition = "2021"\n')
        write(self.fx.repo / "patched" / "alpha" / "src" / "lib.rs", "// patched\n")
        with (self.fx.repo / "Cargo.toml").open("a") as fh:
            fh.write('\n[patch.crates-io]\nalpha = { path = "patched/alpha" }\n')
        self.assertFailsClosed("patch", "alpha")

    # 13
    def test_13_cargo_config_source_replacement_fails(self) -> None:
        write(
            self.fx.repo / ".cargo" / "config.toml",
            """
            [source.crates-io]
            replace-with = "mirror"

            [source.mirror]
            registry = "sparse+https://mirror.example.invalid/index/"
            """,
        )
        self.assertFailsClosed("cargo-config", ".cargo/config.toml")

    # 14
    def test_14_generate_deny_check_catches_drift(self) -> None:
        out = self.fx.base / "deny.toml"
        proc = self.fx.run("generate-deny", "--output", str(out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        proc = self.fx.run("generate-deny", "--output", str(out), "--check")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        deny = tomllib.loads(out.read_text())
        self.assertIn({"crate": "alpha@1.0.0", "reason": "T1 Foundation"}, deny["bans"]["allow"])
        self.assertEqual(deny["sources"]["unknown-git"], "deny")
        self.assertEqual(deny["sources"]["allow-git"], [])
        self.assertIn({"crate": "zlibish-sys@1.0.0"}, deny["bans"]["build"]["allow-build-scripts"])
        # Drift: a policy change without regenerating.
        self.fx.foundation.append(entry("omega", "1.0.0", ["runtime"]))
        self.fx.write_policy()
        proc = self.fx.run("generate-deny", "--output", str(out), "--check")
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS)
        self.assertIn("omega@1.0.0", proc.stdout)
        # Drift: a hand edit.
        self.fx.run("generate-deny", "--output", str(out))
        out.write_text(out.read_text().replace('unknown-git = "deny"', 'unknown-git = "allow"'))
        proc = self.fx.run("generate-deny", "--output", str(out), "--check")
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS)

    def test_14b_committed_deny_toml_matches_committed_policy(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(CHECKER), "generate-deny", "--check"], capture_output=True, text=True, cwd=REPO_ROOT
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    # 15
    def test_15_bom_is_cyclonedx_1_5_with_tiers_and_checksums(self) -> None:
        out = self.fx.base / "bom.json"
        proc = self.fx.run(
            "bom", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor),
            "--today", TODAY, "--artifact", "app", "--output", str(out),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        bom = json.loads(out.read_text())
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.5")
        self.assertRegex(bom["serialNumber"], r"^urn:uuid:[0-9a-f-]{36}$")
        self.assertEqual(bom["version"], 1)
        comps = {c["bom-ref"]: c for c in bom["components"]}
        alpha = comps["pkg:cargo/alpha@1.0.0"]
        self.assertEqual(alpha["purl"], "pkg:cargo/alpha@1.0.0")
        self.assertEqual(alpha["hashes"], [{"alg": "SHA-256", "content": pkgsum("alpha", "1.0.0")}])
        props = {p["name"]: p["value"] for p in alpha["properties"]}
        self.assertEqual(props["benixos:tier"], "T1")
        self.assertEqual(props["benixos:cargo-lock-checksum"], pkgsum("alpha", "1.0.0"))
        self.assertEqual({p["name"]: p["value"] for p in comps["path:app"]["properties"]}["benixos:tier"], "T0")
        self.assertIn("pkg:cargo/macro-a@1.0.0", comps)
        self.assertNotIn("pkg:cargo/devonly@1.0.0", comps)  # artifact BOM = release closure, no dev-deps
        for c in bom["components"]:
            for h in c.get("hashes", []):
                self.assertEqual(h["alg"], "SHA-256")
                self.assertRegex(h["content"], r"^[0-9a-f]{64}$")
        app_deps = next(d for d in bom["dependencies"] if d["ref"] == "path:app")
        self.assertIn("pkg:cargo/alpha@1.0.0", app_deps["dependsOn"])
        # Deterministic: same inputs, same bytes.
        proc2 = self.fx.run(
            "bom", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor),
            "--today", TODAY, "--artifact", "app",
        )
        self.assertEqual(json.loads(proc2.stdout), bom)

    # Extra fail-closed properties.
    def test_16_checksum_mismatch_fails(self) -> None:
        self.fx.foundation[0] = self.fx.foundation[0].replace(pkgsum("alpha", "1.0.0"), "0" * 64)
        self.fx.write_policy()
        self.assertFailsClosed("checksum-mismatch", "alpha@1.0.0")

    def test_17_privileged_feature_not_allowed_fails(self) -> None:
        self.fx.foundation = [e for e in self.fx.foundation if 'name = "alpha"' not in e]
        self.fx.foundation.append(entry("alpha", "1.0.0", ["runtime"]))  # no allowed_features
        self.fx.write_policy()
        self.assertFailsClosed("features-unruled", "alpha@1.0.0")

    def test_18_unresolvable_offline_fails_closed(self) -> None:
        self.add_dep("not-vendored")  # no lock update possible: cargo tree --locked --offline fails
        self.assertFailsClosed("cargo-tree-failed")

    # Cross-review of e4230ad, blocking finding 1: symlinks must not hide anything from the static scan.
    def test_19_symlinked_cargo_dir_with_config_fails(self) -> None:
        outside = self.fx.base / "elsewhere" / ".cargo"
        write(
            outside / "config.toml",
            """
            [source.crates-io]
            replace-with = "mirror"

            [source.mirror]
            registry = "sparse+https://mirror.example.invalid/index/"
            """,
        )
        (self.fx.repo / ".cargo").symlink_to(outside, target_is_directory=True)
        self.assertFailsClosed("symlink", ".cargo")
        # Nested in a member, too.
        (self.fx.repo / ".cargo").unlink()
        (self.fx.repo / "crates" / "app" / ".cargo").symlink_to(outside, target_is_directory=True)
        self.assertFailsClosed("symlink", "crates/app/.cargo")

    def test_19b_symlinked_manifest_lock_or_config_fails(self) -> None:
        # A symlinked Cargo.toml (even one that dangles) is its own finding.
        write(self.fx.base / "elsewhere" / "Cargo.toml", '[package]\nname = "x"\nversion = "0.1.0"\n')
        (self.fx.repo / "stray").mkdir()
        (self.fx.repo / "stray" / "Cargo.toml").symlink_to(self.fx.base / "elsewhere" / "Cargo.toml")
        (self.fx.repo / "dangling").mkdir()
        (self.fx.repo / "dangling" / "Cargo.toml").symlink_to(self.fx.base / "does-not-exist.toml")
        findings = self.assertFailsClosed("symlink", "stray/Cargo.toml")
        self.assertTrue(any(f["code"] == "symlink" and "dangling/Cargo.toml" in f["message"] for f in findings))
        # The root Cargo.lock as a symlink.
        shutil.rmtree(self.fx.repo / "stray")
        shutil.rmtree(self.fx.repo / "dangling")
        lock = self.fx.repo / "Cargo.lock"
        real = self.fx.base / "real.lock"
        shutil.move(lock, real)
        lock.symlink_to(real)
        self.assertFailsClosed("symlink", "Cargo.lock")
        lock.unlink()
        shutil.move(real, lock)
        # A real .cargo directory holding a symlinked config.toml.
        write(self.fx.base / "elsewhere" / "config.toml", "[build]\n")
        (self.fx.repo / ".cargo").mkdir()
        (self.fx.repo / ".cargo" / "config.toml").symlink_to(self.fx.base / "elsewhere" / "config.toml")
        self.assertFailsClosed("symlink", ".cargo/config.toml")

    # Cross-review of e4230ad, blocking finding 3: `*` must not cross `/` in CODEOWNERS.
    def test_20_codeowners_single_star_does_not_cover_nested_files(self) -> None:
        write(self.fx.repo / ".github" / "CODEOWNERS", "/crates/* @fixture-owner\n")
        self.assertFailsClosed("codeowners", "app")
        # `**` does cross `/`, and so does a directory pattern.
        for pat in ("/crates/**", "/crates/", "/crates/app/", "crates/app", "**/app/"):
            write(self.fx.repo / ".github" / "CODEOWNERS", f"{pat} @fixture-owner\n")
            rc, findings, out = self.fx.check("strict")
            self.assertEqual(rc, deps_check.EXIT_OK, f"{pat}: {out}")

    # Polish: a malformed Cargo.lock is a clean finding, not a traceback.
    def test_21_malformed_lock_is_a_finding_not_a_traceback(self) -> None:
        (self.fx.repo / "Cargo.lock").write_text("this is [not toml\n")
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertIn("lock-unreadable", codes(findings), out)
        (self.fx.repo / "Cargo.lock").write_text('version = 3\n\n[[package]]\nversion = "1.0.0"\n')
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertIn("lock-unreadable", codes(findings), out)

    def test_22_pkg_config_build_dependency_is_native(self) -> None:
        policy = deps_check.load_policy(self.fx.policy)
        for dep in ("pkg-config", "vcpkg", "cxx-build", "nasm-rs"):
            self.assertIn(dep, deps_check.DEFAULT_NATIVE_BUILD_DEPS)
        committed = deps_check.load_policy(REPO_ROOT / "policy")
        for dep in ("cc", "cmake", "bindgen", "pkg-config", "vcpkg", "cxx-build", "nasm-rs"):
            self.assertIn(dep, committed.native_detect_build_deps)
        info = deps_check.CrateInfo("libfoo", "1.0.0", None, None, build_dep_names={"pkg-config"})
        policy.native_detect_build_deps = list(deps_check.DEFAULT_NATIVE_BUILD_DEPS)
        deps_check._detect_native(policy, info, None, False)
        self.assertIn("build-dependency on pkg-config", info.native_reasons)


def _git(cwd: Path, *args: str) -> str:
    cmd = ["git", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args]
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"})
    if proc.returncode != 0:
        raise AssertionError(f"git {args} failed: {proc.stderr}")
    return proc.stdout.strip()


BUDGETS = """
schema = 1

[[artifact]]
id = "benix"
root = "benixos"
package = "benix"
privileged = true
baseline = 29
ceiling = 29

[[artifact]]
id = "venue-ctl"
root = "benixos"
package = "venue-ctl"
baseline = 45
ceiling = 45
"""


@unittest.skipIf(shutil.which("git") is None, "git is required for the ratchet tests")
class Ratchet(unittest.TestCase):
    """Cross-review of e4230ad, blocking finding 2: the budget ratchet cannot be bypassed."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-ratchet-")
        self.top = Path(self._tmp.name)
        _git(self.top, "init", "-q", "-b", "main")
        (self.top / "README").write_text("no policy yet\n")
        _git(self.top, "add", "README")
        _git(self.top, "commit", "-q", "-m", "before policy")
        self.pre = _git(self.top, "rev-parse", "HEAD")
        shutil.copytree(REPO_ROOT / "policy", self.top / "policy")
        self.budgets = self.top / "policy" / "budgets.toml"
        self.budgets.write_text(BUDGETS.lstrip())
        _git(self.top, "add", "policy")
        _git(self.top, "commit", "-q", "-m", "policy")
        self.base = _git(self.top, "rev-parse", "HEAD")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def ratchet(self, base: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(CHECKER), "--policy-dir", str(self.top / "policy"), "ratchet", "--base", base],
            capture_output=True, text=True, cwd=self.top,
        )

    def edit(self, old: str, new: str) -> None:
        text = self.budgets.read_text()
        self.assertIn(old, text)
        self.budgets.write_text(text.replace(old, new, 1))

    def test_control_unchanged_and_lowered_pass(self) -> None:
        self.assertEqual(self.ratchet(self.base).returncode, deps_check.EXIT_OK)
        self.edit("baseline = 29\nceiling = 29", "baseline = 29\nceiling = 28")
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)

    def test_absent_at_valid_commit_passes(self) -> None:
        proc = self.ratchet(self.pre)
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)
        self.assertIn("does not exist there", proc.stdout)

    def test_bad_base_ref_fails_closed(self) -> None:
        for bad in ("no-such-ref", "0" * 40, "", "--all", f"{self.base}:policy/budgets.toml"):
            proc = self.ratchet(bad)
            self.assertNotEqual(proc.returncode, deps_check.EXIT_OK, f"{bad!r}: {proc.stdout}")
            self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, f"{bad!r}: {proc.stdout + proc.stderr}")
            self.assertNotIn("Traceback", proc.stderr)

    def test_raised_ceiling_fails(self) -> None:
        self.edit("baseline = 29\nceiling = 29", "baseline = 30\nceiling = 30")
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout)
        self.assertIn("ceiling raised", proc.stdout)

    def test_deleted_artifact_fails(self) -> None:
        text = self.budgets.read_text()
        self.budgets.write_text(text[: text.index('[[artifact]]\nid = "venue-ctl"')])
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout)
        self.assertIn("venue-ctl was removed", proc.stdout)

    def test_renamed_artifact_fails_even_with_a_ruling(self) -> None:
        self.edit('id = "venue-ctl"', 'id = "venue-ctl2"\nruled_by = "someone"')
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout)
        self.assertIn("venue-ctl was removed or renamed", proc.stdout)

    def test_new_artifact_needs_a_ruling(self) -> None:
        extra = '\n[[artifact]]\nid = "newbie"\nroot = "benixos"\npackage = "newbie"\nbaseline = 99\nceiling = 99\n'
        self.budgets.write_text(self.budgets.read_text() + extra)
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout)
        self.assertIn("newbie is new", proc.stdout)
        self.budgets.write_text(self.budgets.read_text().replace('id = "newbie"', 'id = "newbie"\nruled_by = "DJ 2026-12-17"'))
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)

    def test_privileged_true_to_false_fails(self) -> None:
        self.edit("privileged = true", "privileged = false")
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout)
        self.assertIn("privileged changed true -> false", proc.stdout)
        self.edit("privileged = false\n", "")  # dropping the key is the same as false
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout)

    def test_repointed_artifact_fails(self) -> None:
        self.edit('package = "venue-ctl"', 'package = "tiny"')
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout)
        self.assertIn("that is a rename", proc.stdout)


class Units(unittest.TestCase):
    def test_compat_class(self) -> None:
        cc = deps_check.compat_class
        self.assertEqual(cc("1.2.3"), "1")
        self.assertEqual(cc("0.3.9"), "0.3")
        self.assertEqual(cc("0.0.4"), "0.0.4")
        self.assertEqual(cc("1.2.3+spec-1.1.0"), "1")
        self.assertNotEqual(cc("2.0.0"), cc("3.0.0"))

    def test_parse_tree_scopes(self) -> None:
        text = "\n".join(
            [
                "app v0.1.0 (/r/crates/app)|",
                "├── alpha v1.0.0|",
                "│   └── gamma v1.0.0|",
                "└── macro-a v1.0.0 (proc-macro)|",
                "    └── syn v2.0.0|",
                "[build-dependencies]",
                "└── cc v1.0.0|",
                "[dev-dependencies]",
                "└── devonly v1.0.0|",
            ]
        )
        nodes = {n.name: n for n in deps_check.parse_tree(text)}
        self.assertTrue(nodes["app"].is_path)
        self.assertEqual(nodes["alpha"].scope, "runtime")
        self.assertEqual(nodes["gamma"].scope, "runtime")
        self.assertEqual(nodes["macro-a"].scope, "proc-macro")
        self.assertEqual(nodes["syn"].scope, "build")
        self.assertEqual(nodes["cc"].scope, "build")
        self.assertEqual(nodes["devonly"].scope, "dev")

    def test_codeowners(self) -> None:
        cov = deps_check.codeowners_covers
        self.assertTrue(cov([("*", ["@a"])], "crates/x"))
        self.assertTrue(cov([("/crates/", ["@a"])], "crates/x"))
        self.assertFalse(cov([("/crates/", ["@a"])], "vendored/x"))
        self.assertFalse(cov([("*", ["@a"]), ("/vendored/", [])], "vendored/x"))
        self.assertTrue(cov([("*", ["@a"])], "."))

    def test_codeowners_star_does_not_cross_slash(self) -> None:
        owns, cov = deps_check.codeowners_owns, deps_check.codeowners_covers
        rules = [("/crates/*", ["@a"])]
        self.assertTrue(owns(rules, "crates/Cargo.toml"))
        self.assertFalse(owns(rules, "crates/benix/src/lib.rs"))
        self.assertFalse(cov(rules, "crates/benix"))
        self.assertFalse(cov(rules, "crates/benix", ["crates/benix/src/lib.rs"]))
        self.assertFalse(owns([("/crates/*/src", ["@a"])], "crates/benix/x/src/lib.rs"))
        self.assertTrue(owns([("/crates/*/src", ["@a"])], "crates/benix/src/lib.rs"))
        self.assertTrue(cov([("/crates/**", ["@a"])], "crates/benix"))
        self.assertTrue(owns([("/crates/**/lib.rs", ["@a"])], "crates/benix/src/lib.rs"))
        self.assertTrue(owns([("/crates/**/lib.rs", ["@a"])], "crates/lib.rs"))
        self.assertTrue(cov([("**/benix", ["@a"])], "crates/benix"))
        self.assertTrue(cov([("benix/", ["@a"])], "crates/benix"))
        self.assertFalse(owns([("/benix/", ["@a"])], "crates/benix/src/lib.rs"))
        self.assertFalse(owns([("*.rs", ["@a"])], "crates/benix/Cargo.toml"))
        self.assertTrue(owns([("*.rs", ["@a"])], "crates/benix/src/lib.rs"))
        self.assertFalse(owns([("/crates/ben?x", ["@a"])], "crates/benix/src/lib.rs"))  # wildcard tail: strict
        # Fail closed on ambiguity: a broad-reading un-own after an owning rule wins.
        self.assertFalse(owns([("*", ["@a"]), ("/crates/*", [])], "crates/benix/src/lib.rs"))
        # Unsupported negation is skipped, as GitHub skips it.
        self.assertFalse(owns([("!/crates/", ["@a"])], "crates/benix/src/lib.rs"))

    def test_budget_types_are_not_coerced(self) -> None:
        import re

        good = (REPO_ROOT / "policy" / "budgets.toml").read_text()
        cases = [
            (r"privileged = true", 'privileged = "false"'),
            (r"privileged = true", "privileged = 1"),
            (r"ceiling = \d+", "ceiling = true"),
            (r"baseline = \d+", "baseline = true"),
            (r"ceiling = \d+", 'ceiling = "29"'),
        ]
        for pat, new in cases:
            with tempfile.TemporaryDirectory() as d:
                pol = Path(d) / "policy"
                shutil.copytree(REPO_ROOT / "policy", pol)
                mutated, n = re.subn(pat, new, good, count=1)
                self.assertEqual(n, 1, msg=f"pattern {pat!r} not found in budgets.toml")
                (pol / "budgets.toml").write_text(mutated)
                with self.assertRaises(deps_check.PolicyError, msg=new):
                    deps_check.load_policy(pol)

    def test_committed_policy_loads(self) -> None:
        policy = deps_check.load_policy(REPO_ROOT / "policy")
        self.assertIn("benixos", policy.roots)
        self.assertTrue(all(a.ceiling <= a.baseline for a in policy.artifacts))
        self.assertTrue(any(r.name == "ring" for r in policy.native_allow))


if __name__ == "__main__":
    unittest.main()
