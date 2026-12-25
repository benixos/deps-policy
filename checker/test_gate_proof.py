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
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import tomllib
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHECKER = HERE / "deps_check.py"
REPO_ROOT = HERE.parent
TODAY = "2026-12-17"
FUTURE = "2027-12-31"
NEAR = "2027-02-01"  # 46 days after TODAY: inside the 90-day window an overlay skip may use
PAST = "2026-01-01"
TARGET = "x86_64-unknown-linux-gnu"
TODAY_DATE = __import__("datetime").date.fromisoformat(TODAY)
# Every root names the four counted triples (the checker refuses fewer); written out here, not imported, so the test pins them.
COUNTED_TARGETS = ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-apple-darwin"]
TARGETS_TOML = "[" + ", ".join(f'"{t}"' for t in COUNTED_TARGETS) + "]"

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
    # The studio's published crates in the fixture: `fpkit` is the listed first-party crate (it depends on another listed
    # one and on a third-party crate), `fpkit-extra` and `fp-kit` are look-alikes that are not listed.
    ("fpkit", "1.0.0"): {"deps": {"fpkit-core": "1", "omega": "1"}},
    ("fpkit-core", "1.0.0"): {},
    ("fpuser", "1.0.0"): {"deps": {"fpkit": "1"}},
    ("fpkit-extra", "1.0.0"): {},
    ("fp-kit", "1.0.0"): {},
    ("fpkit-sys", "1.0.0"): {"links": "fp", "build_rs": True, "build_deps": {"cc": "1"}},
    ("cc", "1.0.0"): {},
    ("zlibish-sys", "1.0.0"): {"links": "z", "build_rs": True, "build_deps": {"cc": "1"}},
    ("blake3", "1.0.0"): {"build_rs": True, "build_deps": {"cc": "1"}},
    # A native crate (a build script on cc, as blake3's) with two versions, for the version-pin tests; no other test depends on it.
    ("hashy", "1.0.0"): {"build_rs": True, "build_deps": {"cc": "1"}},
    ("hashy", "1.0.1"): {"build_rs": True, "build_deps": {"cc": "1"}},
    # Versions that a prefix or a build-metadata match of "1.0.1" would let through: the ruling must be for that version exactly.
    ("hashy", "1.0.10"): {"build_rs": True, "build_deps": {"cc": "1"}},
    ("hashy", "1.0.1-rc1"): {"build_rs": True, "build_deps": {"cc": "1"}},
    ("hashm", "1.0.1+x"): {"build_rs": True, "build_deps": {"cc": "1"}},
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


TEAM = "github:slash-builder:crates"
USER = "dlockamy"


def first_party_toml(names, *, team=TEAM, repo="private", teams=(TEAM,), users=(USER,), allowlist=True) -> str:
    out = ["schema = 1"]
    if allowlist:
        out += [f"allowed_owner_teams = {json.dumps(list(teams))}", f"allowed_owner_users = {json.dumps(list(users))}"]
    for n in names:
        out += ["", "[[crate]]", f"name = {json.dumps(n)}", f'repo = {json.dumps(repo)}', f'owner_team = {json.dumps(team)}']
    return "\n".join(out) + "\n"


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
    extra_args: list[str] = []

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
        self.published: list[str] = []  # names in policy/first_party.toml (written only when there are some)
        self.first_party_raw: str | None = None  # exact text of that file, to test malformed input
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

    def lock(self, manifest: Path | None = None) -> None:
        cmd = [
            "cargo", "generate-lockfile", "--offline", "--manifest-path", str(manifest or self.repo / "Cargo.toml"),
            "--config", 'source.crates-io.replace-with="fixture-vendor"',
            "--config", f'source.fixture-vendor.directory="{self.vendor.as_posix()}"',
        ]
        proc = subprocess.run(cmd, cwd=self.base, env=self.env(), capture_output=True, text=True)
        if proc.returncode != 0:
            raise AssertionError(f"fixture lock failed: {proc.stderr}")

    # -- policy
    def write_policy(self) -> None:
        self.write_roots_and_budgets()
        self.write_rulings()

    def write_roots_and_budgets(self) -> None:
        fp = ", ".join(f'{{ name = "{n}", path = "{p}" }}' for n, p in self.first_party)
        write(
            self.policy / "roots.toml",
            f"""
            schema = 1
            [[root]]
            id = "fixture"
            repo = "fixture/repo"
            targets = {TARGETS_TOML}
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

    def write_rulings(self) -> None:
        if self.first_party_raw is not None:
            (self.policy / "first_party.toml").write_text(self.first_party_raw)
        elif self.published:
            (self.policy / "first_party.toml").write_text(first_party_toml(self.published))
        else:
            (self.policy / "first_party.toml").unlink(missing_ok=True)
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
            "--vendor-dir", str(self.vendor), "--today", TODAY, "--json", *self.extra_args,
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

    # 4c / 4d: the two properties the zstd-sys exception's scoping rests on (root and artifact), proved on the checker itself.
    T2_EXCEPTION = (
        '[[exception]]\nname = "omega"\nversion = "1.0.0"\nchecksum = "{ck}"\nroot = "{root}"\n'
        'artifacts = [{artifacts}]\nscopes = ["runtime"]\nallowed_features = []\nreason = "fixture T2"\nruled_by = "test"\nexpires = {exp}'
    )

    def test_04c_an_exception_for_one_root_is_not_applied_to_another_root(self) -> None:
        self.add_dep("omega")
        self.fx.lock()
        self.fx.budget = 4

        def policy_with_exception_for(root: str) -> None:
            self.fx.exceptions = [
                self.T2_EXCEPTION.format(ck=pkgsum("omega", "1.0.0"), root=root, artifacts='"app"', exp=FUTURE)
            ]
            self.fx.write_policy()
            # A second root of the same registry, which is where the exception can name a root that is not the one checked.
            roots = self.fx.policy / "roots.toml"
            roots.write_text(
                roots.read_text()
                + f'\n[[root]]\nid = "other"\nrepo = "fixture/other"\ntargets = {TARGETS_TOML}\nfirst_party = []\n'
            )

        # Control: the exception names the root that is checked, so the crate is admitted.
        policy_with_exception_for("fixture")
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        self.assertEqual(findings, [], out)
        # The same entry for another root admits nothing here: the crate is unlisted under the root that is checked.
        policy_with_exception_for("other")
        self.assertFailsClosed("unlisted", "omega@1.0.0")

    def test_04d_an_exception_crate_in_an_artifact_the_exception_does_not_list_fails(self) -> None:
        self.add_dep("omega")
        self.fx.lock()
        self.fx.budget = 4

        def policy_with_exception_for(artifacts: str) -> None:
            self.fx.exceptions = [
                self.T2_EXCEPTION.format(ck=pkgsum("omega", "1.0.0"), root="fixture", artifacts=artifacts, exp=FUTURE)
            ]
            self.fx.write_policy()
            # Two artifacts of one root, both of which contain omega: the default build and the no-default-features build.
            (self.fx.policy / "budgets.toml").write_text(
                "schema = 1\n"
                '[[artifact]]\nid = "app"\nroot = "fixture"\npackage = "app"\nprivileged = true\nbaseline = 4\nceiling = 4\n'
                '[[artifact]]\nid = "app-core"\nroot = "fixture"\npackage = "app"\nno_default_features = true\nbaseline = 4\nceiling = 4\n'
            )

        # Control: the exception lists both artifacts the crate is in.
        policy_with_exception_for('"app", "app-core"')
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        self.assertEqual(findings, [], out)
        # The exception lists only `app`: the crate is also in `app-core`, which is a finding of its own.
        policy_with_exception_for('"app"')
        found = self.assertFailsClosed("exception-scope", "omega@1.0.0")
        self.assertEqual({f["code"] for f in found}, {"exception-scope"})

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

    def test_09d_a_native_allow_covers_the_pinned_version_and_no_other(self) -> None:
        # The ruling for a native crate is by exact version: a version bump, and a ruling written for another version, fail closed.
        for ver in ("1.0.0", "1.0.1"):
            self.fx.foundation.append(entry("hashy", ver, ["runtime"], build_script=True, features=[]))
        self.fx.native_allow = ['[[allow]]\nname = "hashy"\nversions = ["1.0.0"]\nreason = "fixture ruling"']
        self.fx.budget = 5
        self.add_dep("hashy", '"=1.0.0"')
        self.fx.write_policy()
        self.fx.lock()
        rc, findings, out = self.fx.check("strict")  # control: the pinned version is allowed
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        self.assertEqual(findings, [], out)
        # The crate moves to the next version (it is on the Foundation list): the same ruling does not cover it.
        self.add_dep("hashy", '"=1.0.1"')
        self.fx.lock()
        self.assertFailsClosed("native-unruled", "hashy@1.0.1")
        # A ruling written for some other version covers neither.
        self.fx.native_allow = ['[[allow]]\nname = "hashy"\nversions = ["0.9.0"]\nreason = "fixture ruling"']
        self.fx.write_policy()
        self.assertFailsClosed("native-unruled", "hashy@1.0.1")
        self.add_dep("hashy", '"=1.0.0"')
        self.fx.lock()
        self.assertFailsClosed("native-unruled", "hashy@1.0.0")

    def test_09e_a_native_allow_is_for_the_exact_version_not_a_prefix_of_it(self) -> None:
        # A ruling for 1.0.1 does not cover 1.0.10 (a prefix match), 1.0.1-rc1 (a pre-release) or 1.0.1+x (build metadata).
        listed = [("hashy", "1.0.1"), ("hashy", "1.0.10"), ("hashy", "1.0.1-rc1"), ("hashm", "1.0.1+x")]
        for name, ver in listed:
            self.fx.foundation.append(entry(name, ver, ["runtime"], build_script=True, features=[]))
        self.fx.native_allow = [
            '[[allow]]\nname = "hashy"\nversions = ["1.0.1"]\nreason = "fixture ruling"',
            '[[allow]]\nname = "hashm"\nversions = ["1.0.1"]\nreason = "fixture ruling"',
        ]
        self.fx.budget = 5
        self.fx.write_policy()
        # Control: the pinned version is allowed.
        self.add_dep("hashy", '"=1.0.1"')
        self.fx.lock()
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        self.assertEqual(findings, [], out)
        for ver in ("1.0.10", "1.0.1-rc1"):
            self.add_dep("hashy", f'"={ver}"')
            self.fx.lock()
            self.assertFailsClosed("native-unruled", f"hashy@{ver}")
        self.fx.app_deps.pop("hashy")
        self.add_dep("hashm", '"=1.0.1"')  # the only version of hashm in the vendor is 1.0.1+x
        self.fx.lock()
        self.assertFailsClosed("native-unruled", "hashm@1.0.1+x")

    def test_09f_the_native_version_match_is_exact_on_its_own(self) -> None:
        rules = [deps_check.NativeRule(name="x", reason="r", versions=["1.0.1"])]
        self.assertIsNotNone(deps_check._native_match(rules, "x", "1.0.1"))
        for v in ("1.0.10", "1.0.1-rc1", "1.0.1+x", "1.0", "1.0.", "1", "", "1.0.1 ", "11.0.1"):
            self.assertIsNone(deps_check._native_match(rules, "x", v), v)
        self.assertIsNone(deps_check._native_match(rules, "xy", "1.0.1"))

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


    # 23: `cargo tree` prints the directory of a path crate raw, and a directory name may contain `|`, `(`, `)` and more.
    # A member in such a directory that is named like a Foundation crate was read as a crates.io crate and passed strict.
    ODD_DIRS = ["a|b", "a (x)", "a) (proc-macro", "a (proc-macro)", "├── x", "a|b (c)|", "a\u2028b", "a\x85b"]

    def add_member(self, rel_dir: str, name: str, version: str = "1.0.0") -> None:
        members = ", ".join(json.dumps(m) for m in ["crates/app", rel_dir])
        write(self.fx.repo / "Cargo.toml", f'[workspace]\nresolver = "2"\nmembers = [{members}]\n')
        write(self.fx.repo / rel_dir / "Cargo.toml", f'[package]\nname = "{name}"\nversion = "{version}"\nedition = "2021"\n')
        write(self.fx.repo / rel_dir / "src" / "lib.rs", "// member\n")

    def test_23_a_first_party_member_in_an_odd_directory_is_read_correctly(self) -> None:
        # The control: the same directories, listed as first-party and covered by CODEOWNERS, pass strict with no finding.
        # So the parse is right for these names, not merely refusing everything.
        for odd in self.ODD_DIRS:
            with self.subTest(directory=odd):
                rel = f"crates/{odd}"
                self.add_member(rel, "weird")
                self.fx.first_party = [("app", "crates/app"), ("weird", rel)]
                self.fx.write_policy()
                self.fx.lock()
                rc, findings, out = self.fx.check("strict")
                self.assertEqual(rc, deps_check.EXIT_OK, out)
                self.assertEqual(findings, [], out)

    def test_23b_a_foundation_named_member_in_an_odd_directory_is_not_first_party(self) -> None:
        # The attack: `app` already uses the registry crate alpha 1.0.0 (Foundation-listed). A second member, named alpha
        # 1.0.0, in a directory that is NOT on the first-party list. Before the fix the `|` or `(` in its directory made
        # the checker read it as the registry crate, and strict passed with no finding.
        for odd in self.ODD_DIRS:
            with self.subTest(directory=odd):
                rel = f"crates/{odd}"
                self.add_member(rel, "alpha")
                self.fx.lock()
                findings = self.assertFailsClosed("path-not-first-party", rel)
                self.assertEqual(codes(findings), {"path-not-first-party"}, findings)

    def test_23c_a_directory_name_that_splits_the_line_fails_closed(self) -> None:
        # A newline in a directory name cuts one `cargo tree` line in two; either half can look like a package. Whatever the
        # halves look like, the run must fail and never pass.
        for odd in ["a\nb", "a)\n|alpha v1.0.0 (/x", "a\r\nb"]:
            with self.subTest(directory=odd):
                rel = f"crates/{odd}"
                try:
                    self.add_member(rel, "alpha")
                except OSError as exc:  # a filesystem that cannot hold the name cannot be attacked with it either
                    self.skipTest(f"cannot create {odd!r}: {exc}")
                self.fx.lock()
                rc, findings, out = self.fx.check("strict")
                self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
                self.assertTrue(findings, out)

    def test_23g_a_dev_dependency_cycle_between_members_still_parses(self) -> None:
        # Cargo prints ` (*)` after a package it has already shown, and does so even with --no-dedupe when members form a
        # cycle through a dev-dependency. The marker comes after our closing `|`, so it is not read as part of the directory.
        for odd in ["helper", "a (*)", "a) (*"]:
            with self.subTest(directory=odd):
                rel = f"crates/{odd}"
                members = ", ".join(json.dumps(m) for m in ["crates/app", rel])
                write(self.fx.repo / "Cargo.toml", f'[workspace]\nresolver = "2"\nmembers = [{members}]\n')
                write(self.fx.repo / rel / "Cargo.toml", '[package]\nname = "helper"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\napp = { path = "../app" }\n')
                write(self.fx.repo / rel / "src" / "lib.rs", "// helper\n")
                self.fx.app_dev["helper"] = "{ path = " + json.dumps(f"../{odd}") + " }"
                self.fx.write_app()
                self.fx.first_party = [("app", "crates/app"), ("helper", rel)]
                self.fx.write_policy()
                self.fx.lock()
                proc = subprocess.run(
                    ["cargo", "tree", "--manifest-path", str(self.fx.repo / "Cargo.toml"), "--workspace", "-e", "normal,build,dev", "--no-dedupe",
                     "--locked", "--offline", "--prefix", "indent", "--format", deps_check._TREE_FORMAT, "--charset", "utf8",
                     "--config", 'source.crates-io.replace-with="deps-check-vendored"',
                     "--config", f'source.deps-check-vendored.directory="{self.fx.vendor.as_posix()}"'],
                    cwd=self.base_dir(), env=self.fx.env(), capture_output=True, text=True,
                )
                self.assertIn("| (*)", proc.stdout, "the fixture must really make cargo print its repeat marker\n" + proc.stdout + proc.stderr)
                rc, findings, out = self.fx.check("strict")
                self.assertEqual(rc, deps_check.EXIT_OK, out)
                self.assertEqual(findings, [], out)

    def base_dir(self) -> Path:
        return Path(self._tmp.name)

    def test_23h_two_lines_forged_from_one_directory_name_are_caught_on_disk(self) -> None:
        # The directory name closes the line early and starts a second one, and both halves are valid lines. The first even
        # names a first-party path (`crates/app`) and a Foundation crate. Only the check that the package at that path is the
        # package the line names (`app` is not `alpha`) stops it.
        odd = "app)|\n|beta v1.0.0 (x"
        rel = f"crates/{odd}"
        try:
            self.add_member(rel, "alpha")
        except OSError as exc:
            self.skipTest(f"cannot create {odd!r}: {exc}")
        self.fx.lock()
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertIn("cargo-tree-failed", codes(findings), out)

    def test_23i_a_newline_in_a_directory_name_is_refused_by_name_even_for_an_inherited_version(self) -> None:
        # The review's fixture. The first-party `app` takes its version from the workspace (`version.workspace = true`), so
        # the on-disk check cannot compare versions for it. An unlisted package that is also named `app`, at 0.3.0, sits in
        # `crates/app)|\n<tail>` outside the workspace and is pulled in as a renamed path dependency. `cargo tree` prints
        # its directory raw, so one line becomes two, both of which parse, and the first (`app v0.3.0` at crates/app, the
        # real member, whose inherited version is not compared) passes the manifest check. Other checks fail this run too (the static scan, an ambiguous `-p app`);
        # the point is that the NAME is refused by its own finding, so nothing depends on those.
        repo_abs = self.fx.repo.resolve().as_posix()
        for label, tail in {
            "a fake registry source": "|zed v1.0.0 (registry+https://example.invalid/index",
            "a fake path to crates/app": f"|app v0.2.0 ({repo_abs}/crates/app",
            "a fake proc-macro": f"|app v0.2.0 (proc-macro) ({repo_abs}/crates/app",
        }.items():
            with self.subTest(tail=label):
                odd = f"app)|\n{tail}"
                write(self.fx.repo / "Cargo.toml", '[workspace]\nresolver = "2"\nmembers = ["crates/app"]\nexclude = [' + json.dumps(f"crates/{odd}") + ']\n\n[workspace.package]\nversion = "0.2.0"\n')
                self.fx.app_deps["evil"] = '{ package = "app", path = ' + json.dumps(f"../{odd}") + " }"
                self.fx.write_app()
                manifest = self.fx.app_manifest
                manifest.write_text(manifest.read_text().replace('version = "0.1.0"', "version.workspace = true"))
                try:
                    write(self.fx.repo / "crates" / odd / "Cargo.toml", '[package]\nname = "app"\nversion = "0.3.0"\nedition = "2021"\n')
                    write(self.fx.repo / "crates" / odd / "src" / "lib.rs", "// forged\n")
                except OSError as exc:
                    self.skipTest(f"cannot create {odd!r}: {exc}")
                self.fx.lock()
                rc, findings, out = self.fx.check("strict")
                self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
                self.assertIn("unsafe-path-name", codes(findings), out)
                shutil.rmtree(self.fx.repo / "crates" / odd)

    def test_23j_names_with_control_characters_are_found_on_disk_and_in_the_index(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            for name in ["ok dir", "caf\u00e9", "a\u2028b", "a\x85b", "├── x"]:  # not control characters
                write(repo / name / "f.txt", "x\n")
            self.assertEqual(deps_check._scan_control_names(repo, "r", None), [])
            for bad in ["a\nb", "a\rb", "a\tb", "a\x1fb", "a\x7fb"]:
                with self.subTest(name=bad):
                    try:
                        write(repo / "d" / bad / "f.txt", "x\n")
                    except OSError as exc:
                        self.skipTest(f"cannot create {bad!r}: {exc}")
                    (found,) = deps_check._scan_control_names(repo, "r", None)
                    self.assertEqual((found.code, found.crate), ("unsafe-path-name", f"d/{bad}"))
                    shutil.rmtree(repo / "d")
            write(repo / "plain" / "f\ng.txt", "x\n")  # a file name, not only a directory name
            self.assertEqual([f.crate for f in deps_check._scan_control_names(repo, "r", None)], ["plain/f\ng.txt"])
            shutil.rmtree(repo / "plain")
            # A name only the index has (nothing on disk), and a file name, are found too; an ordinary index is not.
            self.assertEqual([f.crate for f in deps_check._scan_control_names(repo, "r", ["a/b", "a/b\nc.rs"])], ["a/b\nc.rs"])
            self.assertEqual(deps_check._scan_control_names(repo, "r", ["a/b", "c/d.rs"]), [])

    def test_23d_parse_tree_reads_the_source_of_a_path_crate_exactly(self) -> None:
        parse = deps_check.parse_tree
        for src in ["/r/crates/a|b", "/r/crates/a (x)", "/r/crates/a)", "/r/crates/a) (proc-macro", "/r/crates/├── x", "/r/(((", "/r/a (*)", "C:\\r\\a|b"]:
            with self.subTest(source=src):
                (n,) = parse(f"default,std|alpha v1.0.0 ({src})|")
                self.assertTrue(n.is_path)
                self.assertEqual(n.path, src)
                self.assertFalse(n.proc_macro)
                self.assertEqual((n.name, n.version, n.features, n.depth), ("alpha", "1.0.0", ["default", "std"], 0))
        # `(proc-macro)` is cargo's marker only where cargo puts it: before the source. At the end it is part of the directory.
        (n,) = parse("|m v1.0.0 (proc-macro) (/r/m)|")
        self.assertEqual((n.proc_macro, n.path), (True, "/r/m"))
        (n,) = parse("|m v1.0.0 (/r/m) (proc-macro)|")
        self.assertEqual((n.proc_macro, n.path), (False, "/r/m) (proc-macro"))
        (n,) = parse("|m v1.0.0 (proc-macro) (/r/m) (proc-macro)|")
        self.assertEqual((n.proc_macro, n.path), (True, "/r/m) (proc-macro"))
        # `(*)` is cargo's marker for a package it has already printed, and it comes after the closing `|`; inside the
        # directory name it is just text, so the two cannot be confused.
        (n,) = parse("|m v1.0.0 (/r/m)| (*)")
        self.assertEqual(n.path, "/r/m")
        (n,) = parse("|m v1.0.0 (/r/m) (*)|")
        self.assertEqual(n.path, "/r/m) (*")
        (n,) = parse("|m v1.0.0 (/r/m) (*)| (*)")
        self.assertEqual(n.path, "/r/m) (*")
        # Depth comes from the start of the line only: a `├── ` inside a directory name is not a branch.
        a, b = parse("|app v0.1.0 (/r/app)|\n└── |alpha v1.0.0 (/r/├── x)|")
        self.assertEqual((a.depth, b.depth, b.parent, b.path), (0, 1, a, "/r/├── x"))
        # No source: a crates.io crate. A git or registry source that is not a path is kept as written.
        (n,) = parse("|alpha v1.0.0|")
        self.assertIsNone(n.source)
        (n,) = parse("|alpha v1.0.0 (https://example.invalid/x#abc)|")
        self.assertEqual((n.is_path, n.source), (False, "https://example.invalid/x#abc"))

    def test_23e_parse_tree_raises_on_a_line_it_cannot_read(self) -> None:
        # Never skipped: every one of these raises, which `analyse_root` reports as `cargo-tree-failed`.
        for bad in [
            "|alpha v1.0.0 (/r/a",  # a directory name cut by a newline: no closing `|`
            "|alpha v1.0.0 (/r/a)",  # no closing `|`
            "|alpha v1.0.0 (/r/a|",  # the closing `|` is there but the source is not closed
            "alpha v1.0.0 (/r/a)|",  # the old layout, with the path first
            "|alpha v1.0.0 extra|",
            "|alpha v1.0.0 xyz)|",  # closed but never opened
            "|alpha v1.0.0(/r/a)|",  # no space before the source
            "|alpha v1.0.0 ()|",
            "|alpha v1.0.0 (proc-macro|",
            "alpha v1.0.0|",  # no separator
            "a b|alpha v1.0.0|",  # whitespace in the features
            "|alpha|",
            "|alpha v1.0.0 (/r/a)|\n|forged",
            "|m v1.0.0 (/r/m)x (*)",  # a repeat marker with no closing `|` before it: not cargo's, and not a source that ends in `(*)`
            "|m v1.0.0 (/r/m) (*)",
        ]:
            with self.subTest(line=bad):
                with self.assertRaises(RuntimeError):
                    deps_check.parse_tree(bad)

    def test_23f_a_path_package_must_be_the_package_on_disk(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "a|b"
            write(d / "Cargo.toml", '[package]\nname = "alpha"\nversion = "1.0.0"\n')
            write(Path(td) / "inherit" / "Cargo.toml", '[package]\nname = "alpha"\nversion.workspace = true\n')

            def nodes(path: Path, name: str = "alpha", ver: str = "1.0.0") -> list:
                return deps_check.parse_tree(f"|{name} v{ver} ({path})|")

            deps_check.verify_path_nodes(nodes(d))
            deps_check.verify_path_nodes(nodes(Path(td) / "inherit"))  # an inherited version is a table, so it is not compared
            deps_check.verify_path_nodes([n for n in deps_check.parse_tree("|alpha v1.0.0|")])  # a registry crate has no path
            for label, bad in {
                "another name": nodes(d, "beta"),
                "another version": nodes(d, "alpha", "2.0.0"),
                "no such directory": nodes(Path(td) / "missing"),
                "no manifest": nodes(Path(td)),
            }.items():
                with self.subTest(case=label):
                    with self.assertRaises(deps_check.CargoError):
                        deps_check.verify_path_nodes(bad)
            write(Path(td) / "broken" / "Cargo.toml", "[package\n")
            with self.assertRaises(deps_check.CargoError):
                deps_check.verify_path_nodes(nodes(Path(td) / "broken"))


def _case_insensitive_filesystem(where: Path) -> bool:
    probe = Path(tempfile.mkdtemp(prefix="CaseProbe-", dir=where))
    try:
        return (probe.parent / probe.name.lower()).exists()
    finally:
        probe.rmdir()


@unittest.skipIf(shutil.which("cargo") is None or shutil.which("git") is None, "cargo and git are required")
class CaseCollisionProof(unittest.TestCase):
    """F2: a tracked path that differs only by case from an owned directory.

    CODEOWNERS and the first-party list are compared exactly (GitHub is case-sensitive), but on a case-insensitive checkout
    `crates/App/build.rs` is written into `crates/app/`, and a walk of the working tree reports it there, owned. The checker
    reads the names git records instead. The collision is built with index entries, so it needs no particular filesystem."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-case-")
        self.base = Path(self._tmp.name)
        self.fx = Fixture(self.base)
        # Owned by exact path, not by `*`: the control depends on the rule for crates/app/ really covering the member.
        write(self.fx.repo / ".github" / "CODEOWNERS", "/crates/app/ @fixture-owner\n")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def track(self, repo: Path, *extra: str) -> None:
        """git init and add the working tree, then add each ``extra`` path to the index only (no file is written)."""
        _git(repo, "init", "-q", "-b", "main")
        _git(repo, "add", "-A")
        for path in extra:
            blob = subprocess.run(
                ["git", "-C", str(repo), "hash-object", "-w", "--stdin"], input="fn main() {}\n", capture_output=True, text=True, check=True
            ).stdout.strip()
            _git(repo, "update-index", "--add", "--cacheinfo", f"100644,{blob},{path}")

    def test_c1_control_a_git_checkout_with_no_variant_passes_strict(self) -> None:
        self.track(self.fx.repo)
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        self.assertEqual(findings, [], out)
        # The same tree with an unrelated tracked file and a file whose name only starts like the owned directory.
        self.track(self.fx.repo, "crates/app-extra/build.rs", "crates/application/x.rs", "Crates2/app/y.rs")
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_OK, out)

    def test_c2_a_tracked_path_that_differs_only_by_case_from_an_owned_directory_is_a_finding(self) -> None:
        for variant in ["crates/App/build.rs", "crates/APP/src/lib.rs", "Crates/app/build.rs", "crates/App"]:
            with self.subTest(tracked=variant):
                shutil.rmtree(self.fx.repo / ".git", ignore_errors=True)
                self.track(self.fx.repo, variant)
                rc, findings, out = self.fx.check("strict")
                self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
                self.assertEqual(codes(findings), {"case-collision"}, out)
                (f,) = findings
                self.assertIn(variant, f["message"])
                self.assertEqual(f["crate"], variant)
                # Advisory reports it without blocking, as for every other finding.
                rc, findings, out = self.fx.check("advisory")
                self.assertEqual(rc, deps_check.EXIT_OK, out)
                self.assertIn("case-collision", codes(findings))

    def test_c3_a_checkout_whose_index_cannot_be_read_is_a_finding_not_an_export(self) -> None:
        # `.git` exists, so this is a checkout; if git cannot read it, "no tracked names" would be a pass for the wrong reason.
        (self.fx.repo / ".git").mkdir()
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"git-unreadable"}, out)

    def test_c4_a_real_case_insensitive_checkout_cannot_hide_the_variant(self) -> None:
        # The bug as it happened: commit both spellings, clone, and let the filesystem merge the two directories.
        if not _case_insensitive_filesystem(self.base):
            self.skipTest("this filesystem is case-sensitive, so the checkout does not merge crates/App into crates/app; the index-based tests above cover the same rule")
        self.track(self.fx.repo, "crates/App/build.rs")
        _git(self.fx.repo, "commit", "-q", "-m", "fixture")
        clone = self.base / "clone"
        _git(self.base, "clone", "-q", "--no-hardlinks", str(self.fx.repo), str(clone))
        self.assertTrue((clone / "crates" / "app" / "build.rs").exists())  # it landed in the owned directory
        self.fx.repo = clone
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"case-collision"}, out)

    def test_c5_the_overlay_directory_is_owned_exactly_too(self) -> None:
        # An overlay's own policy files are the most valuable thing a variant could land in.
        (self.base / "ov").mkdir()
        ov = OverlayFixture(self.base / "ov")
        write(ov.repo / ".github" / "CODEOWNERS", "/crates/ @fixture-owner\n/deps/ @fixture-owner\n")
        self.track(ov.repo)
        rc, findings, out = ov.check("strict")
        self.assertEqual((rc, findings), (deps_check.EXIT_OK, []), out)
        shutil.rmtree(ov.repo / ".git")
        self.track(ov.repo, "Deps/budgets.toml")
        rc, findings, out = ov.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"case-collision"}, out)
        self.assertIn("overlay deps/", findings[0]["message"])

    # -- the comparison on its own, on any filesystem
    def test_c6_case_variants(self) -> None:
        cv = deps_check.case_variants
        tracked = [
            "crates/foo/Cargo.toml",  # the owned spelling: not a variant
            "crates/foo/src/lib.rs",
            "crates/Foo/build.rs",
            "crates/FOO/Cargo.toml",
            "Crates/foo/x.rs",
            "crates/foo-extra/a.rs",  # a longer name, not the directory
            "crates/foobar/a.rs",
            "crates/fo/a.rs",
            "other/foo/a.rs",
        ]
        self.assertEqual(cv(tracked, "crates/foo"), ["Crates/foo/x.rs", "crates/FOO/Cargo.toml", "crates/Foo/build.rs"])
        self.assertEqual(cv(tracked, "crates/foo/"), cv(tracked, "crates/foo"))
        self.assertEqual(cv(["crates/FOO"], "crates/foo"), ["crates/FOO"])  # a file named like the directory
        self.assertEqual(cv(["crates/foo"], "crates/foo"), [])
        for whole_repo in (".", "", "/"):
            self.assertEqual(cv(tracked, whole_repo), [])
        self.assertEqual(cv([], "crates/foo"), [])

    def test_c7_case_variants_ignores_unicode_form_and_case_folding_too(self) -> None:
        # APFS keeps the spelling but matches names regardless of normalization form, and case-folds beyond ASCII.
        cv = deps_check.case_variants
        nfc, nfd = "café", "café"
        self.assertNotEqual(nfc, nfd)
        self.assertEqual(cv([f"crates/{nfd}/x.rs"], f"crates/{nfc}"), [f"crates/{nfd}/x.rs"])
        self.assertEqual(cv([f"crates/{nfc}/x.rs"], f"crates/{nfc}"), [])
        self.assertEqual(cv(["crates/STRASSE/x.rs"], "crates/straße"), ["crates/STRASSE/x.rs"])
        self.assertEqual(cv(["crates/İx/a.rs"], "crates/i̇x"), ["crates/İx/a.rs"])

    def test_c8_tracked_files_are_the_names_git_records(self) -> None:
        repo = self.base / "tracked"
        write(repo / "a.txt", "x\n")
        write(repo / "dir with space" / "b.txt", "x\n")
        write(repo / "café.txt", "x\n")
        try:
            write(repo / "new\nline.txt", "x\n")
        except OSError:
            pass
        self.track(repo, "Dir/Upper.txt")
        got = deps_check.tracked_files(repo)
        self.assertIn("Dir/Upper.txt", got)  # an index entry with no file on disk
        self.assertIn("dir with space/b.txt", got)
        self.assertIn("café.txt", got)
        self.assertEqual(got, sorted(got))  # git's own order; nothing dropped or duplicated
        self.assertEqual(len(got), len(set(got)))
        if (repo / "new\nline.txt").exists():
            self.assertIn("new\nline.txt", got)  # NUL-separated, so a newline in a name does not split it
        # An export (no .git, no repository above it): no tracked names, which is None and not an empty list.
        export = self.base / "export"
        write(export / "a.txt", "x\n")
        self.assertIsNone(deps_check.tracked_files(export))

    def test_c10_git_that_cannot_run_is_an_error_in_a_checkout_and_nothing_in_an_export(self) -> None:
        from unittest import mock

        checkout, export = self.base / "co", self.base / "ex"
        (checkout / ".git").mkdir(parents=True)
        export.mkdir()
        with mock.patch.object(deps_check.subprocess, "run", side_effect=FileNotFoundError("git")):
            with self.assertRaises(deps_check.GitError):
                deps_check.tracked_files(checkout)
            self.assertIsNone(deps_check.tracked_files(export))

    def test_c9_member_files_include_tracked_names_spelled_as_git_has_them(self) -> None:
        self.track(self.fx.repo, "crates/app/generated.rs", "crates/App/other.rs")
        tracked = deps_check.tracked_files(self.fx.repo)
        files = deps_check._member_files(self.fx.repo, "crates/app", tracked)
        self.assertIn("crates/app/generated.rs", files)  # tracked, not on disk
        self.assertIn("crates/app/Cargo.toml", files)  # on disk and tracked, once
        self.assertEqual(len(files), len(set(files)))
        self.assertFalse([f for f in files if f.startswith("crates/App/")], files)  # the variant is not the owned directory's file


class OverlayFixture(Fixture):
    """The same synthetic repo, but its root and budget come from its OWN deps/ overlay .

    The public registry names one different, public root that is never checked here; the fixture repository stands in
    for a private repository, so nothing in the public files ever names it."""

    PUBLIC_ROOT = "public-fixture"
    PUBLIC_REPO = "fixture/public"

    def __init__(self, base: Path):
        super().__init__(base)
        self.extra_args = ["--overlay", str(self.repo / "deps")]

    @property
    def deps(self) -> Path:
        return self.repo / "deps"

    def write_roots_and_budgets(self) -> None:
        fp = ", ".join(f'{{ name = "{n}", path = "{p}" }}' for n, p in self.first_party)
        write(
            self.policy / "roots.toml",
            f"""
            schema = 1
            [[root]]
            id = "{self.PUBLIC_ROOT}"
            repo = "{self.PUBLIC_REPO}"
            targets = {TARGETS_TOML}
            first_party = [{{ name = "pub", path = "." }}]
            """,
        )
        write(self.policy / "budgets.toml", "schema = 1\n")
        write(
            self.deps / "roots.toml",
            f"""
            schema = 1
            [[root]]
            id = "fixture"
            repo = "fixture/repo"
            targets = {TARGETS_TOML}
            first_party = [{fp}]
            """,
        )
        write(
            self.deps / "budgets.toml",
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


def snapshot(directory: Path) -> dict[str, bytes]:
    return {str(p.relative_to(directory)): p.read_bytes() for p in sorted(directory.rglob("*")) if p.is_file()}


@unittest.skipIf(shutil.which("cargo") is None, "cargo is required for the gate-proof suite")
class OverlayProof(unittest.TestCase):
    """--overlay <repo>/deps: a private repository carries its own roots and budgets, and the public registry never names it."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-overlay-")
        self.fx = OverlayFixture(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def edit_overlay(self, name: str, old: str, new: str) -> None:
        f = self.fx.deps / name
        text = f.read_text()
        self.assertIn(old, text)
        f.write_text(text.replace(old, new, 1))

    def run_check(self, *extra: str, overlay: bool = True) -> subprocess.CompletedProcess:
        args = ["check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture",
                "--vendor-dir", str(self.fx.vendor), "--today", TODAY, "--json"]
        if overlay:
            args += self.fx.extra_args
        return self.fx.run(*args, *extra)

    def assertPolicyError(self, proc: subprocess.CompletedProcess, needle: str) -> None:
        self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
        self.assertIn(needle, proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    # 1
    def test_ov_01_unmutated_control_passes_strict_through_the_overlay(self) -> None:
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        self.assertEqual(findings, [], out)
        doc = json.loads(out)
        (root,) = doc["roots"]
        self.assertEqual(root["root"], "fixture")
        self.assertEqual(root["artifacts"]["app"]["max"], 3)  # the overlay's budget was measured, not skipped

    # 2
    def test_ov_02_without_the_flag_the_overlay_root_does_not_exist(self) -> None:
        self.assertPolicyError(self.run_check(overlay=False), "unknown root 'fixture'")

    # 3
    def test_ov_03_injected_cases_still_fail_closed_through_the_overlay(self) -> None:
        self.fx.app_deps["omega"] = '"1"'
        self.fx.write_app()
        self.fx.lock()
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertIn("unlisted", codes(findings), out)
        # The overlay's own ceiling is enforced: a lower ceiling in the overlay trips budget-exceeded.
        del self.fx.app_deps["omega"]
        self.fx.write_app()
        self.fx.lock()
        self.fx.budget = 2
        self.fx.write_policy()
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertIn("budget-exceeded", codes(findings), out)

    # 4: "an overlay cannot add a path into the public registry", first reading: it cannot extend a public root.
    def test_ov_04_overlay_cannot_redefine_or_extend_a_public_root(self) -> None:
        self.edit_overlay("roots.toml", 'id = "fixture"', f'id = "{OverlayFixture.PUBLIC_ROOT}"')
        self.edit_overlay("budgets.toml", 'root = "fixture"', f'root = "{OverlayFixture.PUBLIC_ROOT}"')
        before = snapshot(self.fx.policy)
        self.assertPolicyError(self.run_check(), "cannot redefine or extend it")
        self.assertEqual(snapshot(self.fx.policy), before)

    def test_ov_05_overlay_cannot_claim_a_public_repository(self) -> None:
        self.edit_overlay("roots.toml", 'repo = "fixture/repo"', f'repo = "{OverlayFixture.PUBLIC_REPO}"')
        self.assertPolicyError(self.run_check(), "an overlay cannot claim it")

    def test_ov_06_overlay_cannot_attach_a_budget_to_a_public_root(self) -> None:
        self.edit_overlay("budgets.toml", 'root = "fixture"', f'root = "{OverlayFixture.PUBLIC_ROOT}"')
        self.assertPolicyError(self.run_check(), "cannot add a budget to it")
        self.edit_overlay("budgets.toml", f'root = "{OverlayFixture.PUBLIC_ROOT}"', 'root = "somebody-else"')
        self.assertPolicyError(self.run_check(), "may name only its own roots")

    def test_ov_07_overlay_cannot_name_a_path_outside_its_own_repository(self) -> None:
        good = self.fx.deps / "roots.toml"
        original = good.read_text()
        cases = [
            ('path = "crates/app"', 'path = "../public/crates/app"'),
            ('path = "crates/app"', 'path = "/etc"'),
            ('repo = "fixture/repo"', 'repo = "fixture/repo"\nmanifest = "../elsewhere/Cargo.toml"'),
            ('repo = "fixture/repo"', 'repo = "fixture/repo"\nlock = "/tmp/Cargo.lock"'),
        ]
        for old, new in cases:
            good.write_text(original.replace(old, new, 1))
            self.assertPolicyError(self.run_check(), "inside the overlay's own repository")
        good.write_text(original)
        self.assertEqual(self.run_check().returncode, deps_check.EXIT_OK)

    def test_ov_08_overlay_cannot_carry_a_ruling(self) -> None:
        for name in deps_check.OVERLAY_FORBIDDEN:
            f = self.fx.deps / name
            f.write_text("schema = 1\n")
            self.assertPolicyError(self.run_check(), f"carries {name}")
            f.unlink()
        self.assertEqual(self.run_check().returncode, deps_check.EXIT_OK)

    def test_ov_09_overlay_must_be_a_real_deps_directory(self) -> None:
        elsewhere = self.fx.base / "elsewhere"
        shutil.copytree(self.fx.deps, elsewhere)
        proc = self.fx.run("check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture", "--overlay", str(elsewhere), "--json")
        self.assertPolicyError(proc, "must be a repository's deps/ directory")
        link = self.fx.base / "link"
        link.mkdir()
        (link / "deps").symlink_to(self.fx.deps, target_is_directory=True)
        proc = self.fx.run("check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture", "--overlay", str(link / "deps"), "--json")
        self.assertPolicyError(proc, "symlinked overlay directory")
        (self.fx.deps / "budgets.toml").rename(self.fx.base / "budgets.moved")
        (self.fx.deps / "budgets.toml").symlink_to(self.fx.base / "budgets.moved")
        self.assertPolicyError(self.run_check(), "is a symlink")
        (self.fx.deps / "budgets.toml").unlink()
        self.assertPolicyError(self.run_check(), "policy file missing")

    # a repository that anyone can edit would set its own policy
    def test_ov_10_overlay_directory_must_be_codeowned(self) -> None:
        (self.fx.repo / ".github" / "CODEOWNERS").write_text("/crates/ @fixture-owner\n")
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertTrue(any(f["code"] == "codeowners" and "overlay deps/" in f["message"] for f in findings), out)
        (self.fx.repo / ".github" / "CODEOWNERS").write_text("/crates/ @fixture-owner\n/deps/ @fixture-owner\n")
        self.assertEqual(self.fx.check("strict")[0], deps_check.EXIT_OK)

    def test_ov_11_an_overlay_root_is_only_checked_in_the_repository_that_carries_it(self) -> None:
        other = self.fx.base / "other-repo"
        other.mkdir()
        proc = self.fx.run("check", "--mode", "strict", "--repo", str(other), "--root", "fixture", *self.fx.extra_args, "--json")
        self.assertPolicyError(proc, "cannot be checked against")

    def test_ov_12_all_resolves_an_overlay_root_from_its_own_repository(self) -> None:
        empty_src = self.fx.base / "src-root"
        empty_src.mkdir()
        proc = self.fx.run("check", "--all", "--src-root", str(empty_src), "--mode", "strict", "--vendor-dir", str(self.fx.vendor),
                           "--today", TODAY, "--json", *self.fx.extra_args)
        doc = json.loads(proc.stdout)
        by_root = {r["root"]: r for r in doc["roots"]}
        self.assertEqual(by_root["fixture"]["findings"], [], proc.stdout)
        self.assertEqual(Path(by_root["fixture"]["repo"]), self.fx.repo.resolve())
        # The public root is looked up under --src-root and, being absent there, is its own finding.
        self.assertEqual([f["code"] for f in by_root[OverlayFixture.PUBLIC_ROOT]["findings"]], ["repo-missing"])

    def test_ov_13_two_overlays_cannot_share_a_root_or_an_artifact_id(self) -> None:
        deps = self.fx.deps
        # The same directory twice repeats every root id.
        proc = self.fx.run("check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture", "--overlay", str(deps), "--overlay", str(deps), "--json")
        self.assertPolicyError(proc, "duplicate root id")
        # A different overlay (own directory, own repository, own root id) that reuses an artifact id of the first one.
        other = self.second_overlay(root_id="other", repo="fixture/other", artifact_id="app")
        proc = self.two_overlay_check(other)
        self.assertPolicyError(proc, "duplicate artifact id 'app'")
        # With its own artifact id it merges: the failure above is the artifact rule and nothing else.
        other = self.second_overlay(root_id="other", repo="fixture/other", artifact_id="other-app")
        self.assertEqual(self.two_overlay_check(other).returncode, deps_check.EXIT_OK)
        # A second overlay may not claim the repository the first one owns, under any root id.
        other = self.second_overlay(root_id="other", repo="fixture/repo", artifact_id="other-app")
        self.assertPolicyError(self.two_overlay_check(other), "an overlay cannot claim it")

    def test_ov_14_generate_deny_never_writes_an_overlay_into_the_public_file(self) -> None:
        proc = self.fx.run("generate-deny", *self.fx.extra_args)
        self.assertPolicyError(proc, "must write elsewhere")
        out = self.fx.base / "deny-private.toml"
        proc = self.fx.run("generate-deny", "--output", str(out), *self.fx.extra_args)
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stderr)
        self.assertIn('crate = "app"', out.read_text())
        public = self.fx.base / "deny-public.toml"
        self.assertEqual(self.fx.run("generate-deny", "--output", str(public)).returncode, deps_check.EXIT_OK)
        self.assertNotIn('crate = "app"', public.read_text())

    def test_ov_15_running_with_an_overlay_leaves_the_public_registry_untouched(self) -> None:
        before = snapshot(self.fx.policy)
        self.assertEqual(self.run_check().returncode, deps_check.EXIT_OK)
        self.assertEqual(snapshot(self.fx.policy), before)
        public = deps_check.load_policy(self.fx.policy)
        self.assertEqual(sorted(public.roots), [OverlayFixture.PUBLIC_ROOT])
        merged = deps_check.load_policy(self.fx.policy, [self.fx.deps])
        self.assertEqual(sorted(merged.roots), ["fixture", OverlayFixture.PUBLIC_ROOT])
        self.assertEqual(public.roots[OverlayFixture.PUBLIC_ROOT].first_party, merged.roots[OverlayFixture.PUBLIC_ROOT].first_party)
        self.assertEqual([a.id for a in public.artifacts], [])

    def test_ov_16_public_rulings_cannot_name_an_overlay_root(self) -> None:
        # The public files are validated against the public roots alone. This pins the consequence: a public skip or
        # exception for a private root is a policy error, so the public registry never has to name a private repository.
        self.fx.skips = [f'[[skip]]\nroot = "fixture"\nname = "gamma"\nversion = "1.0.0"\nreason = "fixture"\nexpires = {FUTURE}']
        self.fx.write_policy()
        self.assertPolicyError(self.run_check(), "unknown root 'fixture'")
        # ... and so is a public budget for one (the public files are validated against the public roots alone).
        self.fx.skips = []
        self.fx.write_policy()
        (self.fx.policy / "budgets.toml").write_text(
            'schema = 1\n[[artifact]]\nid = "sneaky"\nroot = "fixture"\npackage = "app"\nbaseline = 1\nceiling = 1\n'
        )
        self.assertPolicyError(self.run_check(), "unknown root 'fixture'")


    # -- helpers for the tests below ------------------------------------------------------------------------------

    def second_overlay(self, *, root_id: str, repo: str, artifact_id: str, skip: str | None = None) -> Path:
        """A second private repository's deps/ (its own directory), with one root and one budget."""
        deps = self.fx.base / f"second-{root_id}" / "deps"
        write(
            deps / "roots.toml",
            f"""
            schema = 1
            [[root]]
            id = "{root_id}"
            repo = "{repo}"
            targets = {TARGETS_TOML}
            first_party = [{{ name = "other", path = "." }}]
            """,
        )
        write(
            deps / "budgets.toml",
            f"""
            schema = 1
            [[artifact]]
            id = "{artifact_id}"
            root = "{root_id}"
            package = "other"
            baseline = 1
            ceiling = 1
            """,
        )
        if skip is not None:
            write(deps / "skip.toml", skip)
        return deps

    def two_overlay_check(self, other: Path) -> subprocess.CompletedProcess:
        return self.fx.run(
            "check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor),
            "--today", TODAY, "--json", *self.fx.extra_args, "--overlay", str(other),
        )

    def write_overlay_roots(self, body: str) -> None:
        write(self.fx.deps / "roots.toml", "schema = 1\n" + textwrap.dedent(body))

    def root_toml(self, rid: str, *, repo: str = "fixture/repo", manifest: str = "Cargo.toml", lock: str = "Cargo.lock",
                  targets: str = TARGETS_TOML, first_party: str = '{ name = "app", path = "crates/app" }') -> str:
        return (
            f'[[root]]\nid = "{rid}"\nrepo = "{repo}"\nmanifest = "{manifest}"\nlock = "{lock}"\n'
            f"targets = {targets}\nfirst_party = [{first_party}]\n\n"
        )

    def add_server_workspace(self) -> None:
        """The two-workspace shape: a second Cargo workspace (its own Cargo.lock) in the same repository."""
        repo = self.fx.repo
        write(repo / "server" / "Cargo.toml", '[workspace]\nresolver = "2"\nmembers = ["crates/srv"]\n')
        write(
            repo / "server" / "crates" / "srv" / "Cargo.toml",
            '[package]\nname = "srv"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nalpha = "1"\n',
        )
        write(repo / "server" / "crates" / "srv" / "src" / "lib.rs", "// srv\n")
        self.fx.lock(repo / "server" / "Cargo.toml")

    def two_root_overlay(self) -> None:
        both = '{ name = "app", path = "crates/app" }, { name = "srv", path = "server/crates/srv" }'
        self.write_overlay_roots(
            self.root_toml("fixture", first_party=both)
            + self.root_toml("fixture-server", manifest="server/Cargo.toml", lock="server/Cargo.lock", first_party=both)
        )
        budgets = (self.fx.deps / "budgets.toml").read_text()
        (self.fx.deps / "budgets.toml").write_text(
            budgets + '\n[[artifact]]\nid = "srv"\nroot = "fixture-server"\npackage = "srv"\nbaseline = 2\nceiling = 2\n'
        )

    def make_transitive_duplicate(self) -> None:
        """delta -> gamma 2 beside alpha -> gamma 1: a transitive semver-incompatible duplicate."""
        self.fx.app_deps["delta"] = '"1"'
        self.fx.write_app()
        self.fx.lock()
        self.fx.budget = 5
        self.fx.write_policy()

    SKIP_GAMMA = f'schema = 1\n[[skip]]\nroot = "fixture"\nname = "gamma"\nversion = "1.0.0"\nreason = "fixture"\nexpires = {NEAR}\n'

    # -- M1: targets never reach cargo as an option -----------------------------------------------------------------

    def test_ov_17_a_target_is_never_passed_to_cargo_as_an_option(self) -> None:
        marker = self.fx.base / "wrapper-ran"
        wrapper = self.fx.base / "wrap.sh"
        wrapper.write_text(f'#!/bin/sh\necho "$@" >> "{marker}"\nexec "$@"\n')
        wrapper.chmod(0o755)
        injected = f"""'--config=build.rustc-wrapper="{wrapper}"'"""
        self.write_overlay_roots(self.root_toml("fixture", targets=TARGETS_TOML[:-1] + ", " + injected + "]"))
        proc = self.run_check()
        self.assertPolicyError(proc, "not a plain target triple")
        self.assertFalse(marker.exists(), "the injected rustc wrapper ran on the checking host")
        # The loader refuses it by itself (not only the cargo wrapper function) ...
        with self.assertRaisesRegex(deps_check.PolicyError, "not a plain target triple"):
            deps_check.load_policy(self.fx.policy, [self.fx.deps])
        # ... and so does the function that builds the cargo command line, if a caller ever hands it a bad value.
        for bad in ('--config=build.rustc-wrapper="x"', TARGET + " --config=x", TARGET + "\n", "-" + TARGET):
            with self.subTest(bad), self.assertRaisesRegex(deps_check.PolicyError, "refusing to pass it to cargo"):
                deps_check.run_cargo_tree(self.fx.repo / "Cargo.toml", targets=[TARGET, bad])
        self.assertFalse(marker.exists())

    def test_ov_18_targets_cannot_be_empty_narrowed_or_malformed(self) -> None:
        four = COUNTED_TARGETS
        bad = {
            "empty list": ("[]", "must contain the counted triples"),
            "one triple": (f'["{four[0]}"]', "must contain the counted triples"),
            "one missing": ("[" + ", ".join(f'"{t}"' for t in four[:3]) + "]", "must contain the counted triples"),
            "a bogus target in place of one": ("[" + ", ".join(f'"{t}"' for t in four[:3]) + ', "wasm32-unknown-unknown"]', "must contain the counted triples"),
            "leading dash": ("[" + ", ".join(f'"{t}"' for t in four) + ', "-x86_64-unknown-linux-gnu"]', "not a plain target triple"),
            "option shaped": ("[" + ", ".join(f'"{t}"' for t in four) + ', "--config=x"]', "not a plain target triple"),
            "trailing newline": ("[" + ", ".join(f'"{t}"' for t in four) + ', "wasm32-unknown-unknown\\n"]', "not a plain target triple"),
            "whitespace": ("[" + ", ".join(f'"{t}"' for t in four) + ', "wasm32-unknown-unknown x"]', "not a plain target triple"),
            "a suffix that looks like an option": ("[" + ", ".join(f'"{t}"' for t in four) + ', "wasm32-unknown-unknown --config=x"]', "not a plain target triple"),
            "one word": ("[" + ", ".join(f'"{t}"' for t in four) + ', "abc"]', "not a plain target triple"),
            "five words": ("[" + ", ".join(f'"{t}"' for t in four) + ', "a-b-c-d-e"]', "not a plain target triple"),
            "a json target file": ("[" + ", ".join(f'"{t}"' for t in four) + ', "a-b-c.json"]', "not a plain target triple"),
            "a trailing dot": ("[" + ", ".join(f'"{t}"' for t in four) + ', "a-b-c."]', "not a plain target triple"),
            "a double dot": ("[" + ", ".join(f'"{t}"' for t in four) + ', "a-b-c..d"]', "not a plain target triple"),
            "dots only": ("[" + ", ".join(f'"{t}"' for t in four) + ', "a-b-.."]', "not a plain target triple"),
            "65 characters": ("[" + ", ".join(f'"{t}"' for t in four) + ', "' + four[0] + "u" * 41 + '"]', "not a plain target triple"),
            "a megabyte": ("[" + ", ".join(f'"{t}"' for t in four) + ', "' + "a-b-" + "c" * 1_000_000 + '"]', "not a plain target triple"),
            "a quote": ("[" + ", ".join(f'"{t}"' for t in four) + ', "wasm32-unknown-unknown\\""]', "not a plain target triple"),
            "a json target path": ("[" + ", ".join(f'"{t}"' for t in four) + ', "custom.json"]', "not a plain target triple"),
            "a repeated triple": ("[" + ", ".join(f'"{t}"' for t in four) + f', "{four[0]}"]', "repeats a triple"),
            "a string, not a list": (f'"{four[0]}"', "must be a list of strings"),
            "a number in the list": ("[" + ", ".join(f'"{t}"' for t in four) + ", 3]", "must be a list of strings"),
        }
        for label, (value, needle) in bad.items():
            self.write_overlay_roots(self.root_toml("fixture", targets=value))
            with self.subTest(label):
                self.assertPolicyError(self.run_check(), needle)
                # the loader refuses it by itself, before any cargo command line exists
                with self.assertRaisesRegex(deps_check.PolicyError, needle):
                    deps_check.load_policy(self.fx.policy, [self.fx.deps])
        # The four counted triples plus one more well-formed triple are fine.
        self.write_overlay_roots(self.root_toml("fixture", targets=TARGETS_TOML[:-1] + ', "wasm32-unknown-unknown"]'))
        self.assertEqual(self.run_check().returncode, deps_check.EXIT_OK)
        # A dot inside a word (the first included) and two words are allowed, and so is a triple of exactly 64 characters.
        for fine in ("x86_64-pc-nto-qnx7.10", "wasm32-wasip2", "avr-none", "thumbv8m.main-none-eabihf", four[0] + "u" * 40):
            self.assertEqual(len(four[0] + "u" * 40), 64)
            self.write_overlay_roots(self.root_toml("fixture", targets=TARGETS_TOML[:-1] + f', "{fine}"]'))
            self.assertEqual(deps_check.load_policy(self.fx.policy, [self.fx.deps]).roots["fixture"].targets[-1], fine)
        # The public registry has the same rule: it hands targets to cargo too.
        pub = self.fx.policy / "roots.toml"
        text = pub.read_text()
        pub.write_text(text.replace(f'"{four[3]}"]', f'"{four[3]}", "--config=x"]'))
        with self.assertRaisesRegex(deps_check.PolicyError, "not a plain target triple"):
            deps_check.load_policy(self.fx.policy)
        pub.write_text(text.replace("targets = " + TARGETS_TOML, "targets = []"))
        with self.assertRaisesRegex(deps_check.PolicyError, "must contain the counted triples"):
            deps_check.load_policy(self.fx.policy)

    def test_ov_19_every_target_reaches_cargo_as_one_attached_argument(self) -> None:
        from unittest import mock

        seen: list[list[str]] = []

        def fake_run(cmd, **kw):
            seen.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(deps_check.subprocess, "run", fake_run):
            deps_check.run_cargo_tree(self.fx.repo / "Cargo.toml", targets=COUNTED_TARGETS)
        (cmd,) = seen
        self.assertEqual([a for a in cmd if "target" in a], [f"--target={t}" for t in COUNTED_TARGETS])

    # -- M2, M3: roots inside one overlay -----------------------------------------------------------------------------

    def test_ov_20_a_root_id_cannot_repeat_inside_one_overlay(self) -> None:
        self.write_overlay_roots(
            self.root_toml("fixture") + self.root_toml("fixture", repo="fixture/different", manifest="other/Cargo.toml")
        )
        self.assertPolicyError(self.run_check(), "duplicate root id 'fixture'")
        # Same repository and same id is refused for the same reason (not only by accident of the repository rule).
        self.write_overlay_roots(self.root_toml("fixture") + self.root_toml("fixture", manifest="other/Cargo.toml"))
        self.assertPolicyError(self.run_check(), "duplicate root id 'fixture'")

    def test_ov_21_one_overlay_may_own_several_roots_of_its_repository(self) -> None:
        self.add_server_workspace()
        self.two_root_overlay()
        policy = deps_check.load_policy(self.fx.policy, [self.fx.deps])
        (ov,) = policy.overlays
        self.assertEqual(ov.roots, ["fixture", "fixture-server"])
        self.assertEqual({policy.roots[r].repo for r in ov.roots}, {"fixture/repo"})
        # No --root: both roots of the repository are analysed, each against its own workspace and lock.
        proc = self.fx.run(
            "check", "--mode", "strict", "--repo", str(self.fx.repo), "--vendor-dir", str(self.fx.vendor), "--today", TODAY, "--json", *self.fx.extra_args
        )
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)
        by_root = {r["root"]: r for r in json.loads(proc.stdout)["roots"]}
        self.assertEqual(sorted(by_root), ["fixture", "fixture-server"])
        self.assertEqual(by_root["fixture"]["artifacts"]["app"]["max"], 3)
        self.assertEqual(by_root["fixture-server"]["artifacts"]["srv"]["max"], 2)
        for rid in by_root:
            self.assertEqual(by_root[rid]["findings"], [], proc.stdout)
        # Each root is still checked on its own with --root.
        proc = self.run_check("--root", "fixture-server")
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)

    def test_ov_22_several_roots_do_not_open_the_repository_rules(self) -> None:
        self.add_server_workspace()
        both = '{ name = "app", path = "crates/app" }, { name = "srv", path = "server/crates/srv" }'
        # The same workspace twice under two ids is refused, however the path is spelled.
        for manifest in ("Cargo.toml", "./Cargo.toml", ".\\\\Cargo.toml", "CARGO.toml", "././/Cargo.toml"):
            self.write_overlay_roots(
                self.root_toml("fixture", first_party=both) + self.root_toml("fixture-twin", manifest=manifest, first_party=both)
            )
            with self.subTest(manifest):
                self.assertPolicyError(self.run_check(), "one workspace is one root")
        # A public repository cannot be claimed by one of several roots (the second root here).
        self.write_overlay_roots(
            self.root_toml("fixture") + self.root_toml("fixture-two", repo=OverlayFixture.PUBLIC_REPO, manifest="server/Cargo.toml")
        )
        self.assertPolicyError(self.run_check(), "an overlay cannot claim it")
        # A public root id cannot be reused by one of several roots.
        self.write_overlay_roots(
            self.root_toml("fixture") + self.root_toml(OverlayFixture.PUBLIC_ROOT, manifest="server/Cargo.toml")
        )
        self.assertPolicyError(self.run_check(), "cannot redefine or extend it")

    def test_ov_23_an_overlay_needs_at_least_one_root(self) -> None:
        self.write_overlay_roots("")
        self.assertPolicyError(self.run_check(), "no roots")
        self.write_overlay_roots("root = []\n")
        self.assertPolicyError(self.run_check(), "no roots")

    def test_ov_24_repository_slugs_are_compared_without_case_or_suffix_tricks(self) -> None:
        pub = OverlayFixture.PUBLIC_REPO
        for variant in (pub.upper(), pub.title(), pub + ".git", pub.upper() + ".GIT"):
            self.write_overlay_roots(self.root_toml("fixture", repo=variant))
            with self.subTest(variant):
                self.assertPolicyError(self.run_check(), "an overlay cannot claim it")
        for variant in (pub + "/", " " + pub, pub + " ", "https://github.com/" + pub, "fixture//public", "fixture/pub\u200blic", "git@github.com:" + pub, pub + "\\n", "public", ""):
            self.write_overlay_roots(self.root_toml("fixture", repo=variant))
            with self.subTest(repr(variant)):
                self.assertPolicyError(self.run_check(), "plain <owner>/<name> slug")

    # -- F2: malformed input is a policy error, never a traceback -------------------------------------------------

    def test_ov_25_malformed_overlay_input_is_a_policy_error_not_a_traceback(self) -> None:
        roots = self.fx.deps / "roots.toml"
        good = roots.read_text()
        cases = {
            "root is an array of numbers": ("schema = 1\nroot = [1, 2]\n", "must be an array of tables"),
            "root is one table": ('schema = 1\n[root]\nid = "x"\n', "must be an array of tables"),
            "NUL in the manifest path": (good.replace('repo = "fixture/repo"', 'repo = "fixture/repo"\nmanifest = "a\\u0000b/Cargo.toml"'), "control character"),
            "control character in the lock path": (good.replace('repo = "fixture/repo"', 'repo = "fixture/repo"\nlock = "a\\nb"'), "control character"),
            "5000-deep nested array": ("schema = 1\nx = " + "[" * 5000 + "]" * 5000 + "\n", "RecursionError"),
            "binary file": (None, "policy error"),
        }
        for label, (text, needle) in cases.items():
            with self.subTest(label):
                if text is None:
                    roots.write_bytes(b"\x00\xff\xfe\x80 not toml")
                else:
                    roots.write_text(text)
                self.assertPolicyError(self.run_check(), needle)
        roots.write_text(good)
        budgets = self.fx.deps / "budgets.toml"
        good_b = budgets.read_text()
        for label, text in {"artifact is a number": "schema = 1\nartifact = [1]\n", "artifact is a string": 'schema = 1\nartifact = "x"\n'}.items():
            budgets.write_text(text)
            with self.subTest(label):
                self.assertPolicyError(self.run_check(), "must be an array of tables")
        budgets.write_text(good_b)
        self.assertEqual(self.run_check().returncode, deps_check.EXIT_OK)

    def test_ov_26_a_hostile_manifest_in_the_checked_repository_is_a_finding_not_a_traceback(self) -> None:
        deep = "x = " + "[" * 5000 + "]" * 5000 + "\n"
        write(self.fx.repo / "crates" / "app" / "nested" / "Cargo.toml", deep)
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertIn("manifest-unreadable", codes(findings), out)

    # -- F4, F8: output and inference ----------------------------------------------------------------------------

    def test_ov_27_a_missing_repository_is_printed_in_text_mode(self) -> None:
        empty_src = self.fx.base / "src-root"
        empty_src.mkdir()
        proc = self.fx.run("check", "--all", "--src-root", str(empty_src), "--mode", "strict", "--vendor-dir", str(self.fx.vendor),
                           "--today", TODAY, *self.fx.extra_args)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
        self.assertIn(f"[repo-missing] ", proc.stdout)
        self.assertIn(f"== root {OverlayFixture.PUBLIC_ROOT}", proc.stdout)
        self.assertIn("1 finding(s)", proc.stdout)

    def test_ov_28_without_root_the_overlay_of_the_repository_is_used(self) -> None:
        # The README's own documented invocation: no --root, the root comes from the overlay that lives in --repo.
        proc = self.fx.run("check", "--mode", "strict", "--repo", str(self.fx.repo), "--vendor-dir", str(self.fx.vendor),
                           "--today", TODAY, "--json", *self.fx.extra_args)
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)
        (root,) = json.loads(proc.stdout)["roots"]
        self.assertEqual(root["root"], "fixture")
        self.assertEqual(root["artifacts"]["app"]["max"], 3)

    def test_ov_29_a_root_is_inferred_from_the_remote_or_the_directory_name_for_a_public_repository(self) -> None:
        import argparse

        policy = deps_check.load_policy(self.fx.policy)  # no overlay: the one public root, repo fixture/public
        elsewhere = self.fx.base / "checkout-with-another-name"
        elsewhere.mkdir()
        subprocess.run(["git", "init", "-q", str(elsewhere)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(elsewhere), "remote", "add", "origin", "git@example.invalid:fixture/public.git"], check=True, capture_output=True)
        ns = argparse.Namespace(all=False, repo=str(elsewhere), root=None, src_root="")
        ((root, repo),) = deps_check._resolve_targets(policy, ns)
        self.assertEqual((root.id, repo), (OverlayFixture.PUBLIC_ROOT, elsewhere.resolve()))
        # Without a matching remote, the directory name is the last resort.
        named = self.fx.base / "public"
        named.mkdir()
        ns = argparse.Namespace(all=False, repo=str(named), root=None, src_root="")
        ((root, repo),) = deps_check._resolve_targets(policy, ns)
        self.assertEqual(root.id, OverlayFixture.PUBLIC_ROOT)
        lost = self.fx.base / "unrelated"
        lost.mkdir()
        with self.assertRaisesRegex(deps_check.PolicyError, "cannot infer the root"):
            deps_check._resolve_targets(policy, argparse.Namespace(all=False, repo=str(lost), root=None, src_root=""))

    # -- overlay skip.toml -----------------------------------------------------------------------------------------------

    def test_ov_30_an_overlay_skip_clears_a_transitive_duplicate_of_its_own_root(self) -> None:
        self.make_transitive_duplicate()
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertIn("duplicate-version", codes(findings), out)
        write(self.fx.deps / "skip.toml", self.SKIP_GAMMA)
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        self.assertEqual(findings, [], out)

    def test_ov_31_an_overlay_skip_expires_and_cannot_name_a_crate_that_is_not_there(self) -> None:
        self.make_transitive_duplicate()
        write(self.fx.deps / "skip.toml", self.SKIP_GAMMA.replace(NEAR, PAST))
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertIn("skip-expired", codes(findings), out)
        # An entry for a crate version that does not occur under the root is its own finding (no skip parked for later).
        write(self.fx.deps / "skip.toml", self.SKIP_GAMMA + self.SKIP_GAMMA.split("\n", 1)[1].replace('"gamma"', '"omega"'))
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"skip-unused"}, out)
        self.assertTrue(any("omega@1.0.0" in f["message"] for f in findings), out)

    def test_ov_32_an_overlay_skip_never_hides_a_direct_duplicate(self) -> None:
        self.make_transitive_duplicate()
        self.fx.app_deps["gamma"] = '"2"'
        self.fx.write_app()
        self.fx.lock()
        write(self.fx.deps / "skip.toml", self.SKIP_GAMMA)
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertIn("duplicate-direct", codes(findings), out)

    def test_ov_33_an_overlay_skip_is_refused_for_a_public_or_foreign_root_and_when_malformed(self) -> None:
        skip = self.fx.deps / "skip.toml"
        cases = {
            "public root": (self.SKIP_GAMMA.replace('"fixture"', f'"{OverlayFixture.PUBLIC_ROOT}"'), "cannot add a skip to it"),
            "unknown root": (self.SKIP_GAMMA.replace('"fixture"', '"somebody-else"'), "may name only its own roots"),
            "no expiry": (self.SKIP_GAMMA.replace(f"expires = {NEAR}\n", ""), "missing required key 'expires'"),
            "expiry not a date": (self.SKIP_GAMMA.replace(f"expires = {NEAR}", 'expires = "someday"'), "ISO date"),
            "no reason": (self.SKIP_GAMMA.replace('reason = "fixture"\n', ""), "missing required key 'reason'"),
            "blank reason": (self.SKIP_GAMMA.replace('"fixture"\nexpires', '"  "\nexpires'), "reason must not be empty"),
            "unknown key": (self.SKIP_GAMMA + 'ruled_by = "me"\n', "unknown key"),
            "unknown top-level key": (self.SKIP_GAMMA.replace("schema = 1\n", "schema = 1\nstray = 1\n", 1), "unknown key"),
            "skip is not a table": ("schema = 1\nskip = [1]\n", "must be an array of tables"),
            "wrong schema": ("schema = 2\n", "expected 'schema = 1'"),
            "not toml": ("schema = [\n", "policy error"),
        }
        for label, (text, needle) in cases.items():
            write(skip, text)
            with self.subTest(label):
                self.assertPolicyError(self.run_check(), needle)
        # A skip.toml that is a symlink or a directory is never read.
        skip.unlink()
        (self.fx.base / "skip.moved").write_text(self.SKIP_GAMMA)
        skip.symlink_to(self.fx.base / "skip.moved")
        self.assertPolicyError(self.run_check(), "is a symlink")
        skip.unlink()
        skip.mkdir()
        self.assertPolicyError(self.run_check(), "policy error")
        skip.rmdir()
        self.assertEqual(self.run_check().returncode, deps_check.EXIT_OK)

    def test_ov_34_an_overlay_skip_applies_to_its_own_roots_only(self) -> None:
        # Two overlays: the second one's skip names the first one's root. It may only name its own.
        other = self.second_overlay(root_id="other", repo="fixture/other", artifact_id="other-app", skip=self.SKIP_GAMMA)
        self.assertPolicyError(self.two_overlay_check(other), "may name only its own roots")
        # Within one overlay several roots keep separate skips: a skip for one root does not clear another root's duplicate.
        self.add_server_workspace()
        self.two_root_overlay()
        write(
            self.fx.repo / "server" / "crates" / "srv" / "Cargo.toml",
            '[package]\nname = "srv"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nalpha = "1"\ndelta = "1"\n',
        )
        self.fx.lock(self.fx.repo / "server" / "Cargo.toml")
        (self.fx.deps / "budgets.toml").write_text(
            (self.fx.deps / "budgets.toml").read_text().replace("baseline = 2\nceiling = 2", "baseline = 5\nceiling = 5")
        )
        write(self.fx.deps / "skip.toml", self.SKIP_GAMMA)  # skips gamma 1.0.0 for "fixture", which has no duplicate
        proc = self.run_check("--root", "fixture-server")
        findings = [f for r in json.loads(proc.stdout)["roots"] for f in r["findings"]]
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout)
        self.assertIn("duplicate-version", codes(findings), proc.stdout)

    def test_ov_35_an_overlay_skip_leaves_the_public_registry_and_the_public_deny_file_alone(self) -> None:
        self.make_transitive_duplicate()
        write(self.fx.deps / "skip.toml", self.SKIP_GAMMA)
        before = snapshot(self.fx.policy)
        self.assertEqual(self.fx.check("strict")[0], deps_check.EXIT_OK)
        self.assertEqual(snapshot(self.fx.policy), before)
        public = deps_check.load_policy(self.fx.policy)
        merged = deps_check.load_policy(self.fx.policy, [self.fx.deps])
        self.assertEqual(public.skips, [])
        self.assertEqual([(s.root, s.name, s.version, s.overlay) for s in merged.skips], [("fixture", "gamma", "1.0.0", True)])
        # generate-deny without the overlay does not know the skip, and with it still refuses the public path.
        out = self.fx.base / "deny-public.toml"
        self.assertEqual(self.fx.run("generate-deny", "--output", str(out)).returncode, deps_check.EXIT_OK)
        self.assertIn("skip = [\n]", out.read_text())  # the overlay's skip is not in the public file
        self.assertPolicyError(self.fx.run("generate-deny", *self.fx.extra_args), "must write elsewhere")


    def test_ov_36_an_overlay_skip_may_not_run_more_than_90_days_past_the_check_date(self) -> None:
        import datetime as dt

        self.make_transitive_duplicate()
        today = dt.date.fromisoformat(TODAY)

        def outcome(expires: str):
            write(self.fx.deps / "skip.toml", self.SKIP_GAMMA.replace(NEAR, expires))
            rc, findings, out = self.fx.check("strict")
            return rc, codes(findings), out

        for label, date, rc, expected in [
            ("the check date", today, deps_check.EXIT_OK, set()),
            ("90 days after", today + dt.timedelta(days=90), deps_check.EXIT_OK, set()),
            ("91 days after", today + dt.timedelta(days=91), deps_check.EXIT_VIOLATIONS, {"skip-too-long"}),
            ("a year after", today + dt.timedelta(days=365), deps_check.EXIT_VIOLATIONS, {"skip-too-long"}),
            ("9999-12-31", dt.date(9999, 12, 31), deps_check.EXIT_VIOLATIONS, {"skip-too-long"}),
            ("yesterday", today - dt.timedelta(days=1), deps_check.EXIT_VIOLATIONS, {"skip-expired"}),
            ("a past date", dt.date.fromisoformat(PAST), deps_check.EXIT_VIOLATIONS, {"skip-expired"}),
        ]:
            with self.subTest(label):
                got_rc, got_codes, out = outcome(date.isoformat())
                self.assertEqual((got_rc, got_codes), (rc, expected), out)
        # The window follows the check date, not the calendar: 91 days from a later --today is fine again.
        write(self.fx.deps / "skip.toml", self.SKIP_GAMMA.replace(NEAR, (today + dt.timedelta(days=91)).isoformat()))
        proc = self.fx.run(
            "check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor),
            "--today", (today + dt.timedelta(days=1)).isoformat(), "--json", *self.fx.extra_args,
        )
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout)
        # The public skip list has no such window (its dates are reviewed in the registry itself).
        self.fx.skips = [f'[[skip]]\nroot = "{OverlayFixture.PUBLIC_ROOT}"\nname = "gamma"\nversion = "1.0.0"\nreason = "fixture"\nexpires = 9999-12-31']
        self.fx.write_policy()
        deps_check.load_policy(self.fx.policy)

    def test_ov_37_an_overlay_skip_needs_a_crate_present_at_two_versions(self) -> None:
        # alpha occurs once: a skip for it would silently cover a second version added later.
        write(self.fx.deps / "skip.toml", self.SKIP_GAMMA.replace('"gamma"', '"alpha"'))
        rc, findings, out = self.fx.check("strict")
        self.assertEqual((rc, codes(findings)), (deps_check.EXIT_VIOLATIONS, {"skip-unused"}), out)
        # gamma occurs once here too (no delta, so no gamma 2).
        write(self.fx.deps / "skip.toml", self.SKIP_GAMMA)
        rc, findings, out = self.fx.check("strict")
        self.assertEqual((rc, codes(findings)), (deps_check.EXIT_VIOLATIONS, {"skip-unused"}), out)
        # With the duplicate present the same entry is used ...
        self.make_transitive_duplicate()
        self.assertEqual(self.fx.check("strict")[0], deps_check.EXIT_OK)
        # ... but only for a version that is there: gamma occurs at 1.0.0 and 2.0.0, not at 3.0.0.
        write(self.fx.deps / "skip.toml", self.SKIP_GAMMA.replace("1.0.0", "3.0.0"))
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertIn("skip-unused", codes(findings), out)
        self.assertIn("duplicate-version", codes(findings), out)

    def test_ov_38_a_control_character_in_a_budget_is_a_policy_error(self) -> None:
        for label, old, new in [
            ("package", 'package = "app"', 'package = "a\\u0000b"'),
            ("feature", 'package = "app"', 'package = "app"\nfeatures = ["x\\u0000y"]'),
            ("artifact id", 'id = "app"', 'id = "a\\u0000b"'),
            ("newline in package", 'package = "app"', 'package = "a\\nb"'),
        ]:
            with self.subTest(label):
                self.edit_overlay("budgets.toml", old, new)
                self.assertPolicyError(self.run_check(), "control character")
                self.edit_overlay("budgets.toml", new, old)
        self.assertEqual(self.run_check().returncode, deps_check.EXIT_OK)
        # The public budgets.toml has the same rule.
        pub = self.fx.policy / "budgets.toml"
        pub.write_text('schema = 1\n[[artifact]]\nid = "x"\nroot = "public-fixture"\npackage = "a\\u0000b"\nbaseline = 1\nceiling = 1\n')
        with self.assertRaisesRegex(deps_check.PolicyError, "control character"):
            deps_check.load_policy(self.fx.policy)

    def test_ov_39_an_overlay_root_is_not_picked_by_an_unrelated_checkout(self) -> None:
        import argparse

        policy = deps_check.load_policy(self.fx.policy, [self.fx.deps])  # overlay root "fixture", repo fixture/repo
        remote = self.fx.base / "unrelated-remote"
        remote.mkdir()
        subprocess.run(["git", "init", "-q", str(remote)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(remote), "remote", "add", "origin", "git@example.invalid:fixture/repo.git"], check=True, capture_output=True)
        named = self.fx.base / "elsewhere" / "repo"
        named.mkdir(parents=True)
        for checkout in (remote, named):
            with self.subTest(checkout.name), self.assertRaisesRegex(deps_check.PolicyError, "cannot infer the root"):
                deps_check._resolve_targets(policy, argparse.Namespace(all=False, repo=str(checkout), root=None, src_root=""))


    def test_ov_40_a_too_long_skip_is_reported_once_for_its_own_root(self) -> None:
        import datetime as dt

        self.add_server_workspace()
        self.make_transitive_duplicate()  # delta -> gamma 2 beside alpha -> gamma 1, in the first root only (rewrites the overlay)
        self.two_root_overlay()
        too_long = (dt.date.fromisoformat(TODAY) + dt.timedelta(days=365)).isoformat()
        write(self.fx.deps / "skip.toml", self.SKIP_GAMMA.replace(NEAR, too_long))
        proc = self.fx.run(
            "check", "--mode", "strict", "--repo", str(self.fx.repo), "--vendor-dir", str(self.fx.vendor), "--today", TODAY, "--json", *self.fx.extra_args
        )
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
        by_root = {r["root"]: r for r in json.loads(proc.stdout)["roots"]}
        self.assertEqual(sorted(by_root), ["fixture", "fixture-server"])
        self.assertEqual([f["code"] for f in by_root["fixture"]["findings"]], ["skip-too-long"], proc.stdout)
        self.assertEqual(by_root["fixture-server"]["findings"], [], proc.stdout)


@unittest.skipIf(shutil.which("git") is None, "git is required for the ratchet tests")
class OverlayRatchet(unittest.TestCase):
    """The overlay's budgets ratchet in the private repository that holds them: a repository cannot raise its own ceiling."""

    ROOTS = """
    schema = 1
    [[root]]
    id = "private-fixture"
    repo = "example/private"
    targets = ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-apple-darwin"]
    first_party = [{ name = "priv", path = "." }]
    """
    BUDGETS = """
    schema = 1
    [[artifact]]
    id = "priv-bin"
    root = "private-fixture"
    package = "priv"
    baseline = 20
    ceiling = 20
    """

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-overlay-ratchet-")
        self.top = Path(self._tmp.name)
        _git(self.top, "init", "-q", "-b", "main")
        (self.top / "README").write_text("no overlay yet\n")
        _git(self.top, "add", "README")
        _git(self.top, "commit", "-q", "-m", "before overlay")
        self.pre = _git(self.top, "rev-parse", "HEAD")
        shutil.copytree(REPO_ROOT / "policy", self.top / "policy")
        write(self.top / "deps" / "roots.toml", self.ROOTS)
        write(self.top / "deps" / "budgets.toml", self.BUDGETS)
        self.budgets = self.top / "deps" / "budgets.toml"
        _git(self.top, "add", "policy", "deps")
        _git(self.top, "commit", "-q", "-m", "policy and overlay")
        self.base = _git(self.top, "rev-parse", "HEAD")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def ratchet(self, base: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(CHECKER), "--policy-dir", str(self.top / "policy"), "ratchet", "--base", base,
             "--overlay", str(self.top / "deps")],
            capture_output=True, text=True, cwd=self.top,
        )

    def edit(self, old: str, new: str) -> None:
        text = self.budgets.read_text()
        self.assertIn(old, text)
        self.budgets.write_text(text.replace(old, new, 1))

    def test_unchanged_and_lowered_pass_and_the_overlay_is_reported(self) -> None:
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)
        self.assertIn("(overlay", proc.stdout)
        self.edit("ceiling = 20", "ceiling = 19")
        self.assertEqual(self.ratchet(self.base).returncode, deps_check.EXIT_OK)

    def test_a_raised_overlay_ceiling_fails(self) -> None:
        self.edit("baseline = 20\nceiling = 20", "baseline = 25\nceiling = 25")
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout)
        self.assertIn("priv-bin ceiling raised 20 -> 25", proc.stdout)

    def test_a_removed_overlay_artifact_fails(self) -> None:
        self.budgets.write_text("schema = 1\n")
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout)
        self.assertIn("priv-bin was removed", proc.stdout)

    def test_a_new_overlay_artifact_needs_a_ruling(self) -> None:
        extra = '\n[[artifact]]\nid = "newbie"\nroot = "private-fixture"\npackage = "priv"\nbaseline = 5\nceiling = 5\n'
        self.budgets.write_text(self.budgets.read_text() + extra)
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout)
        self.assertIn("newbie is new", proc.stdout)

    def test_an_overlay_absent_at_the_base_has_nothing_to_ratchet(self) -> None:
        proc = self.ratchet(self.pre)
        self.assertIn("does not exist there", proc.stdout)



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
                "|app v0.1.0 (/r/crates/app)|",
                "├── |alpha v1.0.0|",
                "│   └── |gamma v1.0.0|",
                "└── |macro-a v1.0.0 (proc-macro)|",
                "    └── |syn v2.0.0|",
                "[build-dependencies]",
                "└── |cc v1.0.0|",
                "[dev-dependencies]",
                "└── |devonly v1.0.0|",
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

    def test_public_registry_names_only_public_line_roots(self) -> None:
        # Adding a root to the public registry is a deliberate edit: a private repository carries its own roots in its own
        # deps/ overlay, so it never needs a line here. Update this set only for a repository that is public.
        policy = deps_check.load_policy(REPO_ROOT / "policy")
        self.assertEqual(
            set(policy.roots),
            {"benixos", "identity-kit", "storage-kit", "message-kit", "fabric-kit", "errand-kit", "inference-kit", "substrate-kit"},
        )
        self.assertTrue(all(r.overlay_repo is None for r in policy.roots.values()))
        self.assertEqual(policy.overlays, [])
        # The one T2 ruling there is (CommittedZstdSysRuling holds its details): a second one is a deliberate edit of this line.
        self.assertEqual([(x.name, x.root) for x in policy.exceptions], [("zstd-sys", "storage-kit")])

    def test_own_repo_path_rejects_escapes(self) -> None:
        for bad in ("../x", "a/../b", "/abs", "C:/x", "", "  ", "..\\x", "a\\..\\b", "\\abs", "a\x00b", "a\nb", "./../x"):
            with self.assertRaises(deps_check.PolicyError, msg=bad):
                deps_check._own_repo_path(bad, "t")
        for ok in (".", "crates/app", "rust/Cargo.toml", "./rust"):
            deps_check._own_repo_path(ok, "t")

    def test_every_target_rustc_knows_is_a_plain_triple(self) -> None:
        # The snapshot is `rustc --print target-list` of rustc 1.98.1 (330 targets); the live list is checked too when rustc exists.
        snapshot = (HERE / "rustc_target_list.txt").read_text().split()
        self.assertEqual(len(snapshot), 330)
        live = []
        if shutil.which("rustc"):
            live = subprocess.run(["rustc", "--print", "target-list"], capture_output=True, text=True, check=True).stdout.split()
        every = sorted(set(snapshot) | set(live))
        self.assertEqual([t for t in every if not deps_check._is_target(t)], [])
        # ... and they all load as one root's targets next to the four counted ones.
        with tempfile.TemporaryDirectory() as d:
            pol = Path(d) / "policy"
            shutil.copytree(REPO_ROOT / "policy", pol)
            roots = (pol / "roots.toml").read_text()
            extra = [t for t in every if t not in COUNTED_TARGETS]
            marker = 'id = "identity-kit"'
            head, tail = roots.split(marker, 1)
            tail = tail.replace('"x86_64-apple-darwin",\n]', '"x86_64-apple-darwin",\n' + "".join(f'    "{t}",\n' for t in extra) + "]", 1)
            (pol / "roots.toml").write_text(head + marker + tail)
            self.assertEqual(deps_check.load_policy(pol).roots["identity-kit"].targets[4:], extra)

    def test_hostile_targets_are_not_plain_triples(self) -> None:
        for bad in (
            "-Zunstable-options", "--config=build.rustc-wrapper=x", "-x86_64-unknown-linux-gnu", "a-b-c.json", "a-b-c.JSON", "a-b-..",
            "a-b-.", "a-.-.", "a-b-.c", "a-b.-c", "a-b-c.", ".a-b-c", "a-b-c..d", "a" * 65, "x86_64-unknown-linux-gnu" + "u" * 41,
            "abc", "a-b-c-d-e", "", "-", "a--b", "a-b-c\n", "a-b-c\x00", "a b-c-d", "a-b-c=d", 'a-b-"c"', "a-b/c-d", "a-b-c;ls",
            "\u0430-b-c", "a-b-c" + "d" * 1_000_000,
        ):
            with self.subTest(bad[:30]):
                self.assertFalse(deps_check._is_target(bad))
        for ok in ("a-b", "a-b-c", "a-b-c-d", "wasm32-wasip2", "avr-none", "thumbv8m.base-none-eabi", "a" * 20 + "-" + "b" * 43):
            self.assertTrue(deps_check._is_target(ok), ok)

    def test_the_check_date_is_utc_whatever_the_time_zone(self) -> None:
        import datetime as dt
        import time
        from unittest import mock

        if not hasattr(time, "tzset"):
            self.skipTest("tzset is POSIX only")
        old_tz = os.environ.get("TZ")
        try:
            # UTC+14 and UTC-12 are 26 hours apart: at any instant at least one of them is on another calendar date than UTC.
            for zone in ("Pacific/Kiritimati", "Etc/GMT+12", "UTC"):
                os.environ["TZ"] = zone
                time.tzset()
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("DEPS_CHECK_TODAY", None)
                    for _ in range(3):  # retry across a UTC midnight
                        before = dt.datetime.now(dt.timezone.utc).date()
                        got = deps_check._today(None)
                        if before == dt.datetime.now(dt.timezone.utc).date():
                            break
                    self.assertEqual(got, before, zone)
        finally:
            if old_tz is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old_tz
            time.tzset()

    def test_committed_policy_loads(self) -> None:
        policy = deps_check.load_policy(REPO_ROOT / "policy")
        self.assertIn("benixos", policy.roots)
        self.assertTrue(all(a.ceiling <= a.baseline for a in policy.artifacts))
        self.assertTrue(any(r.name == "ring" for r in policy.native_allow))



# --------------------------------------------------------------------------- first-party published crates


def _third_party_max(out: str) -> int:
    return json.loads(out)["roots"][0]["artifacts"]["app"]["max"]


def _bare_policy(names=()) -> "deps_check.Policy":
    return deps_check.Policy(
        roots={}, artifacts=[], foundation={}, exceptions=[], patches=[], native_detect_build_deps=[],
        native_source_extensions=[], native_allow=[], native_deny=[], skips=[], policy_dir=Path("."),
        first_party_crates={n: deps_check.FirstPartyCrate(n, "private", TEAM) for n in names},
    )


@unittest.skipIf(shutil.which("cargo") is None, "cargo is required for the gate-proof suite")
class FirstPartyProof(unittest.TestCase):
    """policy/first_party.toml: the studio's published crates are first-party, nothing else is."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-firstparty-")
        self.fx = Fixture(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def consumer(self, listed=("fpkit", "fpkit-core"), budget=4, *extra_deps: str) -> None:
        """app depends on fpkit (-> fpkit-core, omega). The third-party closure is alpha, gamma 1, macro-a and omega: 4."""
        fx = self.fx
        fx.app_deps["fpkit"] = '"1"'
        for dep in extra_deps:
            fx.app_deps[dep] = '"1"'
        fx.write_app()
        fx.foundation.append(entry("omega", "1.0.0", ["runtime"], features=[]))
        fx.published = list(listed)
        fx.budget = budget
        fx.write_policy()
        fx.lock()

    def run_json(self) -> tuple[int, list[dict], str]:
        return self.fx.check("strict")

    # 1: membership
    def test_fp_01_a_listed_crate_is_not_counted_or_required_on_the_foundation_list(self) -> None:
        self.consumer()
        rc, findings, out = self.run_json()
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        self.assertEqual(findings, [], out)
        self.assertEqual(_third_party_max(out), 4, out)
        (root,) = json.loads(out)["roots"]
        self.assertEqual(root["first_party_crates"], 2)
        self.assertEqual(root["third_party_crates"], 5)  # alpha, gamma, macro-a, omega and the dev-only crate

    def test_fp_02_without_the_list_the_same_closure_is_third_party(self) -> None:
        self.consumer(listed=())
        self.assertFalse((self.fx.policy / "first_party.toml").exists())
        rc, findings, out = self.run_json()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        unlisted = {f["crate"] for f in findings if f["code"] == "unlisted"}
        self.assertEqual(unlisted, {"fpkit@1.0.0", "fpkit-core@1.0.0"})
        self.assertIn("budget-exceeded", codes(findings))
        self.assertEqual(_third_party_max(out), 6, out)

    def test_fp_03_each_name_is_listed_on_its_own(self) -> None:
        self.consumer(listed=("fpkit",))  # fpkit-core is not listed
        rc, findings, out = self.run_json()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual({f["crate"] for f in findings if f["code"] == "unlisted"}, {"fpkit-core@1.0.0"})
        self.assertEqual(_third_party_max(out), 5, out)

    # 2: exact match only
    def test_fp_04_a_look_alike_name_is_still_third_party(self) -> None:
        self.consumer(("fpkit", "fpkit-core"), 6, "fpkit-extra", "fp-kit")
        rc, findings, out = self.run_json()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(
            {f["crate"] for f in findings if f["code"] == "unlisted"}, {"fpkit-extra@1.0.0", "fp-kit@1.0.0"}, out
        )
        self.assertEqual(_third_party_max(out), 6, out)  # both look-alikes are counted, fpkit and fpkit-core are not
        self.assertNotIn("budget-exceeded", codes(findings))

    def test_fp_05_a_name_that_is_not_one_exact_crate_is_refused_at_load(self) -> None:
        bad_names = [
            "fpkit*", "fp*", "*", "fp?kit", "fp[a-z]kit", "slashbuilder-*", "", " ", "Fpkit", "FPKIT", "fp kit",
            "fpkit\n", "fpkit\x00", "../fpkit", "fpkit/x", "fpkit,fpkit-core", "9fpkit", "-fpkit", "x" * 65, "fpkit.", "fp\u200bkit",
        ]
        for name in bad_names:
            with self.subTest(name=name):
                self.fx.first_party_raw = first_party_toml([name])
                self.fx.write_policy()
                with self.assertRaises(deps_check.PolicyError):
                    deps_check.load_policy(self.fx.policy)
        proc = self.fx.run("check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture")
        self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
        self.assertIn("exact crate name", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_fp_05b_a_listed_name_must_end_in_a_letter_or_a_digit(self) -> None:
        for name in ("slashbuilder-", "slashbuilder_", "fpkit-", "fpkit_", "a-", "a_", "fp--", "fp-_", "x" * 63 + "-"):
            with self.subTest(name=name):
                self.fx.first_party_raw = first_party_toml([name])
                self.fx.write_policy()
                with self.assertRaisesRegex(deps_check.PolicyError, "exact crate name"):
                    deps_check.load_policy(self.fx.policy)
                proc = self.fx.run("check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture")
                self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
                self.assertIn("exact crate name", proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)
        # The shape is otherwise unchanged: one letter, a digit or a dash inside, and 64 characters are all still fine.
        for name in ("a", "a1", "fp-kit", "fp_kit", "fp-9", "slashbuilder-x1", "a" + "b" * 62 + "c"):
            with self.subTest(name=name):
                self.fx.first_party_raw = first_party_toml([name])
                self.fx.write_policy()
                deps_check.load_policy(self.fx.policy)
        for name in ("a" + "b" * 63 + "c", "a" * 65):
            with self.subTest(too_long=len(name)):
                self.fx.first_party_raw = first_party_toml([name])
                self.fx.write_policy()
                with self.assertRaises(deps_check.PolicyError):
                    deps_check.load_policy(self.fx.policy)

    def test_fp_06_the_file_is_malformed_closed(self) -> None:
        good = first_party_toml(["fpkit"])
        cases = {
            "unknown top-level key": good.replace("schema = 1\n", "schema = 1\nextra = 1\n", 1),
            "unknown entry key": good.replace('repo = "private"', 'repo = "private"\nreason = "x"'),
            "wrong team": first_party_toml(["fpkit"], team="github:other:crates"),
            "team prefix": first_party_toml(["fpkit"], team=TEAM + "-x"),
            "team case": first_party_toml(["fpkit"], team=TEAM.upper()),
            "no team": good.replace(f'owner_team = "{TEAM}"\n', ""),
            "no repo": good.replace('repo = "private"\n', ""),
            "no name": good.replace('name = "fpkit"\n', ""),
            "repo not a slug": first_party_toml(["fpkit"], repo="https://github.com/a/b"),
            "repo with a space": first_party_toml(["fpkit"], repo="a/b c"),
            "repo is empty": first_party_toml(["fpkit"], repo=""),
            "repo is a path": first_party_toml(["fpkit"], repo="a/b/c"),
            "repo is Private": first_party_toml(["fpkit"], repo="Private"),
            "duplicate": first_party_toml(["fpkit", "fpkit"]),
            "same crate, other spelling": first_party_toml(["fp-kit", "fp_kit"]),
            "crate is a table": 'schema = 1\n[crate]\nname = "fpkit"\n',
            "crate is a list of ints": "schema = 1\ncrate = [1, 2]\n",
            "name is a number": 'schema = 1\n[[crate]]\nname = 1\nrepo = "private"\nowner_team = "%s"\n' % TEAM,
            "wrong schema": good.replace("schema = 1", "schema = 2"),
            "not toml": "[[crate\n",
        }
        why = {"duplicate": "duplicate crate", "same crate, other spelling": "same crate name on crates.io"}
        for label, text in cases.items():
            with self.subTest(label):
                self.fx.first_party_raw = text
                self.fx.write_policy()
                with self.assertRaisesRegex(deps_check.PolicyError, why.get(label, "")):
                    deps_check.load_policy(self.fx.policy)
        # A public slug and the word private are both accepted, and an empty list is a list that names nothing.
        for ok in (first_party_toml(["fpkit"], repo="slash-builder/fpkit"), first_party_toml([]), good):
            self.fx.first_party_raw = ok
            self.fx.write_policy()
            deps_check.load_policy(self.fx.policy)

    def test_fp_06b_the_owner_allowlist_is_strict_and_required(self) -> None:
        good = first_party_toml(["fpkit"])
        teams_line = f'allowed_owner_teams = ["{TEAM}"]\n'
        users_line = f'allowed_owner_users = ["{USER}"]\n'
        self.assertIn(teams_line, good)
        self.assertIn(users_line, good)
        cases = {
            "no teams key": good.replace(teams_line, ""),
            "no users key": good.replace(users_line, ""),
            "no allowlist at all": first_party_toml(["fpkit"], allowlist=False),
            "teams is a string": good.replace(teams_line, f'allowed_owner_teams = "{TEAM}"\n'),
            "users is a table": good.replace(users_line, "allowed_owner_users = { a = 1 }\n"),
            "users has a number": good.replace(users_line, "allowed_owner_users = [1]\n"),
            "team not in the list": first_party_toml(["fpkit"], teams=("github:other:crates",)),
            "no teams": first_party_toml(["fpkit"], teams=()),
            "duplicate team": first_party_toml(["fpkit"], teams=(TEAM, TEAM)),
            "duplicate user": first_party_toml(["fpkit"], users=(USER, USER)),
            "user glob": first_party_toml(["fpkit"], users=("*",)),
            "user glob suffix": first_party_toml(["fpkit"], users=("dlock*",)),
            "team glob": first_party_toml(["fpkit"], teams=(TEAM, "github:slash-builder:*")),
            "team glob org": first_party_toml(["fpkit"], teams=(TEAM, "github:*:crates")),
            "user uppercase": first_party_toml(["fpkit"], users=("DLockamy",)),
            "team uppercase": first_party_toml(["fpkit"], teams=(TEAM, TEAM.upper())),
            "user with a space": first_party_toml(["fpkit"], users=("dlockamy ",)),
            "user with a newline": first_party_toml(["fpkit"], users=("dlockamy\n",)),
            "user empty": first_party_toml(["fpkit"], users=("",)),
            "user is a team login": first_party_toml(["fpkit"], users=(TEAM,)),
            "team is a user login": first_party_toml(["fpkit"], teams=(TEAM, USER)),
            "user with a comma": first_party_toml(["fpkit"], users=("a,b",)),
            "user too long": first_party_toml(["fpkit"], users=("a" * 40,)),
            "user leading dash": first_party_toml(["fpkit"], users=("-a",)),
            "user trailing dash": first_party_toml(["fpkit"], users=("a-",)),
            "unknown owner key": good.replace(users_line, users_line + 'allowed_owner_orgs = ["x"]\n'),
        }
        for label, text in cases.items():
            with self.subTest(label):
                self.fx.first_party_raw = text
                self.fx.write_policy()
                with self.assertRaises(deps_check.PolicyError):
                    deps_check.load_policy(self.fx.policy)
        # An empty user list is a real answer (no user may own a crate); a second user and a second team are accepted.
        for ok in (
            first_party_toml(["fpkit"], users=()),
            first_party_toml(["fpkit"], users=(USER, "other-user", "u2")),
            first_party_toml(["fpkit"], teams=(TEAM, "github:slash-builder:release")),
            first_party_toml([]),
        ):
            self.fx.first_party_raw = ok
            self.fx.write_policy()
            deps_check.load_policy(self.fx.policy)

    def test_fp_06c_a_list_without_the_allowlist_is_a_policy_error_not_a_silent_pass(self) -> None:
        self.fx.first_party_raw = first_party_toml(["fpkit"], allowlist=False)
        self.fx.write_policy()
        for argv in (
            ("check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture"),
            ("generate-deny", "--check"),
        ):
            proc = self.fx.run(*argv)
            self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
            self.assertIn("allowed_owner_teams", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    # 3: the consumer's count
    def test_fp_07_a_first_party_crates_own_third_party_dependencies_still_count(self) -> None:
        self.consumer(budget=3)  # alpha, gamma, macro-a: the count if fpkit's subtree were hidden
        rc, findings, out = self.run_json()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(_third_party_max(out), 4, out)  # omega, reached only through fpkit, is counted
        self.assertIn("budget-exceeded", codes(findings))
        self.assertNotIn("unlisted", codes(findings))
        # ... and it is still checked: omega off the Foundation list is a finding although fpkit is first-party.
        self.fx.foundation.pop()
        self.fx.budget = 4
        self.fx.write_policy()
        rc, findings, out = self.run_json()
        self.assertEqual({f["crate"] for f in findings if f["code"] == "unlisted"}, {"omega@1.0.0"}, out)

    def test_fp_08_a_first_party_crate_is_in_the_bom_as_first_party(self) -> None:
        self.consumer()
        proc = self.fx.run(
            "bom", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor),
            "--today", TODAY, "--artifact", "app",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        comps = {c["bom-ref"]: c for c in json.loads(proc.stdout)["components"]}
        fp = {p["name"]: p["value"] for p in comps["pkg:cargo/fpkit@1.0.0"]["properties"]}
        self.assertEqual(fp["benixos:tier"], "T0")
        self.assertEqual(fp["benixos:first-party"], "published")
        self.assertEqual(fp["benixos:cargo-lock-checksum"], pkgsum("fpkit", "1.0.0"))
        omega = {p["name"]: p["value"] for p in comps["pkg:cargo/omega@1.0.0"]["properties"]}
        self.assertEqual(omega["benixos:tier"], "T1")
        self.assertNotIn("benixos:first-party", omega)

    def test_fp_09_census_does_not_seed_or_count_a_first_party_crate(self) -> None:
        self.consumer()
        proc = self.fx.run(
            "census", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor),
            "--today", TODAY, "--json", "--emit-foundation",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        (entry_,) = json.loads(proc.stdout)
        self.assertEqual(entry_["third_party_crates_all_scopes"], 5)
        self.assertEqual(entry_["first_party_published_crates"], ["fpkit-core@1.0.0", "fpkit@1.0.0"])
        self.assertEqual(entry_["artifacts"]["app"]["max"], 4)
        seeded = {c["name"] for c in entry_["foundation_seed"]}
        self.assertNotIn("fpkit", seeded)
        self.assertIn("omega", seeded)

    # 4: source
    def test_fp_10_a_listed_name_from_a_path_outside_the_repository_is_a_finding(self) -> None:
        outside = self.fx.base / "outside" / "fpkit"
        write(outside / "Cargo.toml", '[package]\nname = "fpkit"\nversion = "1.0.0"\nedition = "2021"\n')
        write(outside / "src" / "lib.rs", "// out\n")
        self.fx.app_deps["fpkit"] = f'{{ path = "{outside}" }}'
        self.fx.write_app()
        self.fx.published = ["fpkit"]
        self.fx.write_policy()
        self.fx.lock()
        rc, findings, out = self.run_json()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertIn("path-outside-repo", codes(findings), out)
        self.assertTrue(any(f["code"] == "first-party-source" and f["crate"] == "fpkit" for f in findings), out)

    def test_fp_11_a_listed_name_from_a_path_in_the_repository_needs_to_be_a_member(self) -> None:
        inside = self.fx.repo / "crates" / "fpkit"
        write(inside / "Cargo.toml", '[package]\nname = "fpkit"\nversion = "1.0.0"\nedition = "2021"\n')
        write(inside / "src" / "lib.rs", "// in\n")
        self.fx.app_deps["fpkit"] = '{ path = "../fpkit" }'
        self.fx.write_app()
        self.fx.published = ["fpkit"]
        self.fx.write_policy()
        self.fx.lock()
        rc, findings, out = self.run_json()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertIn("path-not-first-party", codes(findings), out)
        self.assertIn("first-party-source", codes(findings), out)
        # A crate that is a CODEOWNERS-covered member of its own workspace (a repository's own crate that it also
        # publishes) is the repository's T0 code: listing its published name adds no finding.
        self.fx.first_party.append(("fpkit", "crates/fpkit"))
        self.fx.write_policy()
        rc, findings, out = self.run_json()
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        self.assertEqual(findings, [], out)

    @unittest.skipIf(shutil.which("git") is None, "git is required for a git-sourced fixture")
    def test_fp_12_a_listed_name_from_git_is_a_finding_and_is_counted(self) -> None:
        src = self.fx.base / "fpkit-git"
        write(src / "Cargo.toml", '[package]\nname = "fpkit"\nversion = "1.0.0"\nedition = "2021"\n')
        write(src / "src" / "lib.rs", "// git\n")
        git = ["git", "-C", str(src), "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false"]
        for cmd in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "x"]):
            subprocess.run([*git, *cmd], check=True, capture_output=True, env=self.fx.env())
        self.fx.app_deps["fpkit"] = f'{{ git = "file://{src.as_posix()}" }}'
        self.fx.write_app()
        self.fx.published = ["fpkit"]
        self.fx.budget = 4  # alpha, gamma 1, macro-a and, because it is not first-party from git, fpkit
        self.fx.write_policy()
        proc = subprocess.run(  # file:// needs no network, but cargo must fetch it once into the fixture's CARGO_HOME
            [
                "cargo", "generate-lockfile", "--manifest-path", str(self.fx.repo / "Cargo.toml"),
                "--config", 'source.crates-io.replace-with="fixture-vendor"',
                "--config", f'source.fixture-vendor.directory="{self.fx.vendor.as_posix()}"',
            ],
            cwd=self.fx.base, env={**self.fx.env(), "CARGO_NET_OFFLINE": "false"}, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rc, findings, out = self.run_json()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertTrue(any(f["code"] == "first-party-source" and f["crate"] == "fpkit@1.0.0" for f in findings), out)
        self.assertIn("source-git", codes(findings), out)
        self.assertTrue(any(f["code"] == "unlisted" and f["crate"] == "fpkit@1.0.0" for f in findings), out)
        self.assertEqual(_third_party_max(out), 4, out)  # counted: it is not first-party from there
        self.assertEqual(json.loads(out)["roots"][0]["first_party_crates"], 0)

    @unittest.skipIf(shutil.which("git") is None, "git is required for a git-sourced fixture")
    def test_fp_12b_one_name_and_version_from_crates_io_and_from_git_is_not_first_party(self) -> None:
        src = self.fx.base / "fpkit-git"
        write(src / "Cargo.toml", '[package]\nname = "fpkit"\nversion = "1.0.0"\nedition = "2021"\n')
        write(src / "src" / "lib.rs", "// git\n")
        git = ["git", "-C", str(src), "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false"]
        for cmd in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "x"]):
            subprocess.run([*git, *cmd], check=True, capture_output=True, env=self.fx.env())
        # fpkit 1.0.0 from git (a direct dependency) and the same name and version from crates.io (through fpuser, which
        # `cargo tree` prints after it), so the crates.io occurrence is the last one the checker meets.
        self.fx.app_deps["fpkit-git"] = f'{{ package = "fpkit", git = "file://{src.as_posix()}" }}'
        self.fx.app_deps["fpuser"] = '"1"'
        self.fx.write_app()
        self.fx.published = ["fpkit"]
        self.fx.budget = 5
        self.fx.write_policy()
        (self.fx.repo / "Cargo.lock").unlink(missing_ok=True)
        proc = subprocess.run(
            [
                "cargo", "generate-lockfile", "--manifest-path", str(self.fx.repo / "Cargo.toml"),
                "--config", 'source.crates-io.replace-with="fixture-vendor"',
                "--config", f'source.fixture-vendor.directory="{self.fx.vendor.as_posix()}"',
            ],
            cwd=self.fx.base, env={**self.fx.env(), "CARGO_NET_OFFLINE": "false"}, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual((self.fx.repo / "Cargo.lock").read_text().count('name = "fpkit"'), 2)
        rc, findings, out = self.run_json()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertTrue(any(f["code"] == "first-party-source" and f["crate"] == "fpkit@1.0.0" for f in findings), out)
        self.assertEqual(json.loads(out)["roots"][0]["first_party_crates"], 0, out)

    def test_fp_13_a_first_party_crate_that_ships_native_code_still_needs_its_ruling(self) -> None:
        self.fx.app_deps["fpkit-sys"] = '"1"'
        self.fx.write_app()
        self.fx.published = ["fpkit-sys"]
        self.fx.budget = 4
        self.fx.write_policy()
        self.fx.lock()
        rc, findings, out = self.run_json()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(
            {f["crate"] for f in findings if f["code"] == "native-unruled"}, {"fpkit-sys@1.0.0"}, out
        )
        self.assertNotIn("unlisted", {f["code"] for f in findings if f["crate"] == "fpkit-sys@1.0.0"})
        # cc comes in through the build script: the fixture's Foundation lists it, so only the native ruling is missing.
        self.assertEqual(_third_party_max(out), 4, out)  # alpha, gamma, macro-a, cc; fpkit-sys is not counted

    def test_fp_14_the_published_first_party_predicate(self) -> None:
        policy = _bare_policy(["fpkit"])
        crates_io = "registry+https://github.com/rust-lang/crates.io-index"
        sparse = "sparse+https://index.crates.io/"
        good = "a" * 64
        lock = deps_check.LockPkg
        yes = [
            ("crates.io registry source", "fpkit", None, [lock("fpkit", "1.0.0", crates_io, good)]),
            ("crates.io sparse source", "fpkit", None, [lock("fpkit", "1.0.0", sparse, good)]),
        ]
        no = [
            ("not listed", "fpkit2", None, [lock("fpkit2", "1.0.0", crates_io, good)]),
            ("listed name as a prefix of the crate", "fpkit-extra", None, [lock("fpkit-extra", "1.0.0", crates_io, good)]),
            ("listed name with another case", "Fpkit", None, [lock("Fpkit", "1.0.0", crates_io, good)]),
            ("underscore spelling", "fp_kit", None, [lock("fp_kit", "1.0.0", crates_io, good)]),
            ("git in the lock", "fpkit", None, [lock("fpkit", "1.0.0", "git+https://example.invalid/x#abc", None)]),
            ("git, with a checksum", "fpkit", None, [lock("fpkit", "1.0.0", "git+https://example.invalid/x#abc", good)]),
            ("other registry", "fpkit", None, [lock("fpkit", "1.0.0", "sparse+https://registry.example.invalid/", good)]),
            ("a source cargo tree shows", "fpkit", "https://example.invalid/x#abc", [lock("fpkit", "1.0.0", crates_io, good)]),
            ("a path source", "fpkit", "path:/x/fpkit", [lock("fpkit", "1.0.0", crates_io, good)]),
            ("no lock entry", "fpkit", None, []),
            ("lock entry without a source", "fpkit", None, [lock("fpkit", "1.0.0", None, None)]),
            ("no checksum", "fpkit", None, [lock("fpkit", "1.0.0", crates_io, None)]),
            ("short checksum", "fpkit", None, [lock("fpkit", "1.0.0", crates_io, "a" * 63)]),
            ("upper-case checksum", "fpkit", None, [lock("fpkit", "1.0.0", crates_io, "A" * 64)]),
            ("checksum with a trailing newline", "fpkit", None, [lock("fpkit", "1.0.0", crates_io, good + "\n")]),
            ("empty checksum", "fpkit", None, [lock("fpkit", "1.0.0", crates_io, "")]),
        ]
        for label, name, node_source, pkgs in yes:
            with self.subTest(label):
                self.assertTrue(deps_check.published_first_party(policy, name, node_source, pkgs))
        for label, name, node_source, pkgs in no:
            with self.subTest(label):
                self.assertFalse(deps_check.published_first_party(policy, name, node_source, pkgs))
        self.assertFalse(deps_check.published_first_party(_bare_policy(), "fpkit", None, yes[0][3]))

    def test_fp_15_a_listed_name_that_is_not_first_party_is_checked_as_third_party(self) -> None:
        policy = _bare_policy(["fpkit"])
        root = deps_check.Root("r", "o/r", "Cargo.toml", "Cargo.lock", [], {})
        for source, checksum, expect in (
            ("git+https://example.invalid/x#abc", None, "git+https://example.invalid/x#abc"),
            ("sparse+https://registry.example.invalid/", "a" * 64, "registry.example.invalid"),
            ("sparse+https://index.crates.io/", None, "no Cargo.lock checksum"),
        ):
            with self.subTest(source=source, checksum=checksum):
                info = deps_check.CrateInfo("fpkit", "1.0.0", source, checksum, scopes={"runtime"})
                found: list = []
                deps_check._check_crate(policy, root, info, found, TODAY_DATE)
                self.assertIn("first-party-source", {f.code for f in found})
                self.assertIn("unlisted", {f.code for f in found})
                self.assertTrue(any(expect in f.message for f in found if f.code == "first-party-source"))
                self.assertNotEqual(info.tier, "T0")
        ok = deps_check.CrateInfo("fpkit", "1.0.0", "sparse+https://index.crates.io/", "a" * 64, scopes={"runtime"})
        ok.first_party = True
        found = []
        deps_check._check_crate(policy, root, ok, found, TODAY_DATE)
        self.assertEqual(found, [])
        self.assertEqual(ok.tier, "T0")
        ok.native_reasons = ["links = 'fp'"]  # native code keeps its own tier and its ruling
        found = []
        deps_check._check_crate(policy, root, ok, found, TODAY_DATE)
        self.assertEqual({f.code for f in found}, {"native-unruled"})
        self.assertEqual(ok.tier, "T3")

    def test_fp_16_a_name_reached_from_two_sources_is_first_party_only_if_both_are(self) -> None:
        # The same name and version from crates.io and from git in one lock: the git occurrence is not first-party,
        # so the pair is not first-party (fail closed).
        policy = _bare_policy(["fpkit"])
        crates_io = "sparse+https://index.crates.io/"
        good = "b" * 64
        pkgs = [deps_check.LockPkg("fpkit", "1.0.0", "git+https://example.invalid/x#abc", None),
                deps_check.LockPkg("fpkit", "1.0.0", crates_io, good)]
        self.assertTrue(deps_check.published_first_party(policy, "fpkit", None, pkgs))
        self.assertFalse(deps_check.published_first_party(policy, "fpkit", "https://example.invalid/x#abc", pkgs))

    # 5: generate-deny
    def test_fp_17_generate_deny_allows_a_first_party_name_and_drops_its_foundation_line(self) -> None:
        self.fx.foundation.append(entry("fpkit", "1.0.0", ["runtime"]))
        self.fx.published = ["fpkit"]
        self.fx.write_policy()
        out = self.fx.base / "deny.toml"
        proc = self.fx.run("generate-deny", "--output", str(out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        deny = tomllib.loads(out.read_text())["bans"]["allow"]
        self.assertIn({"crate": "fpkit", "reason": "first-party published crate (policy/first_party.toml)"}, deny)
        self.assertNotIn("fpkit@1.0.0", {a["crate"] for a in deny})
        self.assertIn("alpha@1.0.0", {a["crate"] for a in deny})
        # A published name that is also a member path of the root is allowed once, as the member.
        self.fx.published = ["app"]
        self.fx.write_policy()
        self.fx.run("generate-deny", "--output", str(out))
        self.assertEqual([a for a in tomllib.loads(out.read_text())["bans"]["allow"] if a["crate"] == "app"],
                         [{"crate": "app", "reason": "T0 first-party (CODEOWNERS)"}])
        self.fx.published = ["fpkit"]
        self.fx.write_policy()
        self.fx.run("generate-deny", "--output", str(out))
        # The list is part of what deny.toml is generated from: drift is caught.
        self.fx.published = []
        self.fx.write_policy()
        proc = self.fx.run("generate-deny", "--output", str(out), "--check")
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS)
        self.assertIn("fpkit", proc.stdout)


@unittest.skipIf(shutil.which("cargo") is None, "cargo is required for the gate-proof suite")
class FirstPartyOverlay(unittest.TestCase):
    """The list is public and global: an overlay root benefits from it and cannot extend or relax it."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-firstparty-ov-")
        self.fx = OverlayFixture(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_check(self) -> subprocess.CompletedProcess:
        return self.fx.run(
            "check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor),
            "--today", TODAY, "--json", *self.fx.extra_args,
        )

    def test_fp_ov_01_an_overlay_root_uses_the_public_list(self) -> None:
        self.fx.app_deps["fpkit"] = '"1"'
        self.fx.write_app()
        self.fx.foundation.append(entry("omega", "1.0.0", ["runtime"], features=[]))
        self.fx.budget = 4
        self.fx.published = ["fpkit", "fpkit-core"]
        self.fx.write_policy()
        self.fx.lock()
        proc = self.run_check()
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["roots"][0]["artifacts"]["app"]["max"], 4)

    def test_fp_ov_02_an_overlay_cannot_carry_a_list_in_any_form(self) -> None:
        d = self.fx.deps
        for how in ("file", "empty file", "directory", "symlink", "dangling symlink"):
            with self.subTest(how):
                target = d / "first_party.toml"
                if target.is_symlink() or target.is_file():
                    target.unlink()
                elif target.is_dir():
                    target.rmdir()
                if how == "file":
                    target.write_text(first_party_toml(["fpkit"]))
                elif how == "empty file":
                    target.write_text("")
                elif how == "directory":
                    target.mkdir()
                elif how == "symlink":
                    (self.fx.base / "elsewhere.toml").write_text(first_party_toml(["fpkit"]))
                    target.symlink_to(self.fx.base / "elsewhere.toml")
                else:
                    target.symlink_to(self.fx.base / "nowhere.toml")
                proc = self.run_check()
                self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
                self.assertIn("first_party.toml", proc.stderr)
                self.assertIn("public registry", proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)

    def test_fp_ov_03_a_listed_crate_in_an_overlay_file_has_no_effect_and_is_refused(self) -> None:
        # The same names inside the overlay's own roots.toml or budgets.toml are unknown keys: there is no second place.
        for name in ("roots.toml", "budgets.toml"):
            with self.subTest(name):
                path = self.fx.deps / name
                original = path.read_text()
                path.write_text(original + '\n[[crate]]\nname = "fpkit"\nrepo = "private"\nowner_team = "%s"\n' % TEAM)
                proc = self.run_check()
                self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
                self.assertIn("unknown key", proc.stderr)
                path.write_text(original)
        for key in ("allowed_owner_teams", "allowed_owner_users"):
            for name in ("roots.toml", "budgets.toml"):
                path = self.fx.deps / name
                original = path.read_text()
                path.write_text(f'{key} = ["x"]\n' + original)
                proc = self.run_check()
                self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
                self.assertIn("unknown key", proc.stderr)
                path.write_text(original)
        path = self.fx.deps / "roots.toml"
        original = path.read_text()
        path.write_text(original.replace("first_party = [", 'first_party_crates = ["fpkit"]\nfirst_party = [', 1))
        proc = self.run_check()
        self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
        self.assertIn("unknown key", proc.stderr)

    def test_fp_ov_04_a_repository_without_the_public_entry_gets_no_exemption_from_its_overlay(self) -> None:
        self.fx.app_deps["fpkit"] = '"1"'
        self.fx.write_app()
        self.fx.foundation.append(entry("omega", "1.0.0", ["runtime"], features=[]))
        self.fx.budget = 4
        self.fx.write_policy()
        self.fx.lock()
        proc = self.run_check()
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
        self.assertIn("unlisted", {f["code"] for f in json.loads(proc.stdout)["roots"][0]["findings"]})


class _OwnerApi:
    """A loopback stand-in for crates.io's /crates/<name>/owner_team and /owner_user.

    ``answers`` (owner_team) and ``users`` (owner_user) map a crate name to (status, body, extra headers). A name that
    ``users`` does not mention answers with the allowed user. A value may be a list: each request takes its first entry
    and the last one repeats. A status of ``"raw"`` writes the body bytes to the socket and nothing else (not HTTP)."""

    def __init__(self, answers: dict, users: dict | None = None):
        self.answers = answers
        self.users = users or {}
        self.requests: list[tuple[str, str | None, str | None]] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                outer.requests.append((self.path, self.headers.get("User-Agent"), self.headers.get("Accept")))
                m = re.fullmatch(r"/crates/([^/]+)/(owner_team|owner_user)", self.path)
                if m and m.group(2) == "owner_user":
                    status, body, headers = _take(outer.users.get(m.group(1), (200, {"users": [_user()]}, {})))
                else:
                    status, body, headers = _take(outer.answers.get(m.group(1) if m else "", (404, b"{}", {})))
                if status == "raw":
                    self.wfile.write(body)
                    self.close_connection = True
                    return
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v.replace("{base}", outer.base))
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self) -> "_OwnerApi":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


def _take(answer):
    """A list of answers is a sequence (the last repeats); anything else is the one answer."""
    if isinstance(answer, list):
        return answer.pop(0) if len(answer) > 1 else answer[0]
    return answer


def _team(login: str = TEAM, kind: str = "team") -> dict:
    return {"kind": kind, "id": 1, "login": login, "url": "https://example.invalid", "name": "crates"}


def _user(login: str = USER, kind: str = "user") -> dict:
    return {"kind": kind, "id": 2, "login": login, "url": "https://example.invalid", "name": "owner"}


class FirstPartyOnline(unittest.TestCase):
    """check-first-party --online: the one place that asks crates.io who owns a listed crate (here, a loopback server)."""

    NAMES = ["crate-a", "crate-b", "crate-c"]

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-firstparty-online-")
        self.policy = Path(self._tmp.name) / "policy"
        shutil.copytree(REPO_ROOT / "policy", self.policy)
        (self.policy / "first_party.toml").write_text(first_party_toml(self.NAMES))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_cmd(self, *args: str, policy: Path | None = None) -> subprocess.CompletedProcess:
        cmd = [sys.executable, str(CHECKER), "--policy-dir", str(policy or self.policy), "check-first-party", *args]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=120)

    def online(self, api: _OwnerApi, *extra: str) -> subprocess.CompletedProcess:
        return self.run_cmd("--online", "--api-base", api.base, "--delay", "0", "--retries", "0", "--timeout", "5", *extra)

    @staticmethod
    def owned(*names: str) -> dict:
        return {n: (200, {"teams": [_team()]}, {}) for n in names}

    def test_on_01_every_listed_crate_owned_by_the_team_passes(self) -> None:
        with _OwnerApi(self.owned(*self.NAMES)) as api:
            proc = self.online(api)
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)
        self.assertIn("3 crate(s) checked, 0 failed", proc.stdout)
        self.assertEqual(
            sorted(r[0] for r in api.requests),
            sorted([f"/crates/{n}/owner_team" for n in self.NAMES] + [f"/crates/{n}/owner_user" for n in self.NAMES]),
        )
        for _path, ua, accept in api.requests:
            self.assertEqual(ua, deps_check.FIRST_PARTY_USER_AGENT)
            self.assertEqual(accept, "application/json")

    def test_on_02_the_command_does_nothing_without_the_online_flag(self) -> None:
        with _OwnerApi(self.owned(*self.NAMES)) as api:
            proc = self.run_cmd("--api-base", api.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
        self.assertIn("--online", proc.stderr)
        self.assertEqual(api.requests, [])

    def test_on_03_a_crate_without_the_team_fails_the_run(self) -> None:
        answers = self.owned("crate-a", "crate-c")
        answers["crate-b"] = (200, {"teams": []}, {})
        with _OwnerApi(answers) as api:
            proc = self.online(api)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
        self.assertIn("FAIL crate-b: not owned by " + TEAM, proc.stdout)
        self.assertIn("ok   crate-a", proc.stdout)
        self.assertIn("ok   crate-c", proc.stdout)  # the run goes on, so one report names every failure
        self.assertIn("3 crate(s) checked, 1 failed", proc.stdout)

    def test_on_04_only_the_exact_team_counts(self) -> None:
        wrong = {
            "another org's team": [_team("github:other:crates")],
            "another team of the org": [_team("github:slash-builder:other")],
            "a longer login": [_team(TEAM + "-x")],
            "a prefix of the login": [_team("github:slash-builder:crate")],
            "the login in another case": [_team(TEAM.upper())],
            "the login as a user": [_team(TEAM, kind="user")],
            "no kind": [{"login": TEAM}],
            "only a user": [_team("someone", kind="user")],
        }
        for label, teams in wrong.items():
            with self.subTest(label):
                answers = self.owned("crate-a", "crate-c")
                answers["crate-b"] = (200, {"teams": teams}, {})
                with _OwnerApi(answers) as api:
                    proc = self.online(api)
                self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
                self.assertIn("FAIL crate-b", proc.stdout)
        # The team beside another allowlisted team is fine; a team that is not allowlisted is test_on_13.
        (self.policy / "first_party.toml").write_text(first_party_toml(self.NAMES, teams=(TEAM, "github:other:crates")))
        answers = self.owned("crate-a", "crate-c")
        answers["crate-b"] = (200, {"teams": [_team("github:other:crates"), _team()]}, {})
        with _OwnerApi(answers) as api:
            proc = self.online(api)
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)

    def test_on_05_a_crate_that_is_not_published_fails(self) -> None:
        with _OwnerApi(self.owned("crate-a", "crate-b")) as api:  # crate-c answers 404
            proc = self.online(api)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
        self.assertIn("FAIL crate-c: not published on crates.io", proc.stdout)

    def test_on_06_a_bad_answer_fails_closed(self) -> None:
        bad = {
            "not json": (200, b"<html>", {}),
            "json but a list": (200, [], {}),
            "no teams": (200, {"users": []}, {}),
            "teams is not a list": (200, {"teams": "x"}, {}),
            "a team that is not a table": (200, {"teams": ["x"]}, {}),
            "a server error": (500, {"teams": [_team()]}, {}),
            "forbidden": (403, {"teams": [_team()]}, {}),
            "rate limited": (429, {"teams": [_team()]}, {}),
            "a redirect to a good answer": (302, b"", {"Location": "{base}/crates/crate-a/owner_team"}),
            "too large but valid": (200, b" " * 1_000_100 + json.dumps({"teams": [_team()]}).encode(), {}),
        }
        for label, answer in bad.items():
            with self.subTest(label):
                answers = self.owned("crate-a", "crate-c")
                answers["crate-b"] = answer
                with _OwnerApi(answers) as api:
                    proc = self.online(api)
                self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
                self.assertIn("FAIL crate-b", proc.stdout)
                self.assertNotIn("Traceback", proc.stderr)
        # The size cap is its own reason, not only a truncated read.
        answers = self.owned("crate-a", "crate-c")
        answers["crate-b"] = (200, b" " * 1_000_100 + json.dumps({"teams": [_team()]}).encode(), {})
        with _OwnerApi(answers) as api:
            proc = self.online(api)
        self.assertIn("FAIL crate-b: answer larger than 1 MB", proc.stdout)
        # A client error other than a busy registry is asked once, not retried.
        for code in (400, 403, 410):
            answers = self.owned("crate-a", "crate-c")
            answers["crate-b"] = (code, {"teams": [_team()]}, {})
            with _OwnerApi(answers) as api:
                proc = self.online(api, "--retries", "2")
            self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout)
            self.assertEqual(sum(1 for r in api.requests if r[0] == "/crates/crate-b/owner_team"), 1, code)
            self.assertIn(f"FAIL crate-b: HTTP {code}", proc.stdout)

    def test_on_07_an_unreachable_registry_fails_closed(self) -> None:
        with socket.socket() as s:  # a port nothing listens on
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        proc = self.run_cmd("--online", "--api-base", f"http://127.0.0.1:{port}", "--delay", "0", "--retries", "0", "--timeout", "2")
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.count("FAIL "), 3)
        self.assertIn("unreachable", proc.stdout)

    def test_on_08_a_failing_answer_is_retried_and_a_later_good_one_passes(self) -> None:
        calls = {"n": 0}
        with _OwnerApi(self.owned(*self.NAMES)) as api:
            original = api.answers["crate-b"]

            class Dict(dict):
                def get(self, key, default=None):
                    if key == "crate-b":
                        calls["n"] += 1
                        return (503, b"{}", {}) if calls["n"] == 1 else original
                    return dict.get(self, key, default)

            api.answers = Dict(api.answers)
            proc = self.online(api, "--retries", "1")
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)
        self.assertEqual(calls["n"], 2)

    def test_on_08a_a_lone_500_is_retried_too(self) -> None:
        for which, path, key, good in (
            ("owner_team", "crate-b/owner_team", "teams", _team()),
            ("owner_user", "crate-b/owner_user", "users", _user()),
        ):
            with self.subTest(which=which):
                broken = [(500, {key: [good]}, {}), (200, {key: [good]}, {})]
                answers, users = self.owned(*self.NAMES), {}
                (answers if which == "owner_team" else users)["crate-b"] = broken
                with _OwnerApi(answers, users=users) as api:
                    proc = self.online(api, "--retries", "1")
                self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)
                self.assertEqual(sum(1 for r in api.requests if r[0] == f"/crates/{path}"), 2)

    def test_on_08b_a_429_is_retried_and_without_a_retry_it_fails(self) -> None:
        for which, path, key, good in (
            ("owner_team", "crate-b/owner_team", "teams", _team()),
            ("owner_user", "crate-b/owner_user", "users", _user()),
        ):
            with self.subTest(which=which):
                # 429 then 200: one retry is enough, and the crate was asked twice.
                busy = [(429, {key: [good]}, {}), (200, {key: [good]}, {})]
                answers, users = self.owned(*self.NAMES), {}
                (answers if which == "owner_team" else users)["crate-b"] = busy
                with _OwnerApi(answers, users=users) as api:
                    proc = self.online(api, "--retries", "1")
                self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)
                self.assertEqual(sum(1 for r in api.requests if r[0] == f"/crates/{path}"), 2)
                # 429 and no retries allowed: the crate fails closed after one request, the rest are still checked.
                busy = [(429, {key: [good]}, {}), (200, {key: [good]}, {})]
                answers, users = self.owned(*self.NAMES), {}
                (answers if which == "owner_team" else users)["crate-b"] = busy
                with _OwnerApi(answers, users=users) as api:
                    proc = self.online(api, "--retries", "0")
                self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
                self.assertIn("FAIL crate-b: HTTP 429", proc.stdout)
                self.assertIn("ok   crate-c", proc.stdout)
                self.assertEqual(sum(1 for r in api.requests if r[0] == f"/crates/{path}"), 1)
                # Still 429 after the retries: it fails closed rather than passing.
                answers, users = self.owned(*self.NAMES), {}
                (answers if which == "owner_team" else users)["crate-b"] = (429, {key: [good]}, {})
                with _OwnerApi(answers, users=users) as api:
                    proc = self.online(api, "--retries", "2")
                self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
                self.assertIn("FAIL crate-b: HTTP 429", proc.stdout)
                self.assertEqual(sum(1 for r in api.requests if r[0] == f"/crates/{path}"), 3)

    def test_on_09_the_api_base_is_https_or_loopback(self) -> None:
        for base in (
            "http://example.com/api", "ftp://127.0.0.1/", "file:///etc", "https://user:pw@example.com/api", "https://",
            "https://example.com/api?x=1", "https://example.com/api#f", "//example.com", "", "example.com", "http://127.0.0.1.example.com",
        ):
            with self.subTest(base):
                proc = self.run_cmd("--online", "--api-base", base, "--delay", "0", "--retries", "0")
                self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
                self.assertIn("--api-base", proc.stderr)
        self.assertEqual(deps_check.CRATES_IO_API, "https://crates.io/api/v1")
        self.assertEqual(deps_check._api_base("https://crates.io/api/v1/"), "https://crates.io/api/v1")
        for ok in ("http://127.0.0.1:8080", "http://localhost:1", "http://[::1]:1/x"):
            deps_check._api_base(ok)

    def test_on_10_a_list_with_no_crates_or_bad_numbers_is_refused(self) -> None:
        (self.policy / "first_party.toml").write_text(first_party_toml([]))
        proc = self.run_cmd("--online", "--api-base", "http://127.0.0.1:9")
        self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
        self.assertIn("lists no crates", proc.stderr)
        (self.policy / "first_party.toml").write_text("schema = 1\n")  # no allowlist: refused before any request
        proc = self.run_cmd("--online", "--api-base", "http://127.0.0.1:9")
        self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
        self.assertIn("allowed_owner_teams", proc.stderr)
        (self.policy / "first_party.toml").unlink()
        proc = self.run_cmd("--online", "--api-base", "http://127.0.0.1:9")
        self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
        (self.policy / "first_party.toml").write_text(first_party_toml(self.NAMES))
        for flag, value in (
            ("--timeout", "0"), ("--timeout", "-1"), ("--retries", "-1"), ("--delay", "-1"),
            ("--delay", "inf"), ("--delay", "-inf"), ("--delay", "nan"), ("--timeout", "inf"), ("--timeout", "nan"),
        ):
            with self.subTest(flag, value=value):
                proc = self.run_cmd("--online", "--api-base", "http://127.0.0.1:9", f"{flag}={value}")
                self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
                self.assertIn("must", proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)

    def test_on_11_names_reach_the_url_as_one_path_segment(self) -> None:
        self.assertEqual(deps_check._api_base("http://127.0.0.1:1"), "http://127.0.0.1:1")
        with _OwnerApi({}) as api:
            with self.assertRaises(RuntimeError):
                deps_check._owner_teams(api.base, "a/../b", 5, 0, 0)
        self.assertEqual(api.requests[0][0], "/crates/a%2F..%2Fb/owner_team")
        with _OwnerApi({}, users={"a%2F..%2Fb": (404, b"{}", {})}) as api:
            with self.assertRaises(RuntimeError):
                deps_check._owner_users(api.base, "a/../b", 5, 0, 0)
        self.assertEqual(api.requests[0][0], "/crates/a%2F..%2Fb/owner_user")

    def test_on_12_an_owner_user_outside_the_allowlist_fails_that_crate(self) -> None:
        extra = {
            "an extra user": [_user(), _user("intruder")],
            "only another user": [_user("intruder")],
            "the allowed user twice and another": [_user(), _user(), _user("intruder")],
            "the allowed user in another case": [_user(USER.upper())],
            "the allowed user as a prefix of a longer login": [_user(USER + "2")],
            "the allowed user as a prefix of a bot login": [_user(USER + "-bot")],
            "the allowed user as a suffix of a longer login": [_user("x" + USER)],
            "the allowed user with a trailing space": [_user(USER + " ")],
            "the allowed user with a leading space": [_user(" " + USER)],
            "a user with no login": [{"kind": "user"}],
            "a user with a login that is not a string": [{"kind": "user", "login": 5}],
        }
        for label, users in extra.items():
            with self.subTest(label):
                with _OwnerApi(self.owned(*self.NAMES), users={"crate-b": (200, {"users": users}, {})}) as api:
                    proc = self.online(api)
                self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
                self.assertRegex(proc.stdout, r"FAIL crate-b: .*is not an allowed owner user|FAIL crate-b: .*has kind")
                self.assertIn("ok   crate-a", proc.stdout)  # the run goes on
                self.assertIn("ok   crate-c", proc.stdout)
                self.assertIn("3 crate(s) checked, 1 failed", proc.stdout)
        with _OwnerApi(self.owned(*self.NAMES), users={"crate-b": (200, {"users": [_user(), _user("intruder")]}, {})}) as api:
            proc = self.online(api)
        self.assertIn("'intruder' is not an allowed owner user", proc.stdout)

    def test_on_13_an_owner_team_outside_the_allowlist_fails_even_beside_the_right_one(self) -> None:
        answers = self.owned(*self.NAMES)
        answers["crate-b"] = (200, {"teams": [_team(), _team("github:other:crates")]}, {})
        with _OwnerApi(answers) as api:
            proc = self.online(api)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
        self.assertIn("'github:other:crates' is not an allowed owner team", proc.stdout)
        self.assertIn("3 crate(s) checked, 1 failed", proc.stdout)
        # Another team of the allowed org is still not on the list.
        answers["crate-b"] = (200, {"teams": [_team(), _team("github:slash-builder:release")]}, {})
        with _OwnerApi(answers) as api:
            proc = self.online(api)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)

    def test_on_14_an_owner_of_the_wrong_kind_fails(self) -> None:
        # The allowed user's login listed as a team, the team's login listed as a user, and a login of the right name with
        # the other kind: none of them is the allowlisted (kind, login) pair.
        cases = {
            "the allowed user as a team": ({"teams": [_team(), _team(USER)]}, None),
            "the allowed user as a team of kind user": ({"teams": [_team(), _team(USER, kind="user")]}, None),
            "the team as a user": (None, {"users": [_user(), _user(TEAM)]}),
            "the allowed user with kind team": (None, {"users": [_user(kind="team")]}),
            "the allowed user with no kind": (None, {"users": [{"login": USER}]}),
        }
        for label, (teams, users) in cases.items():
            with self.subTest(label):
                answers = self.owned(*self.NAMES)
                if teams is not None:
                    answers["crate-b"] = (200, teams, {})
                with _OwnerApi(answers, users={"crate-b": (200, users, {})} if users is not None else None) as api:
                    proc = self.online(api)
                self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
                self.assertRegex(proc.stdout, r"FAIL crate-b: .*(has kind|not an allowed owner)")
                self.assertIn("3 crate(s) checked, 1 failed", proc.stdout)

    def test_on_15_the_allowlisted_pair_passes_and_the_allowlist_comes_from_the_file(self) -> None:
        with _OwnerApi(self.owned(*self.NAMES), users={n: (200, {"users": [_user()]}, {}) for n in self.NAMES}) as api:
            proc = self.online(api)
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)
        self.assertIn(f"ok   crate-a: owned by {TEAM}", proc.stdout)
        # A crate with no user owner at all is fine as long as the team is there.
        with _OwnerApi(self.owned(*self.NAMES), users={n: (200, {"users": []}, {}) for n in self.NAMES}) as api:
            proc = self.online(api)
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)
        # Widen the allowlist in the file and the same answers pass; narrow it and they fail.
        users = {"crate-b": (200, {"users": [_user(), _user("second-owner")]}, {})}
        (self.policy / "first_party.toml").write_text(first_party_toml(self.NAMES, users=(USER, "second-owner")))
        with _OwnerApi(self.owned(*self.NAMES), users=users) as api:
            proc = self.online(api)
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)
        (self.policy / "first_party.toml").write_text(first_party_toml(self.NAMES, users=()))
        with _OwnerApi(self.owned(*self.NAMES)) as api:
            proc = self.online(api)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.count("FAIL "), 3)

    def test_on_16_a_bad_owner_user_answer_fails_closed(self) -> None:
        bad = {
            "not json": (200, b"<html>", {}),
            "a list": (200, [], {}),
            "no users": (200, {"teams": []}, {}),
            "users is not a list": (200, {"users": "x"}, {}),
            "a user that is not a table": (200, {"users": ["x"]}, {}),
            "a server error": (500, {"users": [_user()]}, {}),
            "not published": (404, b"{}", {}),
            "forbidden": (403, {"users": [_user()]}, {}),
            "a redirect to a good answer": (302, b"", {"Location": "{base}/crates/crate-a/owner_user"}),
            "too large but valid": (200, b" " * 1_000_100 + json.dumps({"users": [_user()]}).encode(), {}),
        }
        for label, answer in bad.items():
            with self.subTest(label):
                with _OwnerApi(self.owned(*self.NAMES), users={"crate-b": answer}) as api:
                    proc = self.online(api)
                self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
                self.assertIn("FAIL crate-b", proc.stdout)
                self.assertIn("ok   crate-c", proc.stdout)
                self.assertNotIn("Traceback", proc.stderr)

    def test_on_18_an_answer_that_is_not_http_is_a_failure_for_that_crate_only(self) -> None:
        not_http = (b"this is not an HTTP status line\r\n\r\n")
        bad_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n"  # IncompleteRead, raised from resp.read()
        for label, raw in (("garbage", not_http), ("a broken chunked body", bad_chunk), ("nothing", b"")):
            for which in ("owner_team", "owner_user"):
                with self.subTest(label, which=which):
                    answers, users = self.owned(*self.NAMES), {}
                    (answers if which == "owner_team" else users)["crate-b"] = ("raw", raw, {})
                    with _OwnerApi(answers, users=users) as api:
                        proc = self.online(api)
                    self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
                    self.assertNotIn("Traceback", proc.stderr)
                    self.assertRegex(proc.stdout, r"FAIL crate-b: (malformed HTTP answer \(\w+\)|unreachable \(\w+\))")
                    self.assertIn("ok   crate-a", proc.stdout)  # the crates after it are still checked
                    self.assertIn("ok   crate-c", proc.stdout)
                    self.assertIn("3 crate(s) checked, 1 failed", proc.stdout)
        with _OwnerApi({**self.owned(*self.NAMES), "crate-b": ("raw", not_http, {})}) as api:
            proc = self.online(api)
        self.assertIn("FAIL crate-b: malformed HTTP answer (BadStatusLine)", proc.stdout)
        # It is retried like any other failing answer: garbage once, then a good answer, passes with one retry.
        answers = self.owned(*self.NAMES)
        answers["crate-b"] = [("raw", not_http, {}), (200, {"teams": [_team()]}, {})]
        with _OwnerApi(answers) as api:
            proc = self.online(api, "--retries", "1")
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)

    def test_on_17_each_crate_costs_two_requests_at_least_a_delay_apart(self) -> None:
        stamps: list[float] = []

        with _OwnerApi(self.owned(*self.NAMES)) as api:
            handler = api.server.RequestHandlerClass
            original = handler.do_GET

            def do_get(h) -> None:
                stamps.append(time.monotonic())
                original(h)

            handler.do_GET = do_get
            started = time.monotonic()
            proc = self.run_cmd("--online", "--api-base", api.base, "--delay", "0.3", "--retries", "0", "--timeout", "5")
            elapsed = time.monotonic() - started
        self.assertEqual(proc.returncode, deps_check.EXIT_OK, proc.stdout + proc.stderr)
        self.assertEqual(len(stamps), 2 * len(self.NAMES))
        gaps = [b - a for a, b in zip(stamps, stamps[1:])]
        self.assertGreaterEqual(min(gaps), 0.25, gaps)  # 0.3 s apart, with a little scheduling slack
        self.assertGreaterEqual(elapsed, 0.3 * (2 * len(self.NAMES) - 1) - 0.05)


class FirstPartyCommitted(unittest.TestCase):
    """The committed list: a reviewed, explicit set of names and nothing derived."""

    EXPECTED = {
        "slashbuilder-app-context-kit", "slashbuilder-apps-catalog", "slashbuilder-appserver-proto", "slashbuilder-errand-kit", "slashbuilder-identity-kit",
        "slashbuilder-message-kit", "slashbuilder-presenter-cbor", "slashbuilder-presenter-consent",
        "slashbuilder-presenter-core", "slashbuilder-presenter-lan", "slashbuilder-presenter-names",
        "slashbuilder-presenter-spec", "slashbuilder-presenter-trust", "slashbuilder-service-kit", "slashbuilder-spec-kit",
        "slashbuilder-storage-kit", "slashbuilder-substrate-kit",
    }

    def test_the_committed_list_is_exactly_the_reviewed_names(self) -> None:
        policy = deps_check.load_policy(REPO_ROOT / "policy")
        self.assertEqual(set(policy.first_party_crates), self.EXPECTED)
        self.assertTrue(all(c.owner_team == "github:slash-builder:crates" for c in policy.first_party_crates.values()))
        self.assertEqual(deps_check.FIRST_PARTY_OWNER_TEAM, "github:slash-builder:crates")
        self.assertTrue(all(not any(ch in n for ch in "*?[]") for n in policy.first_party_crates))

    def test_the_committed_list_names_public_repositories_or_says_private(self) -> None:
        public = {
            "slash-builder/app-context-kit", "slash-builder/errand-kit", "slash-builder/identity-kit", "slash-builder/message-kit", "slash-builder/service-kit",
            "slash-builder/spec-kit", "slash-builder/storage-kit", "slash-builder/substrate-kit",
        }
        policy = deps_check.load_policy(REPO_ROOT / "policy")
        self.assertEqual({c.repo for c in policy.first_party_crates.values()}, public | {"private"})

    def test_the_look_alikes_of_the_committed_list_are_not_on_it(self) -> None:
        policy = deps_check.load_policy(REPO_ROOT / "policy")
        for name in ("slashbuilder-evil", "slashbuilder-presenter", "slashbuilder-presenter-core-x", "slashbuilder_presenter_core",
                     "slashbuilder-", "slashbuilder", "Slashbuilder-presenter-core", "slashbuilder-storage-kit-sys"):
            self.assertFalse(
                deps_check.published_first_party(
                    policy, name, None, [deps_check.LockPkg(name, "1.0.0", "sparse+https://index.crates.io/", "c" * 64)]
                ),
                name,
            )
        self.assertTrue(
            deps_check.published_first_party(
                policy, "slashbuilder-presenter-core", None,
                [deps_check.LockPkg("slashbuilder-presenter-core", "0.1.0", "sparse+https://index.crates.io/", "c" * 64)],
            )
        )


class CommittedZstdSysRuling(unittest.TestCase):
    """The committed T2 exception for `zstd-sys` (DJ, delegated, 2026-12-21: Zstd packfiles are the format): one entry, dated,
    scoped to storage-kit's default-feature artifact and nothing else, and out of reach of an overlay."""

    RULED = __import__("datetime").date(2026, 12, 21)
    RULED_BY = "DJ (delegated), 2026-12-21: dated T2 exception for zstd-sys: Zstd packfiles are the format"
    # A ruling for the next minor of storage-kit, not an open-ended one: it must end within this many days of being ruled.
    MAX_DAYS = 120

    def setUp(self) -> None:
        self.policy = deps_check.load_policy(REPO_ROOT / "policy")
        self.entries = [x for x in self.policy.exceptions if x.name == "zstd-sys"]

    def test_zs_01_there_is_exactly_one_dated_exception_for_it(self) -> None:
        self.assertEqual(len(self.entries), 1)
        x = self.entries[0]
        self.assertEqual(x.ruled_by, self.RULED_BY)
        self.assertIn("Zstd packfiles are the format", x.reason)
        self.assertRegex(x.version, r"^\d+\.\d+\.\d+\+zstd\.\d+\.\d+\.\d+$")
        self.assertRegex(x.checksum, r"^[0-9a-f]{64}$")
        # Dated: it ends, after the ruling and soon after it. (An expired entry fails the check of its root; this test
        # does not depend on today's date, so it keeps passing and the root's check is what fails when nobody reviews it.)
        self.assertGreater(x.expires, self.RULED)
        self.assertLessEqual((x.expires - self.RULED).days, self.MAX_DAYS)

    def test_zs_02_it_covers_storage_kit_and_its_default_feature_artifact_only(self) -> None:
        x = self.entries[0]
        self.assertEqual(x.root, "storage-kit")
        self.assertEqual(x.artifacts, ["storage-kit"])
        self.assertNotIn("storage-kit-core", x.artifacts)  # `--no-default-features`: the d1 module alone, which has no engine
        self.assertEqual(x.scopes, ["runtime"])
        by_id = {a.id: a for a in self.policy.artifacts}
        # The two artifacts are what they are named for: the default build (engine included) and the d1-only build.
        self.assertFalse(by_id["storage-kit"].no_default_features)
        self.assertTrue(by_id["storage-kit-core"].no_default_features)
        self.assertEqual(by_id["storage-kit-core"].features, [])
        # No other root has it.
        self.assertEqual({e.root for e in self.policy.exceptions if e.name == "zstd-sys"}, {"storage-kit"})

    def test_zs_03_it_enters_only_through_the_exception(self) -> None:
        x = self.entries[0]
        # Not on the Foundation list, so no root has it without a dated entry.
        self.assertFalse([e for e in self.policy.foundation.values() if e.name == "zstd-sys"])
        # Ruled as native code at exactly this version, and no longer on the deny list that nothing may override.
        self.assertEqual([r.versions for r in self.policy.native_allow if r.name == "zstd-sys"], [[x.version]])
        self.assertFalse([r for r in self.policy.native_deny if r.name == "zstd-sys"])
        self.assertTrue(x.build_script)

    def test_zs_04_an_overlay_cannot_extend_or_add_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("exceptions.toml", "native.toml", "foundation.toml"):
                deps = Path(tmp) / name.replace(".", "-") / "deps"
                deps.mkdir(parents=True)
                (deps / name).write_text(
                    'schema = 1\n[[exception]]\nname = "zstd-sys"\nversion = "2.2.0+zstd.1.6.0"\n'
                    f'checksum = "{"0" * 64}"\nroot = "storage-kit"\nartifacts = ["storage-kit", "storage-kit-core"]\n'
                    'scopes = ["runtime"]\nreason = "longer"\nruled_by = "an overlay"\nexpires = 2099-01-01\n'
                )
                with self.assertRaises(deps_check.PolicyError) as ctx:
                    deps_check.load_policy(REPO_ROOT / "policy", [deps])
                self.assertIn(f"carries {name}", str(ctx.exception))
        # The registry itself is untouched by those attempts.
        again = [x for x in deps_check.load_policy(REPO_ROOT / "policy").exceptions if x.name == "zstd-sys"]
        self.assertEqual(again[0].expires, self.entries[0].expires)

    def test_zs_05_the_generated_deny_file_allows_it_by_exact_version_and_does_not_ban_it(self) -> None:
        deny = (REPO_ROOT / "deny" / "deny.toml").read_text()
        x = self.entries[0]
        self.assertIn(f'{{ crate = "zstd-sys@{x.version}", reason = "T2 exception, expires {x.expires.isoformat()}" }}', deny)
        self.assertNotIn('{ crate = "zstd-sys", reason', deny)


class CommittedNativeRulings(unittest.TestCase):
    """The native rulings of 2026-12-24 (DJ: allow `blake3` and `crc-fast`, version-pinned) and the rule that none is open-ended."""

    RULED = "DJ, 2026-12-24: allow, version-pinned: "
    PINNED = {"blake3": "1.8.7", "crc-fast": "1.9.0"}

    def setUp(self) -> None:
        self.policy = deps_check.load_policy(REPO_ROOT / "policy")

    def test_nr_01_each_is_allowed_at_exactly_one_version_with_a_reason(self) -> None:
        for name, version in self.PINNED.items():
            rules = [r for r in self.policy.native_allow if r.name == name]
            self.assertEqual(len(rules), 1, name)
            self.assertEqual(rules[0].versions, [version], name)
            self.assertTrue(rules[0].reason.startswith(self.RULED), name)
            self.assertGreater(len(rules[0].reason), len(self.RULED) + 120, name)  # it says what the crate is for and why it is native
            self.assertFalse([r for r in self.policy.native_deny if r.name == name], name)
            self.assertIn((name, version), self.policy.foundation, f"{name} {version} is on the Foundation list")

    def test_nr_02_the_reasons_say_what_each_crate_is_for(self) -> None:
        by = {r.name: r.reason for r in self.policy.native_allow}
        self.assertIn("studio hash", by["blake3"])
        self.assertIn("cc", by["blake3"])
        self.assertIn("aws-smithy-checksums", by["crc-fast"])
        self.assertIn("build = false", by["crc-fast"])

    def test_nr_03_no_committed_native_allow_is_unpinned_or_a_pattern(self) -> None:
        for r in self.policy.native_allow:
            self.assertTrue(r.versions, f"{r.name} is allowed at any version")
            self.assertFalse(any(c in r.name for c in "*?["), f"{r.name} is a pattern")
            self.assertTrue(all(re.fullmatch(r"\d+\.\d+\.\d+(\+[0-9A-Za-z.\-]+)?", v) for v in r.versions), r.name)


class CommittedSkipEntries(unittest.TestCase):
    """The dated skips of 2026-12-24 for the message-kit and errand-kit roots: transitive duplicates only, each with a real reason
    and a date inside the registry's habit (2027-03-31, or 2027-06-30 for syn and getrandom under R25)."""

    D = __import__("datetime").date
    MESSAGE_KIT = {("syn", "2.0.119"): D(2027, 6, 30)}
    ERRAND_KIT = {
        ("syn", "2.0.119"): D(2027, 6, 30),
        ("getrandom", "0.3.4"): D(2027, 6, 30),
        ("indexmap", "1.9.3"): D(2027, 3, 31),
        ("hashbrown", "0.12.3"): D(2027, 3, 31),
    }

    def setUp(self) -> None:
        self.policy = deps_check.load_policy(REPO_ROOT / "policy")

    def _for(self, root: str) -> dict[tuple[str, str], "object"]:
        return {(s.name, s.version): s.expires for s in self.policy.skips if s.root == root}

    def test_sk_01_each_root_carries_exactly_its_reviewed_entries(self) -> None:
        self.assertEqual(self._for("message-kit"), self.MESSAGE_KIT)
        self.assertEqual(self._for("errand-kit"), self.ERRAND_KIT)

    def test_sk_02_every_committed_skip_names_a_public_root_a_pinned_version_and_a_real_reason(self) -> None:
        public = set(self.policy.roots)
        for s in self.policy.skips:
            self.assertIn(s.root, public, s)
            self.assertFalse(s.overlay, s)
            self.assertTrue(re.fullmatch(r"\d+\.\d+\.\d+", s.version), s)  # one exact version, never a range
            self.assertNotIn("TODO", s.reason.upper(), s)
            if s.root in ("message-kit", "errand-kit"):
                self.assertGreater(len(s.reason), 60, s)  # it says which crate pulls the old version in

    def test_sk_03_the_dates_follow_the_registry_habit(self) -> None:
        # R25 exempts syn and getrandom until 2027-06-30; every other public skip ends on 2027-03-31 and nothing runs past 2027-06-30.
        for s in self.policy.skips:
            self.assertLessEqual(s.expires, self.D(2027, 6, 30), s)
            if s.name in ("syn", "getrandom"):
                self.assertEqual(s.expires, self.D(2027, 6, 30), s)
                self.assertTrue(s.reason.startswith("R25: "), s)
            else:
                self.assertEqual(s.expires, self.D(2027, 3, 31), s)

    def test_sk_04_no_entry_is_repeated(self) -> None:
        keys = [(s.root, s.name, s.version) for s in self.policy.skips]
        self.assertEqual(len(keys), len(set(keys)))


class CommittedFoundationAdmissions(unittest.TestCase):
    """The Foundation admissions of 2026-12-24 (the maintainers' dependency-approval decision of that date): exactly these entries, each
    keyed by name, exact version and the checksum crates.io publishes, each a `baseline v0` entry that names the lock it comes from.
    Rows are (name, version, checksum[, build_script])."""

    ADMITTED = {
        "STORAGE_KIT": (
            ("aws-credential-types", "1.4.0", "60b269bb580b71471e58925320df40a5d1ab49d2f07ba4dd48ba003c0843de1e"),
            ("aws-runtime", "1.12.0", "730a879a9973a41ab3800ac7a163740dd8be0d67b4406e063b33b166a3a2d203"),
            ("aws-sdk-s3", "1.144.0", "30dc8bf6baaf7d46336a0ca2c69f223d9b90d7a801fb3e28f7ea17b00dc6b1de"),
            ("aws-sigv4", "1.7.2", "61efaa25dde309361451c100d785fc8c5b432db28438f445f4ebc895c879ea1d"),
            ("aws-smithy-checksums", "0.65.3", "5e018c483bf38740fba130de94d255f0160a495351bd650c0ae6f1b6b294dbaa"),
            ("aws-smithy-eventstream", "0.61.7", "aa6296bd2250ea1896fed7c5a2807a241d2c8880d2ed616c184af90c0618d25c"),
            ("aws-smithy-http", "0.64.4", "eb4d561afc9a2adcbf92fdfe5c823f0acc9aa5f7e0c70deeb4dd1fa65588cfc9"),
            ("aws-smithy-json", "0.63.1", "3385d469edbe8b60cc72002784652b5efca39178192aa9cc4b44c9875c6bdc18"),
            ("aws-smithy-observability", "0.3.2", "554e7b7e1181c8d8042ffde98dd316ca6a49a53abdd5c3e6b14ae528fecfa90f"),
            ("aws-smithy-runtime", "1.17.2", "b33b3f1538b755fbba5df590e4c5ac1e06b8217cb50bc7d8e887a0ff3464c864"),
            ("aws-smithy-runtime-api", "1.23.1", "224f2e3029773af6118a427bb8a560a7ffce7f8aa6cf20f839f79b899a193bcb"),
            ("aws-smithy-schema", "0.2.1", "e8f395d93304280b64b7632fea798d177e74897fe7f063416ce627cd6fa24829"),
            ("aws-smithy-schema", "1.4.0", "eeacc8b7928a6348cfc65e3897cc9e292722a8527292dc48370f5d64982a3bde"),
            ("aws-smithy-types", "1.10.1", "e52212b541faf7ffe306b121fa33c34e4f5043cb61ce9e185d0af5a7c7bf3505"),
            ("aws-smithy-xml", "0.62.1", "0b932c8d6dc127fc980eecd78f8694ae9b9551b69a93a7def2a199c1c0033daf"),
            ("aws-types", "1.8.0", "2dfcdb13a8067e5df12559411770b3bda63b202525cd265bdcf5d13ede2ce0a4", True),
            ("md-5", "0.11.0", "69b6441f590336821bb897fb28fc622898ccceb1d6cea3fde5ea86b090c4de98"),
            ("lru", "0.18.5", "ef9ac18847474e638e3702b76c65d4eb93428471a74778ef0f1be711717f89b5"),
        ),
        "UNICODE": (
            ("unicode-properties", "0.1.5", "993ad287eb20e8ba755312801cfe1413e0f25d604075863acaddca10b04c1833"),
            ("unicode-script", "0.5.9", "aa04c955db05429d464c74d495c1ee677e1866e783a4c3747f9c0cef7756cabf"),
            ("unicode-security", "0.1.3", "4a23f3d0a5f302dbfdc8c5303c943c325e67cb478611bf1f44fb4c1520c64eb7"),
        ),
        "SPEC_KIT": (
            ("pulldown-cmark", "0.13.6", "3db2be46835f013dd3f4fa7f5f7402c537787b54ebb6fe2b94bbdd7e2669bb7b", True),
            ("pulldown-cmark-escape", "0.11.0", "007d8adb5ddab6f8e3f491ac63566a7d5002cc7ed73901f72057943fa71ae1ae"),
        ),
    }
    SCOPES = {"STORAGE_KIT": ["runtime"], "UNICODE": ["runtime"], "SPEC_KIT": ["dev"]}
    COUNTS = {"STORAGE_KIT": 18, "UNICODE": 3, "SPEC_KIT": 2}

    # Held back on purpose, each guarded by NAME (any version), not by one version, so a wrong version cannot slip in:
    #  - the wasmtime closure and bollard-stubs need their own review. HELD_BACK_FAMILIES matches those names; HELD_BACK_PRESENT is what was
    #    already on the list before this change (bollard and bollard-stubs from the baseline seed), which stays and nothing is added to.
    #  - the `cel` family is deferred to the consumer's migration PR (see the pull request): cel, chrono-tz (RUSTSEC-2026-0555, unmaintained,
    #    no fix: being listed IS the allow, so it is not listed before a ruling is written into its reason) and the crates that only the
    #    optional `chrono` feature of cel brings (phf, phf_shared, siphasher). antlr4rust, bit-set and bit-vec keep only their old versions.
    HELD_BACK_FAMILIES = re.compile(
        r"wasmtime.*|cranelift.*|pulley.*|wiggle.*|wit-.*|wast|wasm-encoder|wasmparser|wasm-metadata|wasm-compose|bollard.*|slashbuilder-fabric-kit"
    )
    HELD_BACK_PRESENT = {
        ("bollard", "0.17.1"), ("bollard", "0.21.1"),
        ("bollard-stubs", "1.45.0-rc.26.0.1"), ("bollard-stubs", "1.53.1-rc.29.3.1"),
    }
    DEFERRED_CEL = {
        "cel": set(), "chrono-tz": set(), "phf": set(), "phf_shared": set(), "siphasher": set(),
        "antlr4rust": {"0.3.0-rc2"}, "bit-set": {"0.8.0"}, "bit-vec": {"0.8.0"},
    }

    def setUp(self) -> None:
        self.policy = deps_check.load_policy(REPO_ROOT / "policy")

    def _rows(self):
        for group, rows in self.ADMITTED.items():
            for row in rows:
                yield group, row

    def test_fa_01_each_admitted_entry_is_on_the_list_with_its_published_checksum(self) -> None:
        for group, row in self._rows():
            name, version, checksum = row[:3]
            entry = self.policy.foundation.get((name, version))
            self.assertIsNotNone(entry, f"{name} {version} is not on the Foundation list")
            self.assertEqual(entry.checksum, checksum, f"{name} {version}")
            self.assertEqual(entry.scopes, self.SCOPES[group], f"{name} {version}")
            self.assertEqual(entry.build_script, len(row) == 4, f"{name} {version}")

    def test_fa_02_each_group_is_exactly_its_reviewed_size_and_nothing_repeats(self) -> None:
        keys = [row[:2] for _, row in self._rows()]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual({group: len(rows) for group, rows in self.ADMITTED.items()}, self.COUNTS)

    def test_fa_03_every_entry_is_a_baseline_v0_entry_naming_its_source_and_owned_by_security_engineer(self) -> None:
        for _, row in self._rows():
            entry = self.policy.foundation[row[:2]]
            self.assertTrue(entry.reason.startswith("baseline v0 ("), entry.reason)
            self.assertGreater(len(entry.reason), 30, entry.reason)
            self.assertEqual(entry.owner, "security-engineer")
            self.assertTrue(re.fullmatch(r"[0-9a-f]{64}", entry.checksum), entry.name)

    def test_fa_04_the_dropped_lru_stays_dropped_and_no_held_back_crate_is_admitted_at_any_version(self) -> None:
        self.assertNotIn(("lru", "0.16.4"), self.policy.foundation)  # RUSTSEC-2026-0253: the bump to 0.18.5 is the fix
        held = {key for key in self.policy.foundation if self.HELD_BACK_FAMILIES.fullmatch(key[0])}
        self.assertEqual(held, self.HELD_BACK_PRESENT, "an entry of a held-back family was added (or removed): it needs its own review")

    def test_fa_07_the_cel_family_is_not_listed_ahead_of_its_consumer(self) -> None:
        for name, allowed in self.DEFERRED_CEL.items():
            versions = {v for (n, v) in self.policy.foundation if n == name}
            self.assertEqual(versions, allowed, f"{name} is deferred: it comes with the migration that locks it")

    def test_fa_08_the_held_back_matcher_catches_wrong_versions_and_siblings(self) -> None:
        # The guard is by name: these would all slip past a check of exact (name, version) pairs.
        for name in ("wasmtime", "wasmtime-internal-fiber", "cranelift-codegen", "cranelift-bforest", "pulley-interpreter", "wiggle", "wit-component",
                     "wit-parser", "wast", "wasm-encoder", "wasmparser", "bollard", "bollard-stubs", "slashbuilder-fabric-kit"):
            self.assertTrue(self.HELD_BACK_FAMILIES.fullmatch(name), name)
        for name in ("wasm-bindgen", "tokio", "witty", "wastes", "cwasmtime"):
            self.assertIsNone(self.HELD_BACK_FAMILIES.fullmatch(name), name)

    def test_fa_05_the_generated_cargo_deny_file_allows_each_admitted_version(self) -> None:
        deny = (REPO_ROOT / "deny" / "deny.toml").read_text()
        for _, row in self._rows():
            self.assertIn(f'{{ crate = "{row[0]}@{row[1]}", reason = "T1 Foundation" }}', deny)

    def test_fa_06_arc_swap_is_listed_for_runtime_as_well_as_dev_and_nothing_else_about_it_moved(self) -> None:
        entry = self.policy.foundation[("arc-swap", "1.9.5")]
        self.assertEqual(entry.scopes, ["dev", "runtime"])
        self.assertEqual(entry.checksum, "84a22b5d51209f6de83d37a0b33d320acb8da88823e42a94c075140708f032a5")
        self.assertFalse(entry.build_script)


if __name__ == "__main__":
    unittest.main()
