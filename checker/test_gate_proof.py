# SPDX-License-Identifier: Apache-2.0
"""Gate-proof suite for deps_check.py (0.3 row 24).

Every test builds a synthetic, hermetic fixture: a Cargo workspace whose crates.io dependencies resolve from a
vendored directory source created on the fly, an isolated CARGO_HOME, and its own policy files. Nothing touches the
network or any sibling repository. The unmutated control must pass --mode strict; each injected case must fail closed
with the expected finding code.

Run: python3 -m unittest discover -s checker -p 'test_*.py' -v   (needs only python3 >= 3.11 and cargo)
"""
from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import http.server
import io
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
import unittest.mock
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


def _new_tree(text: str) -> str:
    """A `cargo tree` text written as `NAME vVER ...|` per line (the shorthand used by the older cases) in the format the checker
    asks cargo for, `<features>|<package>|`: the empty feature list and a `|` are put in front of each package, after the branch."""
    out = []
    for line in text.split("\n"):
        m = re.match(r"^((?:│   |    )*(?:├── |└── ))?([A-Za-z0-9_-]+ v.*)$", line)
        out.append(f"{m.group(1) or ''}|{m.group(2)}" if m else line)
    return "\n".join(out)


def pkgsum(name: str, version: str) -> str:
    return hashlib.sha256(f"fixture:{name}-{version}".encode()).hexdigest()


# name, version -> spec. deps / build_deps: name -> version requirement.
VENDORED = {
    ("alpha", "1.0.0"): {"deps": {"gamma": "1"}},
    ("gamma", "1.0.0"): {},
    ("gamma", "2.0.0"): {},
    ("gamma", "3.0.0"): {},
    ("delta", "1.0.0"): {"deps": {"gamma": "2"}},
    ("epsilon", "1.0.0"): {"deps": {"gamma": "3"}},
    ("fpgamma", "1.0.0"): {"deps": {"gamma": "1"}},
    ("fpindirect", "1.0.0"): {"deps": {"alpha": "1"}},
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


    # Native code that shows only in the files it ships (a prebuilt archive), and a crate whose C build is for Windows only.
    ("prebuilt", "1.0.0"): {"files": {"lib/prebuilt.a": "!<arch>\n"}},
    ("winnative", "1.0.0"): {
        "build_rs": True,
        "extra_toml": "[target.'cfg(windows)'.build-dependencies]\ncc = \"1\"\n",
    },
    ("sighook", "0.3.18"): {
        "build_rs": True,
        "extra_toml": '[features]\ndefault = ["channel"]\nchannel = []\nextended-siginfo-raw = ["dep:cc"]\n[build-dependencies]\ncc = { version = "1.0.0", optional = true }\n',
    },
}


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip(), encoding="utf-8")


def make_vendor(vendor: Path, specs: dict | None = None) -> None:
    for (name, ver), spec in (VENDORED if specs is None else specs).items():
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
        for rel, text in spec.get("files", {}).items():
            write(d / rel, text)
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


# DJ-1: every name the direct-duplicate escape must refuse (crypto, TLS and secret-handling families), in the spellings a
# policy file may use: the exact names of DIRECT_SKIP_DENYLIST (also with `_` for `-` and in upper case) and the members
# of the `aws-lc-*`, `openssl-*`, `rand-*` and `rustls-*` prefix families.
DJ1_DENIED_NAMES = (
    "aead", "aes", "aes-gcm", "aes_gcm", "aes-gcm-siv", "argon2", "bcrypt", "blake2", "blake3", "chacha20",
    "chacha20poly1305", "cipher", "constant-time-eq", "constant_time_eq", "crypto-bigint", "crypto-box", "crypto_box",
    "crypto-common", "curve25519-dalek", "curve25519_dalek", "curve25519-dalek-derive", "der", "digest",
    "ecdsa", "ed25519", "ed25519-dalek", "ed25519-zebra", "elliptic-curve", "getrandom", "hkdf", "hmac",
    "hpke", "hyper-rustls", "hyper-tls", "k256", "md-5", "md5", "native-tls", "openssl", "p256", "p384", "p521",
    "pbkdf2", "pem", "pkcs8", "poly1305", "rand", "rcgen", "ring", "ripemd", "rsa", "rustls", "salsa20", "schannel",
    "scrypt", "security-framework", "security-framework-sys", "security_framework", "sha-1", "sha1", "sha1-smol",
    "sha1_smol", "sha2", "sha3", "signature", "spki", "subtle", "tokio-native-tls", "tokio_native_tls", "tokio-rustls",
    "tokio_rustls", "universal-hash", "untrusted", "webpki", "webpki-roots", "webpki_roots", "x25519-dalek",
    "xsalsa20poly1305", "zeroize", "SHA2", "Ring", "WebPKI", "Md5",
    # the prefix families
    "openssl-sys", "openssl-src", "openssl-probe", "openssl-macros", "openssl_sys", "OpenSSL-Src",
    "aws-lc-rs", "aws-lc-sys", "aws-lc-fips-sys", "aws_lc_rs", "AWS-LC-SYS",
    "rand_core", "rand_chacha", "rand_os", "rand_pcg", "rand-core", "rand_xorshift",
    "rustls-webpki", "rustls_pki_types", "rustls-pemfile", "rustls-native-certs",
)
# Names that sit next to the denylist and must NOT be refused by it: the prefixes are anchored and end with a dash.
DJ1_NOT_DENIED_NAMES = (
    "thiserror", "thiserror-impl", "serde", "randomx", "rando", "rand2", "randr", "rustlsx", "rustls2", "openssl2",
    "openssls", "openssl3-x", "aws-lc", "awslc", "aws-lcrs", "aws_lc", "my-openssl-x", "xrand-core", "xaws-lc-rs",
    "derive", "pemfile", "md5x", "ringbuf", "string", "webpkix", "untrusted2", "secure", "hmac2x",
)


class Fixture:
    extra_args: list[str] = []
    detect_build_dependencies = ["cc", "cmake", "bindgen"]
    detect_source_extensions = [".c", ".S", ".a"]
    vendored = VENDORED  # the crates in the fixture's vendored registry; a subclass may add more
    # TEST-ONLY seam for the DJ-1 direct-duplicate escape. None (the default) runs the checker exactly as the command line
    # does, in a subprocess, with the one (root, crate) pair the checker hard-codes. A set runs main() in this process with
    # that set handed to load_policy, because the command line has no way to widen the pair and must never get one.
    allowed_direct_pairs: "frozenset[tuple[str, str]] | None" = None

    def __init__(self, base: Path):
        self.base = base
        self.vendor = base / "vendor"
        self.repo = base / "repo"
        self.policy = base / "policy"
        self.cargo_home = base / "cargo-home"
        self.cargo_home.mkdir()
        make_vendor(self.vendor, self.vendored)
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
            f"schema = 1\n\n[detect]\nbuild_dependencies = {json.dumps(self.detect_build_dependencies)}\n"
            f"source_extensions = {json.dumps(self.detect_source_extensions)}\n\n"
            + "\n\n".join(self.native_allow + self.native_deny)
            + "\n"
        )

    # -- run
    def run(self, *args: str) -> subprocess.CompletedProcess:
        if self.allowed_direct_pairs is not None:
            return self._run_in_process(*args)
        cmd = [sys.executable, str(CHECKER), "--policy-dir", str(self.policy), *args]
        return subprocess.run(cmd, cwd=self.base, env=self.env(), capture_output=True, text=True)

    def _run_in_process(self, *args: str) -> subprocess.CompletedProcess:
        real_load_policy = deps_check.load_policy
        pairs = self.allowed_direct_pairs
        argv = ["--policy-dir", str(self.policy), *args]
        out, err = io.StringIO(), io.StringIO()
        with unittest.mock.patch.object(
            deps_check, "load_policy", lambda *a, **k: real_load_policy(*a, allowed_direct_pairs=pairs, **k)
        ), unittest.mock.patch.dict(os.environ, self.env(), clear=True), contextlib.chdir(self.base), contextlib.redirect_stdout(
            out
        ), contextlib.redirect_stderr(err):
            try:
                rc = deps_check.main(argv)
            except SystemExit as exc:  # argparse
                rc = exc.code if isinstance(exc.code, int) else 2
        return subprocess.CompletedProcess(argv, rc, out.getvalue(), err.getvalue())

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
        # ... but a direct crate can never be skipped by an ordinary skip entry.
        self.add_dep("gamma", '"2"')
        self.fx.lock()
        self.assertFailsClosed("duplicate-direct", "gamma")

    def test_03b_direct_duplicate_escape_passes_only_when_all_four_guardrails_hold(self) -> None:
        import datetime as dt

        self.fx.allowed_direct_pairs = frozenset({("fixture", "gamma")})  # test-only seam; production allows inference-kit/thiserror only
        today = dt.date.fromisoformat(TODAY)
        self.add_dep("gamma", '"2"')  # app -> gamma 2 (direct); alpha -> gamma 1 (transitive registry-only)
        self.fx.budget = 4
        self.fx.write_policy()
        self.fx.lock()
        self.assertFailsClosed("duplicate-direct", "gamma")

        def direct_skip(expires: str, *, allow: bool | None = True, blocker: str | None = "alpha 1.0.0") -> str:
            lines = [
                "[[skip]]",
                'root = "fixture"',
                'name = "gamma"',
                'version = "1.0.0"',
                'reason = "DJ-1 fixture"',
                f"expires = {expires}",
            ]
            if allow is not None:
                lines.append(f"allow_direct_duplicate = {'true' if allow else 'false'}")
            if blocker is not None:
                lines.append(f'upstream_blocker = "{blocker}"')
            return "\n".join(lines)

        # allow_direct_duplicate missing or false still fails closed with duplicate-direct.
        for label, allow in (("missing", None), ("false", False)):
            with self.subTest(label):
                self.fx.skips = [direct_skip(NEAR, allow=allow, blocker=None)]
                self.fx.write_policy()
                self.assertFailsClosed("duplicate-direct", "gamma")

        # Happy path: all 4 guardrails hold (within 90 days, including exact 0-day and 90-day boundaries).
        for label, exp in (
            ("near", NEAR),
            ("today", today.isoformat()),
            ("90 days", (today + dt.timedelta(days=90)).isoformat()),
        ):
            with self.subTest(label):
                self.fx.skips = [direct_skip(exp)]
                self.fx.write_policy()
                rc, findings, out = self.fx.check("strict")
                self.assertEqual((rc, findings), (deps_check.EXIT_OK, []), out)

        # Over 90 days fails closed with both skip-too-long and duplicate-direct.
        for label, exp in (
            ("91 days", (today + dt.timedelta(days=91)).isoformat()),
            ("future", FUTURE),
        ):
            with self.subTest(label):
                self.fx.skips = [direct_skip(exp)]
                self.fx.write_policy()
                rc, findings, out = self.fx.check("strict")
                self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
                self.assertEqual(codes(findings), {"skip-too-long", "duplicate-direct"}, out)

        # Expired entry fails closed with both skip-expired and duplicate-direct.
        for label, exp in (
            ("yesterday", (today - dt.timedelta(days=1)).isoformat()),
            ("past", PAST),
        ):
            with self.subTest(label):
                self.fx.skips = [direct_skip(exp)]
                self.fx.write_policy()
                rc, findings, out = self.fx.check("strict")
                self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
                self.assertEqual(codes(findings), {"skip-expired", "duplicate-direct"}, out)

        # Unused allow_direct_duplicate entry (once duplicate disappears) fails closed with skip-unused.
        self.fx.app_deps.pop("alpha")
        self.fx.write_app()
        self.fx.skips = [direct_skip(NEAR)]
        self.fx.write_policy()
        self.fx.lock()
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"skip-unused"}, out)

    def test_03c_direct_duplicate_escape_refuses_when_direct_is_not_highest_version(self) -> None:
        self.fx.allowed_direct_pairs = frozenset({("fixture", "gamma")})  # test-only seam
        # Case A (2 versions): direct gamma 1, transitive delta -> gamma 2. Direct is lower -> refused.
        self.fx.app_deps.pop("alpha")
        self.fx.app_deps["gamma"] = '"1"'
        self.fx.app_deps["delta"] = '"1"'
        self.fx.write_app()
        self.fx.budget = 4
        self.fx.skips = [
            f'[[skip]]\nroot = "fixture"\nname = "gamma"\nversion = "2.0.0"\nreason = "try skip newer"\n'
            f'expires = {NEAR}\nallow_direct_duplicate = true\nupstream_blocker = "delta 1.0.0"'
        ]
        self.fx.write_policy()
        self.fx.lock()
        self.assertFailsClosed("duplicate-direct", "gamma")

        # Case B (3 versions): direct gamma 2, transitive alpha -> gamma 1 AND epsilon -> gamma 3.
        # Direct is strictly above 1.0.0, but NOT the highest version in the lock (3.0.0 > 2.0.0) -> refused.
        self.fx.foundation.extend([
            entry("gamma", "3.0.0", ["runtime"], features=[]),
            entry("epsilon", "1.0.0", ["runtime"], features=[]),
        ])
        self.fx.app_deps.pop("delta")
        self.fx.app_deps["alpha"] = '"1"'
        self.fx.app_deps["gamma"] = '"2"'
        self.fx.app_deps["epsilon"] = '"1"'
        self.fx.write_app()
        self.fx.budget = 6
        self.fx.skips = [
            f'[[skip]]\nroot = "fixture"\nname = "gamma"\nversion = "1.0.0"\nreason = "older"\n'
            f'expires = {NEAR}\nallow_direct_duplicate = true\nupstream_blocker = "alpha 1.0.0"',
            f'[[skip]]\nroot = "fixture"\nname = "gamma"\nversion = "3.0.0"\nreason = "newer"\n'
            f'expires = {NEAR}\nallow_direct_duplicate = true\nupstream_blocker = "epsilon 1.0.0"',
        ]
        self.fx.write_policy()
        self.fx.lock()
        self.assertFailsClosed("duplicate-direct", "gamma")

    def test_03d_direct_duplicate_escape_refuses_path_or_first_party_reach_of_older_version(self) -> None:
        self.fx.allowed_direct_pairs = frozenset({("fixture", "gamma")})  # test-only seam
        # Start from the passing DJ-1 state: app -> gamma 2 (direct), alpha -> gamma 1 (registry-only).
        self.add_dep("gamma", '"2"')
        self.fx.budget = 4
        self.fx.skips = [
            f'[[skip]]\nroot = "fixture"\nname = "gamma"\nversion = "1.0.0"\nreason = "DJ-1 fixture"\n'
            f'expires = {NEAR}\nallow_direct_duplicate = true\nupstream_blocker = "alpha 1.0.0"'
        ]
        self.fx.write_policy()
        self.fx.lock()
        self.assertEqual(self.fx.check("strict")[0], deps_check.EXIT_OK)

        # Indirect reach through a first-party crate (workspace -> fpindirect [first-party] -> alpha [third-party] -> gamma 1)
        # is allowed because the immediate parent pinning the older version is a third-party registry crate (`alpha`).
        self.fx.app_deps.pop("alpha")
        self.fx.app_deps["fpindirect"] = '"1"'
        self.fx.published = ["fpindirect"]
        self.fx.write_app()
        self.fx.write_policy()
        self.fx.lock()
        rc, findings, out = self.fx.check("strict")
        self.assertEqual((rc, findings), (deps_check.EXIT_OK, []), out)

        # Restore direct alpha, then test direct first-party reach of the older version.
        self.fx.app_deps.pop("fpindirect")
        self.fx.app_deps["alpha"] = '"1"'

        # Case A: a published first-party crate (first_party.toml) directly depends on gamma 1 -> refused.
        self.fx.published = ["fpgamma"]
        self.fx.app_dev["fpgamma"] = '"1"'
        self.fx.write_app()
        self.fx.write_policy()
        self.fx.lock()
        self.assertFailsClosed("duplicate-direct", "gamma")

        # Case B: remove first-party crate, add a workspace path member that depends on gamma 1 -> refused.
        self.fx.published = []
        self.fx.app_dev.pop("fpgamma")
        self.fx.write_app()
        write(
            self.fx.repo / "Cargo.toml",
            """
            [workspace]
            resolver = "2"
            members = ["crates/app", "crates/helper"]
            """,
        )
        write(
            self.fx.repo / "crates" / "helper" / "Cargo.toml",
            '[package]\nname = "helper"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\ngamma = "1"\n',
        )
        write(self.fx.repo / "crates" / "helper" / "src" / "lib.rs", "// helper\n")
        self.fx.first_party = [("app", "crates/app"), ("helper", "crates/helper")]
        self.fx.write_policy()
        self.fx.lock()
        self.assertFailsClosed("duplicate-direct", "gamma")

    def test_03e_direct_duplicate_escape_schema_and_crypto_denylist_are_policy_errors(self) -> None:
        # The seam names every pair these cases use, so the denylist and the schema checks are reached on their own.
        def expect_policy_error(skip_toml: str, needle: str) -> None:
            self.fx.skips = [skip_toml]
            self.fx.write_policy()
            proc = self.fx.run("check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture")
            self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
            self.assertIn(needle, proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

        self.fx.allowed_direct_pairs = frozenset({("fixture", "gamma")})  # test-only seam
        # Missing or whitespace-only upstream_blocker is a policy error.
        expect_policy_error(
            f'[[skip]]\nroot = "fixture"\nname = "gamma"\nversion = "1.0.0"\nreason = "r"\n'
            f'expires = {NEAR}\nallow_direct_duplicate = true',
            "requires a non-empty 'upstream_blocker'",
        )
        expect_policy_error(
            f'[[skip]]\nroot = "fixture"\nname = "gamma"\nversion = "1.0.0"\nreason = "r"\n'
            f'expires = {NEAR}\nallow_direct_duplicate = true\nupstream_blocker = "   "',
            "requires a non-empty 'upstream_blocker'",
        )
        # Non-boolean allow_direct_duplicate is never coerced.
        expect_policy_error(
            f'[[skip]]\nroot = "fixture"\nname = "gamma"\nversion = "1.0.0"\nreason = "r"\n'
            f'expires = {NEAR}\nallow_direct_duplicate = "true"\nupstream_blocker = "alpha 1.0.0"',
            "must be a boolean",
        )
        # Every crypto, TLS and secret-handling family crate is refused at policy load time.
        denied = DJ1_DENIED_NAMES
        self.fx.allowed_direct_pairs = frozenset({("fixture", "gamma"), *(("fixture", n) for n in denied)})  # test-only seam
        for name in denied:
            with self.subTest(name):
                expect_policy_error(
                    f'[[skip]]\nroot = "fixture"\nname = "{name}"\nversion = "0.1.0"\nreason = "r"\n'
                    f'expires = {NEAR}\nallow_direct_duplicate = true\nupstream_blocker = "up 1.0.0"',
                    "crypto/RNG denylist",
                )
        # A normal transitive skip (without allow_direct_duplicate = true) on getrandom still loads cleanly.
        self.fx.skips = [
            f'[[skip]]\nroot = "fixture"\nname = "getrandom"\nversion = "0.2.17"\nreason = "transitive"\nexpires = {FUTURE}'
        ]
        self.fx.write_policy()
        deps_check.load_policy(self.fx.policy)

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

    def test_ov_32b_an_overlay_skip_cannot_use_direct_duplicate_escape(self) -> None:
        skip = self.fx.deps / "skip.toml"
        cases = {
            "allow_direct_duplicate true with blocker": (
                self.SKIP_GAMMA + 'allow_direct_duplicate = true\nupstream_blocker = "alpha 1.0.0"\n'
            ),
            "allow_direct_duplicate false": self.SKIP_GAMMA + "allow_direct_duplicate = false\n",
            "upstream_blocker alone": self.SKIP_GAMMA + 'upstream_blocker = "alpha 1.0.0"\n',
        }
        for label, text in cases.items():
            with self.subTest(label):
                write(skip, text)
                self.assertPolicyError(self.run_check(), "never in an overlay")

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


# The native rulings of 2026-12-24 (DJ: allow, each pinned to exact versions), as the committed policy has them. Version lists are the
# whole truth: a version not here is not ruled. `blake3` 1.8.7 and `cc` 1.11.2 were ruled before this batch (`cc` at 0.2, `blake3` in
# #12 with `crc-fast`, which is proved in CommittedNativeRulings below and needs no fixture here). `cc` is here to prove that its one
# ruled version still passes and that 1.14.0, which is on the Foundation list, is deliberately not ruled.
NATIVE_RULED = {
    "blake3": ["1.8.7", "1.8.9"],
    "cc": ["1.11.2"],
    "esaxx-rs": ["0.1.10"],
    "fancy-regex": ["0.17.0", "0.19.2", "0.20.2"],
    "nix": ["0.32.0"],
    "rayon-core": ["1.13.0"],
}
# Versions that are not ruled and that a careless match could let through, for the checker-level proof. Each ruled version also gets
# its patch + 1, a pre-release of it and (patch != 0: a digit appended, a prefix match; patch == 0: the next minor).
NATIVE_EXTRA_REFUSED = {
    "blake3": ["1.8.8"],  # between the two ruled versions
    "cc": ["1.9.0", "1.13.0", "1.14.0", "1.15.0"],  # versions that locks have carried; the locks are held to 1.11.2 instead of ruling them
    "esaxx-rs": ["0.1.9"],
    "fancy-regex": ["0.18.0"],
    "nix": ["0.31.4"],
    "rayon-core": ["1.12.0"],
}
NATIVE_ALLOWED_FEATURES = ["cc", "cpp", "default", "fs", "kmod", "probe-cc"]  # the Foundation list is made to allow even the forbidden ones


def native_neighbours(version: str) -> list[str]:
    major, minor, patch = (int(x) for x in version.split("."))
    return [f"{major}.{minor}.{patch + 1}", f"{version}-rc1", f"{major}.{minor}.{patch}0" if patch else f"{major}.{minor + 1}.0"]


def _native_refused(name: str) -> list[str]:
    out = list(NATIVE_EXTRA_REFUSED[name])
    for v in NATIVE_RULED[name]:
        out += [n for n in native_neighbours(v) if n not in NATIVE_RULED[name] and n not in out]
    return out


def _native_spec(name: str) -> dict:
    """A vendored stand-in for one ruled crate: it ships a C file (so the source scan finds it native) and has the features and
    the build script that matter to its ruling. Nothing here is compiled."""
    shipped = {
        "esaxx-rs": "src/esaxx.cpp",
        "fancy-regex": "tests/oniguruma/test_utf8.c",
        "nix": "test/test_kmod/hello_mod/hello.c",
    }.get(name, "tests/probe.c")
    spec: dict = {"files": {shipped: "/* shipped in the package and never compiled */\n"}}
    if name == "esaxx-rs":
        spec["files"]["src/esa.hxx"] = "/* a header: not an extension the source scan reads */\n"
    probe = '[build-dependencies]\ncc = { version = "=1.0.0", optional = true }\n'
    if name == "esaxx-rs":
        spec.update(build_rs=True, extra_toml='[features]\ndefault = ["cpp"]\ncpp = ["cc"]\n' + probe)
    elif name == "nix":
        spec.update(build_rs=True, extra_toml='[features]\nfs = []\nkmod = []\nprobe-cc = ["dep:cc"]\n' + probe)
    elif name == "rayon-core":
        spec.update(build_rs=True, links="rayon-core", extra_toml='[features]\nprobe-cc = ["dep:cc"]\n' + probe)
    elif name == "fancy-regex":
        spec.update(extra_toml='[features]\nprobe-cc = ["dep:cc"]\n' + probe)
    elif name == "blake3":
        spec.update(build_rs=True)
    return spec


NATIVE_VENDORED = {
    **VENDORED,
    **{(n, v): _native_spec(n) for n in NATIVE_RULED for v in NATIVE_RULED[n] + _native_refused(n)},
}


def _render_allow(rule) -> str:
    """The committed `[[allow]]` rule, written back as TOML, so that the checker is run against the committed text of the ruling."""
    lines = ["[[allow]]", f"name = {json.dumps(rule.name)}", f"versions = {json.dumps(rule.versions)}"]
    if rule.forbid_build_dependencies:
        lines.append(f"forbid_build_dependencies = {json.dumps(rule.forbid_build_dependencies)}")
    if rule.forbid_features:
        lines.append(f"forbid_features = {json.dumps(rule.forbid_features)}")
    lines.append(f"reason = {json.dumps(rule.reason)}")
    return "\n".join(lines)


class CommittedNativeRulings(unittest.TestCase):
    """The native rulings of 2026-12-24 (DJ: allow, version-pinned) as committed in policy/native.toml: the pins are exact, none is
    open-ended, the forbids that the security review required are there, and what was not ruled is still not ruled."""

    RULED = "DJ, 2026-12-24: allow, version-pinned: "
    # (name, version) -> True when the reason need not start with RULED (a ruling made earlier, with its own text).
    EARLIER = {("cc", "1.11.2")}
    PINNED = {**NATIVE_RULED, "crc-fast": ["1.9.0"]}
    # Names of the separate review: nothing about them is ruled here, and a ruling for another crate must not reach them.
    NOT_RULED = ("wasmtime", "wasmtime-internal-fiber", "wit-component", "prettyplease", "bollard-stubs")

    def setUp(self) -> None:
        self.policy = deps_check.load_policy(REPO_ROOT / "policy")

    def rules(self, name: str):
        return [r for r in self.policy.native_allow if r.name == name]

    def test_nr_01_each_version_is_allowed_by_exactly_one_rule_with_a_reason(self) -> None:
        for name, versions in self.PINNED.items():
            self.assertEqual(sorted(v for r in self.rules(name) for v in r.versions), sorted(versions), name)  # no version twice, none extra
            self.assertFalse([r for r in self.policy.native_deny if r.name == name], name)
            for version in versions:
                (rule,) = [r for r in self.rules(name) if version in r.versions]
                if (name, version) not in self.EARLIER:
                    self.assertTrue(rule.reason.startswith(self.RULED), (name, version))
                    self.assertGreater(len(rule.reason), len(self.RULED) + 120, name)  # it says what the crate is for and why it is native
                self.assertIn((name, version), self.policy.foundation, f"{name} {version} is on the Foundation list")

    def test_nr_02_the_reasons_say_what_each_crate_is_for(self) -> None:
        def reason(name: str, version: str) -> str:
            return next(r.reason for r in self.rules(name) if version in r.versions)

        self.assertIn("studio hash", reason("blake3", "1.8.7"))
        self.assertIn("cc", reason("blake3", "1.8.7"))
        self.assertIn("studio hash", reason("blake3", "1.8.9"))
        for fact in ("byte-for-byte", "seven files", "CMakeLists.txt", "60 vector loads", "16 bytes", "blake3_xof_many_avx512", "assert_ne!(N, 0)", "hash_many",
                     "xof_many already returned early",
                     "memory-safety", "constant_time_eq", "Foundation list"):
            self.assertIn(fact, reason("blake3", "1.8.9"))  # what the new version was compared with, and how it differs
        self.assertIn("aws-smithy-checksums", reason("crc-fast", "1.9.0"))
        self.assertIn("build = false", reason("crc-fast", "1.9.0"))
        self.assertIn("compiler-detection .c probe", reason("cc", "1.11.2"))  # the earlier ruling, unchanged
        self.assertIn("out-of-bounds", reason("esaxx-rs", "0.1.10"))
        self.assertIn("src/esaxx.cpp", reason("esaxx-rs", "0.1.10"))
        self.assertIn("not an extension it reads", reason("esaxx-rs", "0.1.10"))  # the two .hxx headers are not what the scan sees
        self.assertIn("extern", reason("esaxx-rs", "0.1.10"))  # what the `cc` feature gates
        for v in ("0.17.0", "0.19.2", "0.20.2"):
            self.assertIn("tests/oniguruma", reason("fancy-regex", v))
            self.assertIn("build = false", reason("fancy-regex", v))
        self.assertIn("dev scope", reason("fancy-regex", "0.20.2"))
        self.assertIn("test/test_kmod/hello_mod/hello.c", reason("nix", "0.32.0"))
        self.assertIn("kmod", reason("nix", "0.32.0"))
        self.assertIn("links", reason("rayon-core", "1.13.0"))
        self.assertIn("rerun-if-changed", reason("rayon-core", "1.13.0"))

    def test_nr_03_no_committed_native_allow_is_unpinned_or_a_pattern(self) -> None:
        for r in self.policy.native_allow:
            self.assertTrue(r.versions, f"{r.name} is allowed at any version")
            self.assertFalse(any(c in r.name for c in "*?["), f"{r.name} is a pattern")
            self.assertTrue(all(re.fullmatch(r"\d+\.\d+\.\d+(\+[0-9A-Za-z.\-]+)?", v) for v in r.versions), r.name)

    def test_nr_04_the_match_is_exact_for_every_ruled_version_and_name(self) -> None:
        # Exact version: a neighbour, a prefix, a suffix, a pre-release, build metadata, a truncation or padding is not covered.
        for name, versions in self.PINNED.items():
            for v in versions:
                self.assertIsNotNone(deps_check._native_match(self.policy.native_allow, name, v), (name, v))
                major, minor, patch = v.split(".")
                variants = {
                    f"{major}.{minor}.{int(patch) + 1}",  # patch + 1
                    f"{v}0", f"{v}-rc1", f"{v}+x", f"1{v}", f"{v} ", f" {v}", f"{v}.0",  # a prefix match, a pre-release, build metadata, a suffix match, padding
                    f"{major}.{minor}", major, "", f"{major}.{minor}.", v[:-1],  # a truncation (a prefix of the ruled version)
                    f"{int(major) + 1}.{minor}.{patch}", f"{major}.{int(minor) + 1}.{patch}",
                } - set(versions)
                for bad in sorted(variants):
                    self.assertIsNone(deps_check._native_match(self.policy.native_allow, name, bad), (name, bad))
            # Exact name: a different case, an underscore for a hyphen, a prefix, a suffix and padding are different crates.
            v = versions[0]
            names = {name.upper(), name.title(), name.replace("-", "_"), name + "x", "x" + name, name + "-sys", name[:-1], f" {name}", f"{name} "}
            for bad in sorted(names - {name}):
                self.assertIsNone(deps_check._native_match(self.policy.native_allow, bad, v), (bad, v))

    def test_nr_05_the_forbids_the_review_required_are_committed(self) -> None:
        (esaxx,) = self.rules("esaxx-rs")
        self.assertEqual(esaxx.forbid_build_dependencies, ["cc"])
        # default turns cpp on, cpp turns the optional cc dependency on, and the implicit `cc` feature gates the crate's extern "C" block.
        self.assertEqual(sorted(esaxx.forbid_features), ["cc", "cpp", "default"])
        (nix,) = self.rules("nix")
        self.assertEqual(nix.forbid_features, ["kmod"])
        self.assertEqual(sorted(nix.forbid_build_dependencies), ["bindgen", "cc", "cmake"])
        for name in ("fancy-regex", "rayon-core"):
            self.assertTrue(self.rules(name), name)
            for r in self.rules(name):
                self.assertEqual(r.forbid_build_dependencies, ["cc"], (name, r.versions))
                self.assertEqual(r.forbid_features, [], name)
        # The older rulings carry no forbids: the batch must not have added any to them by accident.
        for name in ("blake3", "cc"):
            for r in self.rules(name):
                self.assertEqual((r.forbid_build_dependencies, r.forbid_features), ([], []), (name, r.versions))

    def test_nr_06_scope_where_the_review_gave_one(self) -> None:
        f = self.policy.foundation
        self.assertEqual(f[("fancy-regex", "0.20.2")].scopes, ["dev"])  # a test dependency of a line repo, nothing else
        self.assertEqual(f[("fancy-regex", "0.17.0")].scopes, ["runtime"])
        self.assertEqual(f[("fancy-regex", "0.19.2")].scopes, ["runtime"])
        self.assertEqual(f[("cc", "1.11.2")].scopes, ["build"])
        self.assertEqual(f[("constant_time_eq", "0.6.2")].scopes, ["runtime"])  # blake3 1.8.9's normal dependency: already listed
        self.assertTrue(f[("constant_time_eq", "0.6.2")].build_script)

    def test_nr_07_what_is_not_ruled_is_still_not_ruled(self) -> None:
        for name in self.NOT_RULED:
            self.assertFalse(self.rules(name), name)
            self.assertFalse([r for r in self.policy.native_deny if r.name == name], name)
        # cc is ruled at one version and no more: the other versions in the line's locks are held to 1.11.2, not ruled. 1.14.0 is on the
        # Foundation list (so cargo-deny allows it) and deliberately has no ruling: a lock that carries it fails the checker.
        self.assertEqual(sorted(v for r in self.rules("cc") for v in r.versions), ["1.11.2"])
        self.assertIn(("cc", "1.14.0"), self.policy.foundation)
        self.assertNotIn(("cc", "1.13.0"), self.policy.foundation)  # and 1.13.0 is not even listed
        for v in ("1.9.0", "1.12.0", "1.13.0", "1.14.0", "1.15.0"):
            self.assertIsNone(deps_check._native_match(self.policy.native_allow, "cc", v), v)
        # The oniguruma crates stay denied (a ruling for fancy-regex is not a ruling for them).
        self.assertEqual(sorted(r.name for r in self.policy.native_deny if r.name.startswith("onig")), ["onig", "onig_sys"])

    def test_nr_07b_the_source_scan_reads_cpp_and_not_hxx(self) -> None:
        # The esaxx-rs reason says src/esaxx.cpp is what the scan sees and that its .hxx headers are not: pin that to the detect list.
        self.assertIn(".cpp", self.policy.native_source_extensions)
        self.assertNotIn(".hxx", self.policy.native_source_extensions)

    def test_nr_08_a_native_ruling_does_not_change_the_generated_cargo_deny_file(self) -> None:
        # Native rulings cannot be written in cargo-deny: the Foundation list is what the file allows, and it is unchanged.
        proc = subprocess.run([sys.executable, str(CHECKER), "generate-deny", "--check"], capture_output=True, text=True, cwd=REPO_ROOT)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class NativeRulingFixture(Fixture):
    """The synthetic repo again, with a stand-in for each crate of the 2026-12-24 batch and the COMMITTED text of its ruling."""

    vendored = NATIVE_VENDORED

    def __init__(self, base: Path):
        committed = deps_check.load_policy(REPO_ROOT / "policy")
        self.detect_build_dependencies = list(committed.native_detect_build_deps)
        self.detect_source_extensions = list(committed.native_source_extensions)
        super().__init__(base)
        self.extra_args = ["--scan-native-sources"]
        self.native_allow = [_render_allow(r) for r in committed.native_allow if r.name in NATIVE_RULED]
        for name in NATIVE_RULED:
            for v in NATIVE_RULED[name] + _native_refused(name):
                src = committed.foundation.get((name, v))
                # A refused version is listed on the Foundation list too, so that its ruling is the only thing it lacks. It gets the
                # scope of the ruled version it is next to.
                scopes = src.scopes if src is not None else committed.foundation[(name, NATIVE_RULED[name][0])].scopes
                self.foundation.append(entry(name, v, scopes, build_script=bool(_native_spec(name).get("build_rs")), features=NATIVE_ALLOWED_FEATURES))
        self.budget = 10
        self.write_policy()


@unittest.skipIf(shutil.which("cargo") is None, "cargo is required for the gate-proof suite")
class CommittedNativeRulingsOnTheChecker(unittest.TestCase):
    """The committed rulings of 2026-12-24, run through the checker (strict, with the source scan) on stand-in crates at the real names
    and versions. The control for each case is the pinned version, accepted; the case is the same crate one step away, refused."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-native-")
        self.fx = NativeRulingFixture(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def use(self, name: str, version: str, *, spec: str | None = None, table: str | None = None) -> None:
        """Make `name` the one ruled crate that the app depends on, at exactly `version`."""
        for t in (self.fx.app_deps, self.fx.app_dev, self.fx.app_build):
            for n in NATIVE_RULED:
                t.pop(n, None)
        if table is None:
            table = {"cc": "build"}.get(name, "dev" if (name, version) == ("fancy-regex", "0.20.2") else "deps")
        {"deps": self.fx.app_deps, "dev": self.fx.app_dev, "build": self.fx.app_build}[table][name] = spec or f'{{ version = "={version}", default-features = false }}'
        self.fx.write_app()
        self.fx.lock()

    def accepted(self, name: str, version: str, **kw) -> None:
        self.use(name, version, **kw)
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_OK, f"{name}@{version}: {out}")
        self.assertEqual(findings, [], f"{name}@{version}: {out}")
        # The control proves something only if the crate is native here: with the rulings taken away, the same lock is refused.
        rulings, self.fx.native_allow = self.fx.native_allow, []
        self.fx.write_policy()
        try:
            rc, findings, out = self.fx.check("strict")
            self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, f"{name}@{version} is not seen as native, so the control proves nothing\n{out}")
            self.assertTrue(any(f["code"] == "native-unruled" and f"{name}@{version}" in f["crate"] for f in findings), out)
        finally:
            self.fx.native_allow = rulings
            self.fx.write_policy()

    def refused(self, name: str, version: str, code: str, **kw) -> list[dict]:
        self.use(name, version, **kw)
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, f"{name}@{version}: expected a strict failure\n{out}")
        self.assertTrue(any(f["code"] == code and f"{name}@{version}" in f["crate"] + f["message"] for f in findings), f"{name}@{version}: {code}\n{out}")
        return findings

    def test_ne_01_each_ruled_version_is_accepted(self) -> None:
        for name, versions in NATIVE_RULED.items():
            for v in versions:
                self.accepted(name, v)

    def test_ne_02_a_version_next_to_a_ruled_one_is_refused(self) -> None:
        # patch + 1, a pre-release, a prefix (a digit appended) or the next minor, and the versions other locks carry.
        for name in NATIVE_RULED:
            for v in _native_refused(name):
                self.refused(name, v, "native-unruled")

    def test_ne_03_esaxx_rs_may_not_build_its_cpp_code(self) -> None:
        self.accepted("esaxx-rs", "0.1.10")  # default features off: the safe Rust path
        # Default features turn `cpp` on, and `cpp` brings cc in as a build dependency: all of it refused, though the Foundation list
        # allows these features here.
        findings = self.refused("esaxx-rs", "0.1.10", "native-forbidden-feature", spec='"=0.1.10"')
        self.assertTrue(any(f["code"] == "native-forbidden-build-dep" and "esaxx-rs@0.1.10" in f["crate"] for f in findings), findings)
        feat = next(f for f in findings if f["code"] == "native-forbidden-feature")
        self.assertIn("cpp", feat["message"])
        self.assertIn("default", feat["message"])
        self.assertIn("cc", feat["message"].replace("build-dependency", ""))
        # `cpp` alone, with default features off: the same.
        findings = self.refused("esaxx-rs", "0.1.10", "native-forbidden-feature", spec='{ version = "=0.1.10", default-features = false, features = ["cpp"] }')
        self.assertIn("native-forbidden-build-dep", codes(findings))
        # The `cc` feature alone (it gates the crate's extern "C" block): refused as a feature, and as the cc build dependency it brings in.
        findings = self.refused("esaxx-rs", "0.1.10", "native-forbidden-feature", spec='{ version = "=0.1.10", default-features = false, features = ["cc"] }')
        message = next(f for f in findings if f["code"] == "native-forbidden-feature")["message"]
        self.assertRegex(message, r"feature\(s\) cc \(DEP-2")  # exactly the cc feature, not cpp or default
        self.assertIn("native-forbidden-build-dep", codes(findings))

    def test_ne_04_nix_may_not_load_kernel_modules(self) -> None:
        self.accepted("nix", "0.32.0", spec='{ version = "=0.32.0", default-features = false, features = ["fs"] }')  # as the zip crate uses it
        findings = self.refused("nix", "0.32.0", "native-forbidden-feature", spec='{ version = "=0.32.0", default-features = false, features = ["fs", "kmod"] }')
        self.assertIn("kmod", next(f for f in findings if f["code"] == "native-forbidden-feature")["message"])
        self.assertNotIn("native-forbidden-build-dep", codes(findings))

    def test_ne_05_no_ruled_pure_rust_crate_may_gain_a_cc_build_dependency(self) -> None:
        for name in ("nix", "rayon-core", "fancy-regex"):
            for v in NATIVE_RULED[name]:
                spec = f'{{ version = "={v}", default-features = false, features = ["probe-cc"] }}'
                findings = self.refused(name, v, "native-forbidden-build-dep", spec=spec)
                self.assertNotIn("native-forbidden-feature", codes(findings), (name, v))

    def test_ne_06_scope_holds(self) -> None:
        # fancy-regex 0.20.2 is a test dependency: refused at runtime, refused as a build dependency, accepted in dev scope.
        self.accepted("fancy-regex", "0.20.2")
        self.refused("fancy-regex", "0.20.2", "scope-unlisted", table="deps")
        self.refused("fancy-regex", "0.20.2", "scope-unlisted", table="build")
        # cc is a build-time tool: refused where it would be linked into a runtime artifact.
        self.accepted("cc", "1.11.2")
        self.refused("cc", "1.11.2", "scope-unlisted", table="deps")

    def test_ne_07_cc_1_14_0_is_listed_but_not_ruled(self) -> None:
        # On the Foundation list, so cargo-deny allows it; no native ruling, so the checker refuses a lock that carries it. 1.11.2 passes.
        self.accepted("cc", "1.11.2")
        self.refused("cc", "1.14.0", "native-unruled")


class CommittedSkipEntries(unittest.TestCase):
    """The dated skips for the public line roots (message-kit and errand-kit of 2026-12-24, substrate-kit, fabric-kit, inference-kit
    and storage-kit of 2026-12-25): transitive duplicates only, each with a real reason and a date inside the registry's habit
    (2027-03-31, or 2027-06-30 for syn and getrandom under R25). The one exception is the single DJ-1 direct-duplicate entry
    (inference-kit/thiserror, test_sk_05): it is dated inside the 90-day cap, not on the registry's habit. DEP-4 never lets any
    other skip hide a direct dependency."""

    D = __import__("datetime").date
    MESSAGE_KIT = {("syn", "2.0.119"): D(2027, 6, 30)}
    ERRAND_KIT = {
        ("syn", "2.0.119"): D(2027, 6, 30),
        ("getrandom", "0.3.4"): D(2027, 6, 30),
        ("indexmap", "1.9.3"): D(2027, 3, 31),
        ("hashbrown", "0.12.3"): D(2027, 3, 31),
    }
    SUBSTRATE_KIT = {
        ("syn", "2.0.119"): D(2027, 6, 30),
        ("getrandom", "0.2.17"): D(2027, 6, 30),
        ("base64", "0.13.1"): D(2027, 3, 31),
        ("base64", "0.22.1"): D(2027, 3, 31),
        ("http", "0.2.12"): D(2027, 3, 31),
        ("thiserror-impl", "1.0.69"): D(2027, 3, 31),
    }
    FABRIC_KIT = {
        ("syn", "2.0.119"): D(2027, 6, 30),
        ("getrandom", "0.2.17"): D(2027, 6, 30),
        ("itertools", "0.13.0"): D(2027, 3, 31),
        ("socket2", "0.5.10"): D(2027, 3, 31),
        ("thiserror-impl", "1.0.69"): D(2027, 3, 31),
    }
    INFERENCE_KIT = {
        ("syn", "2.0.119"): D(2027, 6, 30),
        ("getrandom", "0.2.17"): D(2027, 6, 30),
        ("getrandom", "0.3.4"): D(2027, 6, 30),
        ("base64", "0.13.1"): D(2027, 3, 31),
        ("base64", "0.22.1"): D(2027, 3, 31),
        ("bitflags", "1.3.2"): D(2027, 3, 31),
        ("fancy-regex", "0.17.0"): D(2027, 3, 31),
        ("hashbrown", "0.16.1"): D(2027, 3, 31),
        ("miniz_oxide", "0.8.9"): D(2027, 3, 31),
        ("thiserror-impl", "1.0.69"): D(2027, 3, 31),
        ("thiserror", "1.0.69"): D(2027, 3, 17),  # the DJ-1 direct-duplicate entry (test_sk_05)
    }
    STORAGE_KIT = {
        ("syn", "2.0.119"): D(2027, 6, 30),
        ("http", "0.2.12"): D(2027, 3, 31),
        ("http-body", "0.4.6"): D(2027, 3, 31),
        ("digest", "0.10.7"): D(2027, 3, 31),
        ("crypto-common", "0.1.7"): D(2027, 3, 31),
        ("thiserror-impl", "1.0.69"): D(2027, 3, 31),
    }
    # Every reviewed root and its entries; identity-kit and benixos are older seeds and are not pinned here.
    REVIEWED = {
        "message-kit": MESSAGE_KIT,
        "errand-kit": ERRAND_KIT,
        "substrate-kit": SUBSTRATE_KIT,
        "fabric-kit": FABRIC_KIT,
        "inference-kit": INFERENCE_KIT,
        "storage-kit": STORAGE_KIT,
    }

    def setUp(self) -> None:
        self.policy = deps_check.load_policy(REPO_ROOT / "policy")

    def _for(self, root: str) -> dict[tuple[str, str], "object"]:
        return {(s.name, s.version): s.expires for s in self.policy.skips if s.root == root}

    def test_sk_01_each_root_carries_exactly_its_reviewed_entries(self) -> None:
        for root, expected in self.REVIEWED.items():
            self.assertEqual(self._for(root), expected, root)

    def test_sk_02_every_committed_skip_names_a_public_root_a_pinned_version_and_a_real_reason(self) -> None:
        public = set(self.policy.roots)
        for s in self.policy.skips:
            self.assertIn(s.root, public, s)
            self.assertFalse(s.overlay, s)
            self.assertTrue(re.fullmatch(r"\d+\.\d+\.\d+", s.version), s)  # one exact version, never a range
            self.assertNotIn("TODO", s.reason.upper(), s)
            if s.root in self.REVIEWED:
                self.assertGreater(len(s.reason), 60, s)  # it says which crate pulls the old version in

    def test_sk_03_the_dates_follow_the_registry_habit(self) -> None:
        # R25 exempts syn and getrandom until 2027-06-30; every other public skip ends on 2027-03-31 and nothing runs past 2027-06-30.
        for s in self.policy.skips:
            self.assertLessEqual(s.expires, self.D(2027, 6, 30), s)
            if s.name in ("syn", "getrandom"):
                self.assertEqual(s.expires, self.D(2027, 6, 30), s)
                self.assertTrue(s.reason.startswith("R25: "), s)
            elif s.allow_direct_duplicate:
                self.assertEqual(s.expires, self.D(2027, 3, 17), s)  # inside 90 days of 2026-12-25, see test_sk_05
            else:
                self.assertEqual(s.expires, self.D(2027, 3, 31), s)

    def test_sk_04_no_entry_is_repeated(self) -> None:
        keys = [(s.root, s.name, s.version) for s in self.policy.skips]
        self.assertEqual(len(keys), len(set(keys)))

    def test_sk_05_exactly_one_direct_duplicate_entry_the_first_use_of_dj1(self) -> None:
        # The committed escape: only inference-kit/thiserror 1.0.69, blocked upstream by gemm-common 0.19.0 (which requires
        # sysctl ^0.6.0, the only parent of thiserror 1.0.69 in that lock), and dated inside the 90-day cap from 2026-12-25.
        direct = [s for s in self.policy.skips if s.allow_direct_duplicate]
        self.assertEqual([(s.root, s.name, s.version, s.upstream_blocker) for s in direct],
                         [("inference-kit", "thiserror", "1.0.69", "gemm-common 0.19.0")])
        self.assertLessEqual(direct[0].expires, self.D(2026, 12, 25) + __import__("datetime").timedelta(days=deps_check.DIRECT_SKIP_MAX_DAYS))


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
        # The `cel` 0.16.1 migration of a private line repo, locked with default-features = false and features regex and ext_encoders:
        # no chrono, so no chrono-tz, phf or siphasher.
        "CEL_RUNTIME": (
            ("antlr4rust", "0.6.0", "003352ee03bab0eea34057cc541fa4362734220ca381343c7e9c35050c1fc942"),
            ("bit-set", "0.11.1", "56d87354e4229f54a44f7bf2435906a4656dba36026ab6eaca629a2c436a691c"),
            ("bit-vec", "0.10.2", "72503af1e72be411d74ca45cd6b309878fcb35354e252fc2a3a8bda3a97082a0"),
            ("cel", "0.16.1", "0d7008e7aec1c7ea461e0c670b9d2aaf8fc8049ab10de26647a2065c7c9c5446"),
        ),
    }
    SCOPES = {
        "STORAGE_KIT": ["runtime"], "UNICODE": ["runtime"], "SPEC_KIT": ["dev"], "CEL_RUNTIME": ["runtime"],
    }
    COUNTS = {"STORAGE_KIT": 18, "UNICODE": 3, "SPEC_KIT": 2, "CEL_RUNTIME": 4}

    # Held back on purpose, each guarded by NAME (any version), not by one version, so a wrong version cannot slip in:
    #  - the wasmtime closure and bollard-stubs need their own review. HELD_BACK_FAMILIES matches those names; HELD_BACK_PRESENT is what was
    #    already on the list before this change (bollard and bollard-stubs from the baseline seed), which stays and nothing is added to.
    #  - the `cel` family is admitted at the versions the consumer's migration locked (CEL_RUNTIME above; its `pastey` is 0.2.3, already listed, and 0.2.4 stays out), and nothing else of it:
    #    chrono-tz (RUSTSEC-2026-0555, unmaintained, no fix: being listed IS the allow, so it is not listed before a ruling is written into its
    #    reason) and the crates that only the optional `chrono` feature of cel brings (phf, phf_shared, siphasher) stay out.
    HELD_BACK_FAMILIES = re.compile(
        r"wasmtime.*|cranelift.*|pulley.*|wiggle.*|wit-.*|wast|wasm-encoder|wasmparser|wasm-metadata|wasm-compose|bollard.*|slashbuilder-fabric-kit"
    )
    HELD_BACK_PRESENT = {
        ("bollard", "0.17.1"), ("bollard", "0.21.1"),
        ("bollard-stubs", "1.45.0-rc.26.0.1"), ("bollard-stubs", "1.53.1-rc.29.3.1"),
    }
    DEFERRED_CEL = {
        "cel": {"0.16.1"}, "chrono-tz": set(), "phf": set(), "phf_shared": set(), "siphasher": set(),
        "antlr4rust": {"0.3.0-rc2", "0.6.0"}, "bit-set": {"0.8.0", "0.11.1"}, "bit-vec": {"0.8.0", "0.10.2"}, "pastey": {"0.2.3"},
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

    def test_fa_07_the_cel_family_is_listed_only_at_the_locked_versions_and_without_the_chrono_crates(self) -> None:
        for name, allowed in self.DEFERRED_CEL.items():
            versions = {v for (n, v) in self.policy.foundation if n == name}
            self.assertEqual(versions, allowed, f"{name}: only the versions the migration locks, and no chrono-only crate")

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


# ---------------------------------------------------------------------------------------------------------------------
# Cases the mutation sweep (checker/mutation_sweep.py) showed to be missing: each deletes or bends one rule of the
# checker, and one of these fails. They are about rules that no earlier case reached on its own: the exact cargo command
# line, the shapes of a bad lock, and the exit codes themselves.


def _fake_cargo(shim_dir: Path) -> Path:
    """A `cargo` on PATH that logs how it was called (arguments, directory, CARGO_NET_OFFLINE) and runs the real one."""
    shim_dir.mkdir(parents=True, exist_ok=True)
    shim = shim_dir / "cargo"
    shim.write_text(
        "#!/bin/sh\n"
        '{ printf "CWD=%s\\037OFFLINE=%s\\037" "$PWD" "${CARGO_NET_OFFLINE-unset}"; '
        'for a in "$@"; do printf "ARG=%s\\037" "$a"; done; printf "\\n"; } >> "$SHIM_LOG"\n'
        'exec "$REAL_CARGO" "$@"\n'
    )
    shim.chmod(0o755)
    return shim


@unittest.skipIf(shutil.which("cargo") is None, "cargo is required for the gate-proof suite")
class SweepClosure(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-gate-sw-")
        self.fx = Fixture(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def strict(self) -> tuple[int, list[dict], str]:
        return self.fx.check("strict")

    # -- the exact way cargo is run (DEP-8, DEP-9) ---------------------------------------------------------------------

    def test_sw_01_cargo_is_run_locked_offline_from_a_neutral_directory_with_every_argument(self) -> None:
        # An artifact that turns a feature on and the default features off: the count must see both, so the budget below
        # (3, while the closure is 4 with `extra`) is exceeded only if the feature reached cargo.
        write(
            self.fx.policy / "budgets.toml",
            f"""
            schema = 1
            [[artifact]]
            id = "app"
            root = "fixture"
            package = "app"
            features = ["extra"]
            no_default_features = true
            privileged = false
            baseline = 4
            ceiling = 3
            """,
        )
        log = self.fx.base / "cargo-calls.log"
        shim_dir = self.fx.base / "shim"
        _fake_cargo(shim_dir)
        env = self.fx.env()
        env.pop("CARGO_NET_OFFLINE")  # the checker has to set it itself
        env.update({"PATH": f"{shim_dir}{os.pathsep}{env['PATH']}", "SHIM_LOG": str(log), "REAL_CARGO": shutil.which("cargo")})
        proc = subprocess.run(
            [sys.executable, str(CHECKER), "--policy-dir", str(self.fx.policy), "check", "--mode", "strict", "--repo", str(self.fx.repo),
             "--root", "fixture", "--vendor-dir", str(self.fx.vendor), "--today", TODAY, "--json"],
            cwd=self.fx.base, env=env, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("budget-exceeded", codes([f for r in json.loads(proc.stdout)["roots"] for f in r["findings"]]), proc.stdout)
        calls = []
        for line in log.read_text().splitlines():
            parts = line.split("\x1f")
            calls.append(
                {"cwd": parts[0][4:], "offline": parts[1][8:], "args": [x[4:] for x in parts[2:] if x.startswith("ARG=")]}
            )
        workspace = [c for c in calls if "--workspace" in c["args"]]
        artifact = [c for c in calls if "-p" in c["args"]]
        self.assertEqual(len(workspace), 1, calls)
        self.assertEqual(len(artifact), len(COUNTED_TARGETS), calls)
        self.assertEqual(len(calls), 1 + len(COUNTED_TARGETS))
        for c in calls:
            a = c["args"]
            self.assertEqual(a[0], "tree")
            for flag in ("--locked", "--offline", "--no-dedupe"):
                self.assertIn(flag, a)
            self.assertEqual(a[a.index("--prefix") + 1], "indent")
            self.assertEqual(c["offline"], "true", "the checker must set CARGO_NET_OFFLINE itself")
            self.assertTrue(Path(c["cwd"]).name.startswith("deps-check-cwd-"), c["cwd"])
            self.assertFalse(Path(c["cwd"]).resolve().is_relative_to(self.fx.repo.resolve()))
            self.assertIn("--config", a)  # the vendored mirror
            self.assertEqual([x for x in a if x.startswith("--target")], [x for x in a if x.startswith("--target=")])
        self.assertEqual(workspace[0]["args"][workspace[0]["args"].index("-e") + 1], "normal,build,dev")
        self.assertEqual(sorted(x for x in workspace[0]["args"] if x.startswith("--target=")), sorted(f"--target={t}" for t in COUNTED_TARGETS))
        self.assertNotIn("-p", workspace[0]["args"])
        for c in artifact:
            a = c["args"]
            self.assertEqual(a[a.index("-p") + 1], "app")
            self.assertEqual(a[a.index("-e") + 1], "normal,build")
            self.assertIn("--no-default-features", a)
            self.assertEqual(a[a.index("-F") + 1], "extra")
            self.assertNotIn("--workspace", a)
            self.assertEqual(len([x for x in a if x.startswith("--target=")]), 1)
        self.assertEqual(sorted(x for c in artifact for x in c["args"] if x.startswith("--target=")), sorted(f"--target={t}" for t in COUNTED_TARGETS))

    def test_sw_02_every_counted_target_is_measured_and_the_largest_count_decides(self) -> None:
        # One crate that exists on one target only: the maximum over the targets is what the ceiling is held against.
        rc, findings, out = self.strict()
        self.assertEqual(rc, deps_check.EXIT_OK, out)
        doc = json.loads(out)["roots"][0]["artifacts"]["app"]
        self.assertEqual(sorted(doc["per_target"]), sorted(COUNTED_TARGETS))
        self.assertEqual(doc["max"], max(doc["per_target"].values()))
        self.assertEqual(doc["max"], 3)
        self.assertEqual(set(doc["per_target"].values()), {3})

    # -- a bad lock is a finding, never a traceback and never a pass (DEP-9) -----------------------------------------------

    LOCKS = {
        "package is a number": "version = 3\npackage = 5\n",
        "package is a list of numbers": "version = 3\npackage = [1, 2]\n",
        "name is not a string": 'version = 3\n\n[[package]]\nname = 5\nversion = "1.0.0"\n',
        "version is not a string": 'version = 3\n\n[[package]]\nname = "x"\nversion = 1\n',
        "source is not a string": 'version = 3\n\n[[package]]\nname = "x"\nversion = "1.0.0"\nsource = 5\n',
        "checksum is not a string": 'version = 3\n\n[[package]]\nname = "x"\nversion = "1.0.0"\nchecksum = 5\n',
    }

    def test_sw_03_every_shape_of_bad_lock_is_the_one_finding_lock_unreadable(self) -> None:
        good = (self.fx.repo / "Cargo.lock").read_text()
        for label, text in self.LOCKS.items():
            with self.subTest(label):
                (self.fx.repo / "Cargo.lock").write_text(text)
                rc, findings, out = self.strict()
                self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
                # Nothing else: cargo is never asked to resolve against a lock that cannot be read.
                self.assertEqual(codes(findings), {"lock-unreadable"}, out)
        (self.fx.repo / "Cargo.lock").write_text(good)
        self.assertEqual(self.strict()[0], deps_check.EXIT_OK)

    def test_sw_04_a_bad_lock_anywhere_in_the_repository_is_reported_with_its_path(self) -> None:
        write(self.fx.repo / "vendored" / "inner" / "Cargo.lock", "this is [not toml\n")
        rc, findings, out = self.strict()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertTrue(
            any(f["code"] == "lock-unreadable" and f["message"].startswith("vendored/inner/Cargo.lock:") for f in findings), out
        )

    def test_sw_05_a_symlinked_bad_lock_is_both_a_symlink_and_unreadable(self) -> None:
        # The static scan never reads through a symlink, so the root's own lock load is the only one that sees it.
        real = self.fx.base / "real.lock"
        shutil.move(self.fx.repo / "Cargo.lock", real)
        real.write_text("this is [not toml\n")
        (self.fx.repo / "Cargo.lock").symlink_to(real)
        rc, findings, out = self.strict()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"symlink", "lock-unreadable"}, out)

    def test_sw_06_a_missing_lock_is_the_one_finding_lock_missing(self) -> None:
        (self.fx.repo / "Cargo.lock").unlink()
        rc, findings, out = self.strict()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"lock-missing"}, out)

    def test_sw_07_an_unreadable_manifest_is_a_finding(self) -> None:
        write(self.fx.repo / "broken" / "Cargo.toml", "[package\nname = \n")
        rc, findings, out = self.strict()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"manifest-unreadable"}, out)
        self.assertTrue(any(f["message"].startswith("broken/Cargo.toml:") for f in findings), out)

    def test_sw_08_each_failed_cargo_tree_is_its_own_finding(self) -> None:
        # A dependency the lock does not have: the workspace closure and every artifact measurement fail.
        self.fx.app_deps["not-vendored"] = '"1"'
        self.fx.write_app()
        rc, findings, out = self.strict()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        tree = [f["message"] for f in findings if f["code"] == "cargo-tree-failed"]
        self.assertTrue(any(m.startswith("workspace closure unresolvable") for m in tree), tree)
        for t in COUNTED_TARGETS:
            self.assertTrue(any(m.startswith(f"artifact app ({t}):") for m in tree), (t, tree))

    def test_sw_09_a_cargo_tree_line_that_cannot_be_parsed_raises(self) -> None:
        with self.assertRaises(RuntimeError):
            deps_check.parse_tree("this is not a cargo tree line\n")

    # -- exit codes are 0, 1 and 2, literally (README) ------------------------------------------------------------------

    def test_sw_10_exit_codes_are_the_documented_numbers(self) -> None:
        self.assertEqual((deps_check.EXIT_OK, deps_check.EXIT_VIOLATIONS, deps_check.EXIT_ERROR), (0, 1, 2))
        proc = self.fx.run("check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor), "--today", TODAY)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.fx.app_deps["omega"] = '"1"'
        self.fx.write_app()
        self.fx.lock()
        proc = self.fx.run("check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor), "--today", TODAY)
        self.assertEqual(proc.returncode, 1, proc.stdout)
        proc = self.fx.run("check", "--mode", "advisory", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor), "--today", TODAY)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        (self.fx.policy / "roots.toml").write_text("schema = 1\nthis is [not toml\n")
        proc = self.fx.run("check", "--mode", "strict", "--repo", str(self.fx.repo), "--root", "fixture", "--today", TODAY)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("policy error", proc.stderr)

    def test_sw_11_an_os_error_outside_the_policy_is_exit_2_not_a_traceback(self) -> None:
        # `--output` below a regular file: mkdir fails with an OSError that no policy check expects.
        blocker = self.fx.base / "a-file"
        blocker.write_text("x")
        proc = self.fx.run("generate-deny", "--output", str(blocker / "sub" / "deny.toml"))
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("refusing (fail closed)", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    # -- counted targets (DEP-9) ----------------------------------------------------------------------------------------

    def test_sw_12_dropping_any_one_counted_target_is_refused(self) -> None:
        for gone in COUNTED_TARGETS:
            rest = [t for t in COUNTED_TARGETS if t != gone]
            with self.subTest(gone):
                with self.assertRaises(deps_check.PolicyError) as ctx:
                    deps_check._targets({"targets": rest + ["riscv64gc-unknown-linux-gnu"]}, "w")
                self.assertIn(gone, str(ctx.exception))
        self.assertEqual(deps_check._targets({"targets": COUNTED_TARGETS}, "w"), COUNTED_TARGETS)
        self.assertEqual(deps_check.REQUIRED_TARGETS, tuple(COUNTED_TARGETS))

    def test_sw_13_a_target_triple_is_lower_case(self) -> None:
        for bad in ("X86_64-unknown-linux-gnu", "x86_64-Unknown-linux-gnu", "x86_64-unknown-linux-GNU"):
            with self.subTest(bad):
                with self.assertRaises(deps_check.PolicyError):
                    deps_check._targets({"targets": COUNTED_TARGETS + [bad]}, "w")


class CodeownersSemantics(unittest.TestCase):
    """CODEOWNERS is how a first-party member is protected, so its matching is pinned pattern by pattern (GitHub semantics)."""

    def m(self, pattern: str, path: str, strict: bool = True) -> bool:
        return deps_check._codeowners_match(pattern, path, strict=strict)

    def test_sw_20_star_and_question_mark_never_cross_a_slash(self) -> None:
        self.assertTrue(self.m("*.rs", "a.rs"))
        self.assertTrue(self.m("*.rs", "src/deep/a.rs"))  # no slash in the pattern: any depth
        self.assertFalse(self.m("/src/*.rs", "src/deep/a.rs"))
        self.assertTrue(self.m("/src/*.rs", "src/a.rs"))
        self.assertTrue(self.m("/a?c", "abc"))
        self.assertFalse(self.m("/a?c", "a/c"))
        self.assertFalse(self.m("/a?c", "ac"))

    def test_sw_21_a_slash_anywhere_anchors_the_pattern_to_the_root(self) -> None:
        self.assertTrue(self.m("docs/*", "docs/a.md"))
        self.assertFalse(self.m("docs/*", "x/docs/a.md"))
        self.assertTrue(self.m("docs", "x/docs/a.md"))  # no slash at all: any depth
        self.assertFalse(self.m("/docs", "x/docs/a.md"))
        self.assertTrue(self.m("/docs", "docs/a/b.md"))  # a name owns what is beneath it

    def test_sw_22_double_star_crosses_directories(self) -> None:
        self.assertTrue(self.m("/a/**", "a/b/c"))
        self.assertFalse(self.m("/a/**", "a"))
        self.assertFalse(self.m("/a/**", "a//b"))
        self.assertTrue(self.m("**/x", "x"))
        self.assertTrue(self.m("**/x", "a/b/x"))
        self.assertTrue(self.m("/a/**/b", "a/b"))
        self.assertTrue(self.m("/a/**/b", "a/x/y/b"))
        self.assertFalse(self.m("/a/**/b", "a/x/y/c"))

    def test_sw_23_a_trailing_slash_means_a_directory_and_what_is_inside_it(self) -> None:
        self.assertTrue(self.m("/docs/", "docs/a/b"))
        self.assertFalse(self.m("/docs/", "docs"))
        self.assertTrue(self.m("/docs/*/", "docs/x/y"))
        # GitHub: a wildcard final segment owns the direct files, and nothing deeper (strict); the broad reading owns more.
        self.assertFalse(self.m("/docs/*/", "docs/x/y/z"))
        self.assertTrue(self.m("/docs/*/", "docs/x/y/z", strict=False))
        self.assertFalse(self.m("/crates/*", "crates/app/src/x.rs"))
        self.assertTrue(self.m("/crates/*", "crates/app/src/x.rs", strict=False))
        self.assertTrue(self.m("/crates/app", "crates/app/src/x.rs"))
        self.assertFalse(self.m("/crates/a?p", "crates/app/src/x.rs"))  # `?` makes the last segment a wildcard too
        self.assertTrue(self.m("/crates/a?p", "crates/app"))

    def test_sw_24_syntax_github_rejects_matches_nothing(self) -> None:
        for bad in ("!/a/", "\\#x", "a//b", "", "/", "//"):
            with self.subTest(bad):
                self.assertIsNone(deps_check._codeowners_regex(bad, strict=True))
                self.assertFalse(self.m(bad, "a/b"))

    def test_sw_24b_every_character_of_a_pattern_that_is_not_a_wildcard_is_literal(self) -> None:
        for pattern, path, expect in (
            ("/crates/a.b", "crates/a.b", True),
            ("/crates/a.b", "crates/aXb", False),
            ("/crates/a+b", "crates/a+b", True),
            ("/crates/a+b", "crates/aab", False),
            ("/crates/a$", "crates/a$", True),
            ("/crates/a$", "crates/a", False),
            ("/crates/a(b", "crates/a(b", True),
            ("/crates/a(b", "crates/ab", False),
            ("/crates/a[b]", "crates/a[b]", True),  # GitHub does not support brackets: they are literal
            ("/crates/a[b]", "crates/ab", False),
            ("/crates/a|b", "crates/a|b", True),
            ("/crates/a|b", "crates/a", False),
            ("/crates/a^b", "crates/a^b", True),
            ("/crates/a\\b", "crates/a\\b", True),
            ("/crates/a{2}", "crates/a{2}", True),
            ("/crates/a{2}", "crates/aa", False),
        ):
            with self.subTest((pattern, path)):
                self.assertEqual(self.m(pattern, path), expect)
                self.assertEqual(self.m(pattern, path, strict=False), expect)

    def test_sw_25_paths_are_compared_without_a_leading_slash_and_as_a_whole(self) -> None:
        self.assertTrue(self.m("/crates/app/", "/crates/app/x"))
        self.assertTrue(self.m("/crates/app/", "crates/app/x"))
        self.assertFalse(self.m("/app/", "crates/app/x"))
        self.assertFalse(self.m("/crates/app", "crates/application/x"))

    def test_sw_26_the_last_matching_rule_wins_and_an_owner_less_rule_removes_ownership(self) -> None:
        owns = deps_check.codeowners_owns
        rules = [("/a/", ["@x"]), ("/a/b/", [])]
        self.assertTrue(owns(rules, "a/c"))
        self.assertFalse(owns(rules, "a/b/c"))
        self.assertTrue(owns([("/a/b/", []), ("/a/", ["@x"])], "a/b/c"))  # the later, broader rule wins
        self.assertFalse(owns(rules, "z/y"))  # nothing matches: not owned
        # A later rule that only the broad reading matches does not un-own a file when it has owners itself.
        self.assertTrue(owns([("*", ["@x"]), ("/a/*", ["@y"])], "a/b/deep/f"))
        self.assertFalse(owns([("/a/", [])], "a/x"))
        self.assertTrue(owns([("*", ["@x"])], "a/x"))
        # The broad reading of an owner-less rule can un-own a file the narrow reading would grant: fail closed.
        self.assertFalse(owns([("/a/*", ["@x"]), ("/a/b/*", [])], "a/b/deep/f"))
        self.assertTrue(owns([("/a/*", ["@x"]), ("/z/*", [])], "a/f"))

    def test_sw_27_the_file_is_read_from_the_first_location_that_exists_and_parsed_line_by_line(self) -> None:
        with tempfile.TemporaryDirectory(prefix="codeowners-") as tmp:
            repo = Path(tmp)
            self.assertIsNone(deps_check.load_codeowners(repo))
            for loc, owner in ((".github/CODEOWNERS", "@gh"), ("CODEOWNERS", "@root"), ("docs/CODEOWNERS", "@docs")):
                write(repo / loc, f"{owner}-only-line\n")
            for loc, expect in ((".github/CODEOWNERS", "@gh"), ("CODEOWNERS", "@root"), ("docs/CODEOWNERS", "@docs")):
                self.assertEqual(deps_check.load_codeowners(repo), [(f"{expect}-only-line", [])])
                (repo / loc).unlink()
            self.assertIsNone(deps_check.load_codeowners(repo))
            write(
                repo / ".github" / "CODEOWNERS",
                "# a comment line\n\n   \n\t \n   /a/   @x   @y   \n/b/ @z # trailing comment\n   # indented comment\n#/c/ @w\n\t/d/\n",
            )
            self.assertEqual(
                deps_check.load_codeowners(repo), [("/a/", ["@x", "@y"]), ("/b/", ["@z"]), ("/d/", [])]
            )

    def test_sw_28_a_member_is_covered_only_if_every_probe_and_every_real_file_is_owned(self) -> None:
        covers = deps_check.codeowners_covers
        self.assertTrue(covers([("/crates/app/", ["@x"])], "crates/app"))
        self.assertTrue(covers([("*", ["@x"])], "crates/app"))
        self.assertFalse(covers([("/crates/app/Cargo.toml", ["@x"])], "crates/app"))  # a new nested file would be unowned
        self.assertFalse(covers([("/crates/app/*.toml", ["@x"])], "crates/app"))  # the direct file only
        self.assertFalse(covers([("/crates/app/src/", ["@x"])], "crates/app"))  # the nested file only
        self.assertFalse(covers([("/crates/app/", ["@x"]), ("/crates/app/secret.rs", [])], "crates/app", ["crates/app/secret.rs"]))
        self.assertTrue(covers([("/crates/app/", ["@x"])], "crates/app", ["crates/app/ok.rs"]))
        self.assertTrue(covers([("/", ["@x"]), ("*", ["@x"])], ".", ["Cargo.toml"]))
        self.assertEqual(deps_check._codeowners_probes("."), ["Cargo.toml", "src/deps-check-probe/nested.rs"])
        self.assertEqual(deps_check._codeowners_probes(""), ["Cargo.toml", "src/deps-check-probe/nested.rs"])
        self.assertEqual(deps_check._codeowners_probes("crates/app/"), ["crates/app/Cargo.toml", "crates/app/src/deps-check-probe/nested.rs"])

    def test_sw_29_a_members_files_are_listed_without_build_output_and_never_through_a_symlink(self) -> None:
        with tempfile.TemporaryDirectory(prefix="members-") as tmp:
            repo = Path(tmp) / "repo"
            write(repo / "crates" / "app" / "Cargo.toml", "x = 1\n")
            write(repo / "crates" / "app" / "src" / "lib.rs", "//\n")
            for skipped in ("target", ".git", "node_modules"):
                write(repo / "crates" / "app" / skipped / "f.rs", "//\n")
            self.assertEqual(deps_check._member_files(repo, "crates/app"), ["crates/app/Cargo.toml", "crates/app/src/lib.rs"])
            self.assertEqual(deps_check._member_files(repo, "crates/missing"), [])
            outside = Path(tmp) / "outside"
            write(outside / "secret.rs", "//\n")
            (repo / "linked").symlink_to(outside, target_is_directory=True)
            self.assertEqual(deps_check._member_files(repo, "linked"), [])
            self.assertEqual(deps_check._member_files(repo, "."), sorted(deps_check._member_files(repo, ".")))
            self.assertIn("crates/app/Cargo.toml", deps_check._member_files(repo, "."))

    def test_sw_30_a_repository_without_codeowners_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gate-co-") as tmp:
            fx = Fixture(Path(tmp))
            (fx.repo / ".github" / "CODEOWNERS").unlink()
            rc, findings, out = fx.check("strict")
            self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
            self.assertTrue(any(f["code"] == "codeowners" and "no CODEOWNERS file" in f["message"] for f in findings), out)


YESTERDAY = "2026-12-16"  # the day before TODAY
EXC = (
    '[[exception]]\nname = "{name}"\nversion = "{ver}"\nchecksum = "{ck}"\nroot = "{root}"\nartifacts = {arts}\n'
    'scopes = ["runtime"]\nallowed_features = []\nreason = "fixture T2"\nruled_by = "test"\nexpires = {exp}'
)
PATCH_EXC = (
    '[[patch]]\nroot = "{root}"\nmanifest = "{manifest}"\npackage = "{package}"\nreason = "fixture"\nruled_by = "test"\nexpires = {exp}'
)


@unittest.skipIf(shutil.which("cargo") is None, "cargo is required for the gate-proof suite")
class ExceptionsAndSkips(unittest.TestCase):
    """T2 exceptions, [patch] exceptions and dated skips: what each one covers, to the day, and for which root only."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-gate-exc-")
        self.fx = Fixture(Path(self._tmp.name))
        # A second root in the registry: its entries must never act on the fixture root.
        roots = self.fx.policy / "roots.toml"
        roots.write_text(
            roots.read_text() + f'\n[[root]]\nid = "other"\nrepo = "fixture/other"\ntargets = {TARGETS_TOML}\nfirst_party = []\n'
        )
        self.fx.write_roots_and_budgets = lambda: None  # keep the two-root file

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def omega(self) -> None:
        self.fx.app_deps["omega"] = '"1"'
        self.fx.write_app()
        self.fx.lock()
        self.fx.budget = 4
        budgets = self.fx.policy / "budgets.toml"
        budgets.write_text(re.sub(r"(baseline|ceiling) = \d+", lambda m: f"{m.group(1)} = 4", budgets.read_text()))

    def exc(self, **kw) -> str:
        args = {"name": "omega", "ver": "1.0.0", "ck": pkgsum("omega", "1.0.0"), "root": "fixture", "arts": '["app"]', "exp": FUTURE}
        args.update(kw)
        return EXC.format(**args)

    def check(self) -> tuple[int, set[str], str]:
        self.fx.write_rulings()
        rc, findings, out = self.fx.check("strict")
        return rc, codes(findings), out

    def test_sw_40_an_exception_covers_exactly_its_crate_version_root_and_artifact(self) -> None:
        self.omega()
        self.fx.exceptions = [self.exc()]
        rc, found, out = self.check()
        self.assertEqual((rc, found), (0, set()), out)
        for label, kw in {
            "another crate": {"name": "gamma-x", "ck": pkgsum("gamma-x", "1.0.0")},
            "another version": {"ver": "9.9.9"},
            "another root": {"root": "other"},
        }.items():
            with self.subTest(label):
                self.fx.exceptions = [self.exc(**kw)]
                rc, found, out = self.check()
                self.assertEqual(rc, 1, out)
                self.assertIn("unlisted", found, out)
        with self.subTest("another artifact"):
            self.fx.exceptions = [self.exc(arts='["elsewhere"]')]
            rc, found, out = self.check()
            self.assertEqual((rc, found), (1, {"exception-scope"}), out)

    def test_sw_41_an_exception_is_good_through_its_last_day_and_only_for_its_own_root(self) -> None:
        self.omega()
        for exp, expect in ((TODAY, 0), (YESTERDAY, 1)):
            with self.subTest(exp):
                self.fx.exceptions = [self.exc(exp=exp)]
                rc, found, out = self.check()
                self.assertEqual(rc, expect, out)
                self.assertEqual(found, set() if not expect else {"exception-expired"}, out)
        with self.subTest("an expired exception of another root"):
            self.fx.exceptions = [self.exc(), self.exc(name="gamma-x", ck=pkgsum("gamma-x", "1.0.0"), root="other", exp=PAST)]
            rc, found, out = self.check()
            self.assertEqual((rc, found), (0, set()), out)

    def test_sw_42_an_exception_alongside_a_foundation_entry_adds_its_scopes_and_is_not_scoped_to_artifacts(self) -> None:
        self.omega()
        # Listed for build only, excepted for runtime: together they cover how the crate is used.
        self.fx.foundation.append(entry("omega", "1.0.0", ["build"], features=[]))
        self.fx.exceptions = [self.exc(arts='["elsewhere"]')]
        rc, found, out = self.check()
        self.assertEqual((rc, found), (0, set()), out)
        # Without the exception the runtime use is not listed.
        self.fx.exceptions = []
        rc, found, out = self.check()
        self.assertEqual((rc, found), (1, {"scope-unlisted"}), out)

    def test_sw_43_a_skip_is_good_through_its_last_day_and_only_for_its_own_root(self) -> None:
        self.fx.app_deps["delta"] = '"1"'  # delta -> gamma 2, alpha -> gamma 1
        self.fx.write_app()
        self.fx.lock()
        self.fx.budget = 5
        budgets = self.fx.policy / "budgets.toml"
        budgets.write_text(re.sub(r"(baseline|ceiling) = \d+", lambda m: f"{m.group(1)} = 5", budgets.read_text()))
        skip = '[[skip]]\nroot = "{root}"\nname = "gamma"\nversion = "1.0.0"\nreason = "fixture"\nexpires = {exp}'
        for exp, expect in ((TODAY, set()), (YESTERDAY, {"skip-expired"})):
            with self.subTest(exp):
                self.fx.skips = [skip.format(root="fixture", exp=exp)]
                rc, found, out = self.check()
                self.assertEqual(found, expect, out)
        with self.subTest("another root's skip neither clears nor expires here"):
            self.fx.skips = [skip.format(root="other", exp=FUTURE)]
            rc, found, out = self.check()
            self.assertEqual(found, {"duplicate-version"}, out)
            self.fx.skips = [skip.format(root="fixture", exp=FUTURE), skip.format(root="other", exp=PAST)]
            rc, found, out = self.check()
            self.assertEqual((rc, found), (0, set()), out)

    # -- [patch] and [replace] (DEP-5, DEP-2) ---------------------------------------------------------------------------

    def patch_in_manifest(self, table: str = "[patch.crates-io]\nunused-x = { path = \"patched/unused-x\" }\n") -> None:
        write(self.fx.repo / "patched" / "unused-x" / "Cargo.toml", '[package]\nname = "unused-x"\nversion = "1.0.0"\nedition = "2021"\n')
        write(self.fx.repo / "patched" / "unused-x" / "src" / "lib.rs", "// patched\n")
        with (self.fx.repo / "Cargo.toml").open("a") as fh:
            fh.write("\n" + table)
        self.fx.lock()

    def test_sw_44_a_patch_exception_matches_root_manifest_and_package_and_expires_by_the_day(self) -> None:
        self.patch_in_manifest()
        pe = lambda **kw: PATCH_EXC.format(**{"root": "fixture", "manifest": "Cargo.toml", "package": "unused-x", "exp": FUTURE, **kw})
        self.fx.patches = [pe()]
        rc, found, out = self.check()
        self.assertEqual((rc, found), (0, set()), out)
        self.fx.patches = [pe(exp=TODAY)]
        self.assertEqual(self.check()[:2], (0, set()))
        for label, kw in {"root": {"root": "other"}, "manifest": {"manifest": "crates/app/Cargo.toml"}, "package": {"package": "other-pkg"}}.items():
            with self.subTest(label):
                self.fx.patches = [pe(**kw)]
                rc, found, out = self.check()
                self.assertEqual((rc, found), (1, {"patch"}), out)
        self.fx.patches = [pe(exp=YESTERDAY)]
        self.fx.write_rulings()
        rc, findings, out = self.fx.check("strict")
        msgs = [f["message"] for f in findings if f["code"] == "exception-expired"]
        self.assertEqual(rc, 1, out)
        self.assertTrue(any("[patch] unused-x exception expired" in m for m in msgs), msgs)  # where it is used
        self.assertTrue(any(m.startswith("exceptions.toml patch unused-x in Cargo.toml expired") for m in msgs), msgs)  # per root

    def test_sw_45_an_expired_patch_exception_is_reported_even_when_nothing_uses_it(self) -> None:
        self.fx.patches = [PATCH_EXC.format(root="fixture", manifest="Cargo.toml", package="unused-x", exp=PAST)]
        rc, found, out = self.check()
        self.assertEqual((rc, found), (1, {"exception-expired"}), out)
        # Another root's expired entry is not this root's business.
        self.fx.patches = [PATCH_EXC.format(root="other", manifest="Cargo.toml", package="unused-x", exp=PAST)]
        self.assertEqual(self.check()[:2], (0, set()))

    def test_sw_46_replace_and_empty_patch_tables_are_overrides_too(self) -> None:
        write(self.fx.repo / "patched" / "alpha" / "Cargo.toml", '[package]\nname = "alpha"\nversion = "1.0.0"\nedition = "2021"\n')
        with (self.fx.repo / "Cargo.toml").open("a") as fh:
            fh.write('\n[replace]\n"alpha:1.0.0" = { path = "patched/alpha" }\n')
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, 1, out)
        self.assertTrue(any(f["code"] == "patch" and "[replace] overrides alpha:1.0.0" in f["message"] for f in findings), out)
        (self.fx.repo / "Cargo.toml").write_text(
            '[workspace]\nresolver = "2"\nmembers = ["crates/app"]\n\n[patch.crates-io]\n'
        )
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, 1, out)
        self.assertTrue(any(f["code"] == "patch" and "overrides <empty>" in f["message"] for f in findings), out)
        # An exception for the real package name covers [replace]; the placeholder name covers nothing.
        self.fx.patches = [PATCH_EXC.format(root="fixture", manifest="Cargo.toml", package="<empty>", exp=FUTURE)]
        self.fx.write_rulings()
        rc, findings, out = self.fx.check("strict")
        self.assertNotIn("patch", codes(findings), out)


@unittest.skipIf(shutil.which("git") is None, "git is required for the ratchet tests")
class RatchetClosure(unittest.TestCase):
    """What the budget ratchet refuses, case by case, including every way its base ref can be malformed or mistyped."""

    setUp, tearDown, ratchet, edit = Ratchet.setUp, Ratchet.tearDown, Ratchet.ratchet, Ratchet.edit

    def commit_budgets(self, text: str) -> str:
        self.budgets.write_text(text)
        _git(self.top, "add", "policy")
        _git(self.top, "commit", "-q", "-m", "budgets")
        return _git(self.top, "rev-parse", "HEAD")

    def test_sw_50_a_base_that_is_not_a_plain_ref_is_refused_before_git_is_asked(self) -> None:
        _git(self.top, "update-ref", "refs/heads/-x", self.base)  # a branch whose name looks like an option
        for bad in ("", "   ", "--all", "-x"):
            with self.subTest(repr(bad)):
                # `--base=<value>`: argparse would take a separate `--all` for an option of its own.
                proc = subprocess.run(
                    [sys.executable, str(CHECKER), "--policy-dir", str(self.top / "policy"), "ratchet", f"--base={bad}"],
                    capture_output=True, text=True, cwd=self.top,
                )
                self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
                self.assertIn("is not a git ref", proc.stderr)

    def test_sw_51_a_base_must_be_a_commit_not_just_an_object(self) -> None:
        for tree in (f"{self.base}^{{tree}}", f"{self.base}:policy/budgets.toml"):
            proc = self.ratchet(tree)
            self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, tree + proc.stdout + proc.stderr)
            self.assertIn("does not resolve to a commit", proc.stderr)
        self.assertEqual(self.ratchet(f"{self.base}^{{commit}}").returncode, deps_check.EXIT_OK)

    def test_sw_52_a_budgets_file_outside_a_git_work_tree_cannot_be_ratcheted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no-git-") as tmp:
            shutil.copytree(REPO_ROOT / "policy", Path(tmp) / "policy")
            proc = subprocess.run(
                [sys.executable, str(CHECKER), "--policy-dir", str(Path(tmp) / "policy"), "ratchet", "--base", "HEAD"],
                capture_output=True, text=True, cwd=tmp, env={**os.environ, "GIT_CEILING_DIRECTORIES": str(Path(tmp).parent)},
            )
            self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
            self.assertIn("not inside a git work tree", proc.stderr)

    def test_sw_53_a_base_budgets_file_that_cannot_be_trusted_is_a_policy_error(self) -> None:
        good = self.budgets.read_text()
        cases = {
            "unparseable": ("this is [not toml\n", "unparseable"),
            "artifact is not an array": ("schema = 1\nartifact = 5\n", "array of tables"),
            "artifact entry is not a table": ("schema = 1\nartifact = [1]\n", "not a table"),
            "duplicate id": (good + '\n[[artifact]]\nid = "benix"\nroot = "benixos"\npackage = "benix"\nbaseline = 1\nceiling = 1\n', "duplicate artifact id"),
            "ceiling is a string": (good.replace("ceiling = 29", 'ceiling = "29"'), "ceiling"),
            "privileged is a string": (good.replace("privileged = true", 'privileged = "true"'), "privileged"),
            "ceiling is a bool": (good.replace("ceiling = 29", "ceiling = true"), "ceiling"),
        }
        for label, (text, needle) in cases.items():
            with self.subTest(label):
                self.budgets.write_text(good)
                base = self.commit_budgets(text)
                self.budgets.write_text(good)
                proc = self.ratchet(base)
                self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
                self.assertIn(needle, proc.stderr)

    def test_sw_54_repointing_only_the_root_is_a_rename_too(self) -> None:
        self.edit('id = "venue-ctl"\nroot = "benixos"', 'id = "venue-ctl"\nroot = "identity-kit"')
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
        self.assertIn("that is a rename", proc.stdout)

    def test_sw_55_a_ruling_that_is_only_blanks_is_no_ruling(self) -> None:
        extra = '\n[[artifact]]\nid = "newbie"\nroot = "benixos"\npackage = "newbie"\nbaseline = 9\nceiling = 9\nruled_by = "   "\n'
        self.budgets.write_text(self.budgets.read_text() + extra)
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
        self.assertIn("newbie is new", proc.stdout)

    def test_sw_56_dropping_privilege_is_refused_only_for_an_artifact_that_had_it(self) -> None:
        # venue-ctl was never privileged: making benix privileged (false -> true) or leaving venue-ctl alone is fine.
        self.edit('id = "venue-ctl"\nroot = "benixos"\npackage = "venue-ctl"\n', 'id = "venue-ctl"\nroot = "benixos"\npackage = "venue-ctl"\nprivileged = true\n')
        self.assertEqual(self.ratchet(self.base).returncode, deps_check.EXIT_OK)

    def test_sw_57_a_ceiling_equal_to_the_base_passes_and_one_above_fails(self) -> None:
        self.assertEqual(self.ratchet(self.base).returncode, deps_check.EXIT_OK)
        self.edit("baseline = 29\nceiling = 29", "baseline = 30\nceiling = 30")
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS)
        self.assertIn("ceiling raised 29 -> 30", proc.stdout)

    def test_sw_58_the_artifact_budget_parser_refuses_a_ceiling_above_its_baseline_or_below_zero(self) -> None:
        parse = deps_check._parse_artifact
        base = {"id": "a", "root": "r", "package": "p"}
        self.assertEqual(parse({**base, "baseline": 3, "ceiling": 3}, "w").ceiling, 3)
        self.assertEqual(parse({**base, "baseline": 0, "ceiling": 0}, "w").ceiling, 0)
        self.assertEqual(parse({**base, "baseline": 5, "ceiling": 3}, "w").ceiling, 3)
        for baseline, ceiling, needle in ((3, 4, "exceeds baseline"), (-1, -1, "must be >= 0"), (0, -1, "must be >= 0")):
            with self.subTest((baseline, ceiling)):
                with self.assertRaises(deps_check.PolicyError) as ctx:
                    parse({**base, "baseline": baseline, "ceiling": ceiling}, "w")
                self.assertIn(needle, str(ctx.exception))
        self.assertEqual(parse({**base, "baseline": 1, "ceiling": 1, "ruled_by": "  someone  "}, "w").ruled_by, "someone")
        for bad in ({"baseline": True, "ceiling": 1}, {"baseline": 1, "ceiling": True}, {"baseline": 1, "ceiling": 1, "privileged": "false"}, {"baseline": 1, "ceiling": 1, "note": 5}):
            with self.assertRaises(deps_check.PolicyError):
                parse({**base, **bad}, "w")
        with self.assertRaises(deps_check.PolicyError) as ctx:
            parse({**base, "baseline": 1, "ceiling": 1, "x": 1}, "w")
        self.assertIn("unknown key", str(ctx.exception))
        with self.assertRaises(deps_check.PolicyError):
            parse({**base, "baseline": 1, "ceiling": 1, "package": "p\x00q"}, "w")
        with self.assertRaises(deps_check.PolicyError):
            parse({**base, "baseline": 1, "ceiling": 1, "features": ["a\nb"]}, "w")
        for key in ("id", "root"):
            with self.assertRaises(deps_check.PolicyError):
                parse({**base, key: "x\ty", "baseline": 1, "ceiling": 1}, "w")


@unittest.skipIf(shutil.which("cargo") is None, "cargo is required for the gate-proof suite")
class TargetBudget(unittest.TestCase):
    def test_sw_59_the_largest_target_decides_the_budget(self) -> None:
        with tempfile.TemporaryDirectory(prefix="deps-gate-tb-") as tmp:
            fx = Fixture(Path(tmp))
            with (fx.app_manifest).open("a") as fh:
                fh.write('\n[target.\'cfg(target_os = "macos")\'.dependencies]\nomega = "1"\n')
            fx.foundation.append(entry("omega", "1.0.0", ["runtime"], features=[]))
            fx.write_rulings()
            fx.lock()
            # Linux counts 3, macOS counts 4. A ceiling of 3 holds on Linux only.
            budgets = fx.policy / "budgets.toml"
            budgets.write_text(re.sub(r"baseline = \d+", "baseline = 4", budgets.read_text()))
            rc, findings, out = fx.check("strict")
            per = json.loads(out)["roots"][0]["artifacts"]["app"]
            self.assertEqual(per["per_target"], {
                "x86_64-unknown-linux-gnu": 3, "aarch64-unknown-linux-gnu": 3, "aarch64-apple-darwin": 4, "x86_64-apple-darwin": 4,
            })
            self.assertEqual(per["max"], 4)
            self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
            self.assertEqual(codes(findings), {"budget-exceeded"}, out)
            self.assertTrue(any("on aarch64-apple-darwin" in f["message"] or "on x86_64-apple-darwin" in f["message"] for f in findings), out)
            budgets.write_text(re.sub(r"ceiling = \d+", "ceiling = 4", budgets.read_text()))
            self.assertEqual(fx.check("strict")[0], deps_check.EXIT_OK)


class ClosureUnits(unittest.TestCase):
    """The small rules inside the checker, one by one, with no cargo."""

    def test_sw_60_a_native_ruling_matches_by_glob_and_by_version_list(self) -> None:
        rule = lambda name, versions=None: deps_check.NativeRule(name=name, reason="r", versions=versions)
        match = deps_check._native_match
        self.assertIsNotNone(match([rule("zlib*")], "zlibish-sys", "2.0.0"))  # a glob
        self.assertIsNone(match([rule("zlib*")], "other", "1.0.0"))
        self.assertIsNotNone(match([rule("ring", ["0.17.14"])], "ring", "0.17.14"))
        self.assertIsNone(match([rule("ring", ["0.17.14"])], "ring", "0.17.15"))  # another version is not ruled
        self.assertIsNone(match([rule("ring", [])], "ring", "0.17.14"))  # an empty list rules nothing
        self.assertIsNotNone(match([rule("ring")], "ring", "9.9.9"))  # no list: every version
        self.assertIsNone(match([rule("ring")], "ringo", "1.0.0"))
        self.assertEqual(match([rule("*"), rule("a")], "a", "1").name, "*")  # the first rule that matches
        # Names are case-sensitive, as crate names are on the registry.
        self.assertIsNone(match([rule("Ring")], "ring", "1"))
        self.assertIsNone(match([rule("ring")], "RING", "1"))
        self.assertIsNone(match([rule("ZLIB*")], "zlibish-sys", "1"))
        self.assertIsNotNone(match([rule("Ring")], "Ring", "1"))

    def test_sw_61_native_detection_by_name_links_build_dependencies_and_files(self) -> None:
        policy = _bare_policy()
        policy.native_detect_build_deps = ["cc", "cmake"]
        policy.native_source_extensions = [".c", ".S", ".a"]
        detect = deps_check._detect_native
        for name in ("zlib-sys", "zlib_sys"):
            info = deps_check.CrateInfo(name, "1.0.0", None, None)
            detect(policy, info, None, False)
            self.assertEqual(info.native_reasons, ["*-sys name"], name)
        info = deps_check.CrateInfo("zlib", "1.0.0", None, None)
        detect(policy, info, None, False)
        self.assertEqual(info.native_reasons, [])
        src = deps_check.CrateSource({"package": {"links": "z"}}, False, ["src/lib.rs", "x/a.c", "x/b.S", "lib/p.a"], True)
        detect(policy, info, src, False)
        self.assertEqual(info.native_reasons, ["links = 'z'"])
        detect(policy, info, src, True)
        self.assertEqual(info.native_reasons, ["links = 'z'", "3 C/asm/prebuilt file(s), e.g. x/a.c"])
        only_last = deps_check.CrateSource({}, False, ["lib/p.a"], True)
        detect(policy, info, only_last, True)
        self.assertEqual(info.native_reasons, ["1 C/asm/prebuilt file(s), e.g. lib/p.a"])
        info.build_dep_names = {"cmake", "serde"}
        detect(policy, info, None, False)
        self.assertEqual(info.native_reasons, ["build-dependency on cmake"])
        policy.native_source_extensions = []
        detect(policy, info, only_last, True)  # nothing to scan for: nothing found
        self.assertEqual(info.native_reasons, ["build-dependency on cmake"])

    def test_sw_62_a_crates_declared_build_dependencies_are_every_spelling_of_them(self) -> None:
        deps = deps_check._manifest_build_deps
        self.assertEqual(deps({"build-dependencies": {"cc": "1"}}), {"cc"})
        self.assertEqual(deps({"build_dependencies": {"cmake": "1"}}), {"cmake"})
        self.assertEqual(deps({"build-dependencies": {"x": {"package": "cc", "version": "1"}}}), {"cc"})  # renamed
        self.assertEqual(deps({"build-dependencies": {"cc": {"version": "1", "optional": True}}}), set())
        self.assertEqual(deps({"build-dependencies": {"cc": {"version": "1", "optional": False}}}), {"cc"})
        self.assertEqual(deps({"target": {"cfg(windows)": {"build-dependencies": {"cc": "1"}}}}), {"cc"})
        self.assertEqual(deps({"target": {"cfg(unix)": {"build_dependencies": {"cmake": "1"}}, "x": 5}}), {"cmake"})
        self.assertEqual(deps({"target": 5, "build-dependencies": []}), set())
        self.assertEqual(deps({"dependencies": {"cc": "1"}}), set())

    def test_sw_63_a_build_script_is_found_by_attribute_by_name_and_is_switched_off_by_false(self) -> None:
        has = deps_check._has_build_script
        self.assertFalse(has({"package": {}}, ["src/lib.rs"], ""))
        self.assertTrue(has({"package": {}}, ["src/lib.rs", "build.rs"], ""))
        self.assertTrue(has({"package": {"build": "custom/build_main.rs"}}, [], ""))
        self.assertFalse(has({"package": {"build": False}}, ["build.rs"], ""))
        self.assertTrue(has({"package": {"build": True}}, ["build.rs"], ""))
        self.assertFalse(has({}, [], ""))

    def test_sw_64_scopes_follow_build_proc_macro_and_dev_edges_down_the_tree(self) -> None:
        text = "\n".join(
            [
                "app v0.1.0 (/r/crates/app)|",
                "├── alpha v1.0.0|",
                "│   [build-dependencies]",
                "│   └── bd v1.0.0|",
                "│       ├── bdchild v1.0.0|",
                "│       │   └── bdgrand v1.0.0|",
                "│       └── bdmacro v1.0.0 (proc-macro)|",
                "│           └── bdmacchild v1.0.0|",
                "├── plain v1.0.0|",
                "└── macro-a v1.0.0 (proc-macro)|",
                "    ├── macchild v1.0.0|",
                "    │   └── macgrand v1.0.0|",
                "    └── macpath v1.0.0 (/r/crates/macpath)|",
                "[dev-dependencies]",
                "└── devonly v1.0.0|",
                "    └── devchild v1.0.0|",
                "        └── devgrand v1.0.0|",
            ]
        )
        scope = {n.name: n.scope for n in deps_check.parse_tree(_new_tree(text))}
        self.assertEqual(
            scope,
            {
                "app": "runtime", "alpha": "runtime", "bd": "build", "bdchild": "build", "bdgrand": "build",
                "bdmacro": "proc-macro", "bdmacchild": "build", "plain": "runtime", "macro-a": "proc-macro",
                "macchild": "build", "macgrand": "build", "macpath": "build", "devonly": "dev", "devchild": "dev", "devgrand": "dev",
            },
        )
        edge = {n.name: n.edge for n in deps_check.parse_tree(_new_tree(text))}
        self.assertEqual((edge["alpha"], edge["bd"], edge["bdchild"], edge["devonly"], edge["app"]), ("normal", "build", "normal", "dev", "root"))

    def test_sw_65_every_table_a_dependency_can_be_written_in_is_scanned(self) -> None:
        doc = {
            "dependencies": {"a": "1"}, "dev-dependencies": {"b": "1"}, "build-dependencies": {"c": "1"},
            "workspace": {"dependencies": {"d": "1"}}, "target": {"cfg(unix)": {"dependencies": {"e": "1"}, "build-dependencies": {"f": "1"}, "dev-dependencies": {"g": "1"}}, "x": 5},
        }
        self.assertEqual(
            [(t, sorted(v)) for t, v in deps_check._dep_tables(doc)],
            [("dependencies", ["a"]), ("dev-dependencies", ["b"]), ("build-dependencies", ["c"]), ("workspace.dependencies", ["d"]),
             ("target.cfg(unix).dependencies", ["e"]), ("target.cfg(unix).dev-dependencies", ["g"]), ("target.cfg(unix).build-dependencies", ["f"])],
        )
        self.assertEqual(list(deps_check._dep_tables({"workspace": 5, "dependencies": 5, "target": None})), [])

    def test_sw_65b_the_lock_entry_used_is_the_crates_io_one_and_otherwise_the_first(self) -> None:
        pick = deps_check._pick_lock
        git_a = deps_check.LockPkg("x", "1.0.0", "git+https://example.invalid/a.git#1", None)
        git_b = deps_check.LockPkg("x", "1.0.0", "git+https://example.invalid/b.git#2", None)
        reg = deps_check.LockPkg("x", "1.0.0", "registry+https://github.com/rust-lang/crates.io-index", "a" * 64)
        sparse = deps_check.LockPkg("x", "1.0.0", "sparse+https://index.crates.io/", "b" * 64)
        self.assertIsNone(pick([]))
        self.assertIs(pick([git_a, git_b]), git_a)
        self.assertIs(pick([git_b, git_a]), git_b)
        self.assertIs(pick([git_a, reg, git_b]), reg)
        self.assertIs(pick([git_a, git_b, sparse]), sparse)
        self.assertIs(pick([reg, sparse]), reg)
        self.assertIs(pick([sparse, reg]), sparse)
        self.assertIs(pick([git_a]), git_a)

    def test_sw_66_a_resolved_crate_from_git_or_a_foreign_registry_is_a_finding_by_its_source(self) -> None:
        policy = _bare_policy()
        root = deps_check.Root("r", "o/r", "Cargo.toml", "Cargo.lock", list(COUNTED_TARGETS), {})
        for source, code in (
            ("git+https://example.invalid/x.git#abc", "source-git"),
            ("registry+https://example.invalid/index", "source-registry"),
            ("sparse+https://example.invalid/index/", "source-registry"),
        ):
            found: list = []
            info = deps_check.CrateInfo("x", "1.0.0", source, "c" * 64)
            deps_check._check_crate(policy, root, info, found, TODAY_DATE)
            self.assertEqual([f.code for f in found if f.code.startswith("source")], [code], source)
        for source in (None, "registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"):
            found = []
            deps_check._check_crate(policy, root, deps_check.CrateInfo("x", "1.0.0", source, "c" * 64), found, TODAY_DATE)
            self.assertEqual([f.code for f in found if f.code.startswith("source")], [], source)
        self.assertEqual(deps_check.CRATES_IO_SOURCES, {"registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"})
        self.assertEqual(deps_check.CRATES_IO_INDEX, "https://github.com/rust-lang/crates.io-index")

    def test_sw_67_a_ruled_and_denied_crate_is_only_denied_and_an_unruled_native_crate_is_unruled(self) -> None:
        policy = _bare_policy()
        policy.foundation[("zz-sys", "1.0.0")] = deps_check.FoundationEntry("zz-sys", "1.0.0", "c" * 64, ["runtime"], False, [], "r", "o")
        policy.native_deny = [deps_check.NativeRule("zz-sys", "no")]
        root = deps_check.Root("r", "o/r", "Cargo.toml", "Cargo.lock", list(COUNTED_TARGETS), {})

        def run(deny: bool, allow: bool) -> set[str]:
            policy.native_deny = [deps_check.NativeRule("zz-sys", "no")] if deny else []
            policy.native_allow = [deps_check.NativeRule("zz-sys", "ok", forbid_build_dependencies=["cc"], forbid_features=["f"])] if allow else []
            info = deps_check.CrateInfo("zz-sys", "1.0.0", None, "c" * 64, scopes={"runtime"}, features={"f"}, build_dep_names={"cc"})
            info.native_reasons = ["*-sys name"]
            out: list = []
            deps_check._check_crate(policy, root, info, out, TODAY_DATE)
            return {f.code for f in out}

        self.assertEqual(run(deny=True, allow=False), {"native-denied"})
        self.assertEqual(run(deny=True, allow=True), {"native-denied"})
        self.assertEqual(run(deny=False, allow=False), {"native-unruled"})
        self.assertEqual(run(deny=False, allow=True), {"native-forbidden-build-dep", "native-forbidden-feature"})

    def test_sw_68_a_native_toml_ruling_needs_a_reason_and_only_an_allow_ruling_may_forbid_things(self) -> None:
        with tempfile.TemporaryDirectory(prefix="native-") as tmp:
            pol = Path(tmp) / "policy"
            shutil.copytree(REPO_ROOT / "policy", pol)
            native = pol / "native.toml"
            for label, text in {
                "blank reason": 'schema = 1\n[[allow]]\nname = "x"\nreason = "   "\n',
                "blank deny reason": 'schema = 1\n[[deny]]\nname = "x"\nreason = "   "\n',
                "deny with forbid_features": 'schema = 1\n[[deny]]\nname = "x"\nreason = "r"\nforbid_features = ["f"]\n',
                "deny with forbid_build_dependencies": 'schema = 1\n[[deny]]\nname = "x"\nreason = "r"\nforbid_build_dependencies = ["cc"]\n',
            }.items():
                with self.subTest(label):
                    native.write_text(text)
                    with self.assertRaises(deps_check.PolicyError):
                        deps_check.load_policy(pol)
            native.write_text('schema = 1\n[[allow]]\nname = "x"\nreason = "r"\nforbid_features = ["f"]\n[[deny]]\nname = "y"\nreason = "r"\n')
            policy = deps_check.load_policy(pol)
            self.assertEqual(policy.native_allow[0].forbid_features, ["f"])
            self.assertEqual(policy.native_deny[0].forbid_features, [])
            self.assertEqual(policy.native_deny[0].forbid_build_dependencies, [])


@unittest.skipIf(shutil.which("cargo") is None, "cargo is required for the gate-proof suite")
class ClosureFixtures(unittest.TestCase):
    """Cases that need a real fixture repository: the static scan of manifests and config, scopes, features, native code."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-gate-cf-")
        self.fx = Fixture(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_check(self) -> tuple[int, list[dict], str]:
        self.fx.write_rulings()
        return self.fx.check("strict")

    def set_budget(self, n: int) -> None:
        budgets = self.fx.policy / "budgets.toml"
        budgets.write_text(re.sub(r"(baseline|ceiling) = \d+", lambda m: f"{m.group(1)} = {n}", budgets.read_text()))

    # -- the static scan of every manifest (DEP-5, DEP-1) ----------------------------------------------------------------

    TABLES = {
        "dependencies": "[dependencies]",
        "dev-dependencies": "[dev-dependencies]",
        "build-dependencies": "[build-dependencies]",
        "workspace.dependencies": "[workspace.dependencies]",
        "target.cfg(unix).dependencies": "[target.'cfg(unix)'.dependencies]",
        "target.cfg(unix).build-dependencies": "[target.'cfg(unix)'.build-dependencies]",
    }

    def test_sw_70_a_git_or_registry_source_is_found_in_every_kind_of_dependency_table(self) -> None:
        for label, header in self.TABLES.items():
            with self.subTest(label):
                shutil.rmtree(self.fx.repo / "extra", ignore_errors=True)
                write(
                    self.fx.repo / "extra" / "Cargo.toml",
                    f'[package]\nname = "extra"\nversion = "0.1.0"\n\n{header}\n'
                    'g = { git = "https://example.invalid/g.git" }\nr = { version = "1", registry = "private" }\n'
                    'i = { version = "1", registry-index = "https://example.invalid/index" }\n',
                )
                rc, findings, out = self.run_check()
                self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
                msgs = [f["message"] for f in findings if f["code"] in ("source-git", "source-registry")]
                self.assertTrue(any(f"[{label}] g: git dependency" in m for m in msgs), msgs)
                self.assertTrue(any(f"[{label}] r: registry 'private'" in m for m in msgs), msgs)
                self.assertTrue(any(f"[{label}] i: registry 'https://example.invalid/index'" in m for m in msgs), msgs)

    def test_sw_71_a_git_key_is_a_git_dependency_even_next_to_a_path_and_a_version_string_is_never_misread(self) -> None:
        write(
            self.fx.repo / "extra" / "Cargo.toml",
            '[package]\nname = "extra"\nversion = "0.1.0"\n\n[dependencies]\n'
            'both = { git = "https://example.invalid/b.git", path = "../crates/app" }\n'
            'oddly-git = "git"\noddly-path = "path"\noddly-registry = "registry-index"\n',
        )
        rc, findings, out = self.run_check()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(sorted(f["code"] for f in findings if f["code"].startswith("source")), ["source-git"], out)
        self.assertNotIn("oddly", out)

    def test_sw_72_a_path_dependency_in_any_manifest_must_be_a_first_party_member(self) -> None:
        write(self.fx.repo / "extra" / "Cargo.toml", '[package]\nname = "extra"\nversion = "0.1.0"\n\n[dependencies]\ninside = { path = "../stray" }\noutside = { path = "../../outside" }\nmember = { path = "../crates/app" }\n')
        write(self.fx.repo / "stray" / "Cargo.toml", '[package]\nname = "stray"\nversion = "0.1.0"\n')
        rc, findings, out = self.run_check()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        by_code = {}
        for f in findings:
            by_code.setdefault(f["code"], []).append(f["message"])
        self.assertTrue(any("[dependencies] inside: path crate at stray is not on the CODEOWNERS-protected first-party list" in m for m in by_code["path-not-first-party"]), by_code)
        self.assertTrue(any("[dependencies] outside: path dependency" in m and "is outside the repository" in m for m in by_code["path-outside-repo"]), by_code)
        self.assertEqual(len(by_code["path-not-first-party"]), 1)  # the member is fine

    def test_sw_73_a_path_crate_in_the_resolved_graph_is_checked_where_it_resolves_too(self) -> None:
        write(self.fx.repo / "vendored" / "libfoo" / "Cargo.toml", '[package]\nname = "libfoo"\nversion = "0.1.0"\nedition = "2021"\n')
        write(self.fx.repo / "vendored" / "libfoo" / "src" / "lib.rs", "// vendored\n")
        self.fx.app_deps["libfoo"] = '{ path = "../../vendored/libfoo" }'
        self.fx.write_app()
        self.fx.lock()
        rc, findings, out = self.run_check()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertTrue(any(f["message"].startswith("resolved package libfoo: path crate at vendored/libfoo") for f in findings), out)

    def test_sw_73b_a_directory_whose_name_has_a_blank_in_it_is_not_the_first_party_member_it_looks_like(self) -> None:
        # A real directory `crates/foo ` is not `crates/foo`, and CODEOWNERS for `crates/foo` does not cover it either, so a
        # path dependency on it is vendored third-party code, whatever blank (space or tab) trails or leads its name.
        self.fx.first_party.append(("foo", "crates/foo"))
        self.fx.write_policy()
        names = {"crates/foo": True, "crates/foo ": False, "crates/foo\t": False, "crates/ foo": False, "crates/foo\n": False}
        deps = []
        for i, (name, _ok) in enumerate(names.items()):
            write(self.fx.repo / name / "Cargo.toml", f'[package]\nname = "m{i}"\nversion = "0.1.0"\n')
            deps.append(f"m{i} = {{ path = {json.dumps('../' + name)} }}")
        write(self.fx.repo / "extra" / "Cargo.toml", '[package]\nname = "extra"\nversion = "0.1.0"\n\n[dependencies]\n' + "\n".join(deps) + "\n")
        rc, findings, out = self.run_check()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        refused = sorted(f["crate"] for f in findings if f["code"] == "path-not-first-party")
        self.assertEqual(refused, sorted(n for n, ok in names.items() if not ok), out)
        # A tab or a newline in a name is also refused as a name (it can split a `cargo tree` line); a blank is not.
        self.assertEqual(codes(findings), {"path-not-first-party", "unsafe-path-name"}, out)
        self.assertEqual(sorted(f["crate"] for f in findings if f["code"] == "unsafe-path-name"), sorted(["crates/foo\n", "crates/foo\t"]), out)
        self.assertFalse(any(f["crate"] == "crates/foo" for f in findings), out)
        # The member itself, alone, is accepted.
        for name, ok in names.items():
            if not ok:
                shutil.rmtree(self.fx.repo / name)
        write(self.fx.repo / "extra" / "Cargo.toml", '[package]\nname = "extra"\nversion = "0.1.0"\n\n[dependencies]\nm0 = { path = "../crates/foo" }\n')
        self.assertEqual(self.run_check()[:2], (deps_check.EXIT_OK, []))

    def test_sw_74_cargo_config_keys_each_fail_and_an_ordinary_config_does_not(self) -> None:
        kinds = {
            "source": '[source.crates-io]\nreplace-with = "m"\n[source.m]\nregistry = "sparse+https://m.example.invalid/"\n',
            "patch": '[patch.crates-io]\nx = { path = "../x" }\n',
            "registries": '[registries.mine]\nindex = "sparse+https://m.example.invalid/"\n',
            "registry": '[registry]\ndefault = "mine"\n',
            "paths": 'paths = ["../x"]\n',
        }
        self.assertEqual(sorted(kinds), sorted(deps_check.FORBIDDEN_CONFIG_KEYS))
        for name in ("config.toml", "config"):
            for key, text in kinds.items():
                with self.subTest(f"{name} {key}"):
                    shutil.rmtree(self.fx.repo / ".cargo", ignore_errors=True)
                    write(self.fx.repo / ".cargo" / name, text)
                    rc, findings, out = self.run_check()
                    self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
                    msgs = [f["message"] for f in findings if f["code"] == "cargo-config"]
                    self.assertEqual(len(msgs), 1, out)
                    self.assertTrue(msgs[0].startswith(f".cargo/{name}: "), msgs)
                    self.assertIn("source replacement" if key == "source" else f"[{key}]", msgs[0])
        shutil.rmtree(self.fx.repo / ".cargo")
        write(self.fx.repo / ".cargo" / "config.toml", "[build]\njobs = 1\n[term]\ncolor = 'never'\n")
        self.assertEqual(self.run_check()[0], deps_check.EXIT_OK)
        # Only a .cargo directory's config counts: a file with that name elsewhere is not cargo's.
        write(self.fx.repo / "docs" / "config.toml", kinds["source"])
        write(self.fx.repo / "docs" / "config", kinds["patch"])
        self.assertEqual(self.run_check()[0], deps_check.EXIT_OK)
        # A config that cannot be read is a finding, not a pass.
        write(self.fx.repo / ".cargo" / "config.toml", "this is [not toml\n")
        rc, findings, out = self.run_check()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertTrue(any(f["code"] == "cargo-config" and "unreadable" in f["message"] for f in findings), out)

    def test_sw_75_build_output_and_vcs_directories_are_not_scanned_and_symlinks_are_not_followed(self) -> None:
        bad = '[package]\nname = "x"\nversion = "0.1.0"\n[dependencies]\ng = { git = "https://example.invalid/g.git" }\n'
        subprocess.run(["git", "init", "-q", str(self.fx.repo)], check=True)  # a `.git` that is not a repository is a finding
        for skipped in (".git", "target", "node_modules"):
            write(self.fx.repo / skipped / "Cargo.toml", bad)
            write(self.fx.repo / skipped / "deep" / "Cargo.lock", "this is [not toml\n")
            write(self.fx.repo / skipped / ".cargo" / "config.toml", '[source.x]\nregistry = "x"\n')
        self.assertEqual(self.run_check()[0], deps_check.EXIT_OK)
        # A directory symlink is not walked (and a symlinked guarded name is its own finding, tested elsewhere).
        write(self.fx.base / "elsewhere" / "inner" / "Cargo.toml", bad)
        (self.fx.repo / "linked").symlink_to(self.fx.base / "elsewhere", target_is_directory=True)
        rc, findings, out = self.run_check()
        self.assertEqual((rc, findings), (deps_check.EXIT_OK, []), out)
        # A symlinked config.toml is reported wherever it is; a `config` symlink only inside .cargo.
        write(self.fx.base / "elsewhere" / "c.toml", "[build]\n")
        (self.fx.repo / "docs").mkdir()
        (self.fx.repo / "docs" / "config.toml").symlink_to(self.fx.base / "elsewhere" / "c.toml")
        (self.fx.repo / "docs" / "config").symlink_to(self.fx.base / "elsewhere" / "c.toml")
        self.assertEqual(self.run_check()[0], deps_check.EXIT_OK)
        (self.fx.repo / ".cargo").mkdir()
        (self.fx.repo / ".cargo" / "config").symlink_to(self.fx.base / "elsewhere" / "c.toml")
        rc, findings, out = self.run_check()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual([f["message"].split(":")[0] for f in findings if f["code"] == "symlink"], [".cargo/config"], out)
        (self.fx.repo / ".cargo" / "config").unlink()
        (self.fx.repo / ".cargo" / "config.toml").symlink_to(self.fx.base / "elsewhere" / "c.toml")
        rc, findings, out = self.run_check()
        self.assertEqual([f["message"].split(":")[0] for f in findings if f["code"] == "symlink"], [".cargo/config.toml"], out)
        # A file that is a symlink is never read through by the scan (a symlinked manifest holding a git dependency).
        (self.fx.repo / ".cargo" / "config.toml").unlink()
        write(self.fx.base / "elsewhere" / "m.toml", bad)
        (self.fx.repo / "sub").mkdir()
        (self.fx.repo / "sub" / "Cargo.toml").symlink_to(self.fx.base / "elsewhere" / "m.toml")
        rc, findings, out = self.run_check()
        self.assertEqual(sorted(codes(findings)), ["symlink"], out)

    # -- scopes (DEP-1, DEP-6) ----------------------------------------------------------------------------------------------

    def test_sw_76_a_crate_listed_for_the_wrong_scope_is_scope_unlisted_whichever_scope_it_is_used_in(self) -> None:
        def relist(name: str, ver: str, scopes: list[str], **kw) -> None:
            self.fx.foundation = [e for e in self.fx.foundation if f'name = "{name}"' not in e]
            self.fx.foundation.append(entry(name, ver, scopes, **kw))

        for name, ver, listed, used in (
            ("devonly", "1.0.0", ["runtime"], "dev"),
            ("macro-a", "1.0.0", ["runtime"], "proc-macro"),
            ("alpha", "1.0.0", ["build"], "runtime"),
        ):
            with self.subTest(name):
                self.fx.foundation = list(CONTROL_FOUNDATION)
                relist(name, ver, listed, features=[])
                rc, findings, out = self.run_check()
                self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
                self.assertEqual(codes(findings), {"scope-unlisted"}, out)
                self.assertTrue(any(f"used in {used} scope" in f["message"] for f in findings), out)

    def test_sw_77_the_dependencies_of_a_build_dependency_are_build_scope_crates(self) -> None:
        # buildy's own build script is a build dependency; gamma is below it only when `omega` is added as its build dep.
        self.fx.app_build["buildy"] = '"1"'
        self.fx.write_app()
        self.fx.lock()
        self.fx.foundation.append(entry("buildy", "1.0.0", ["build"], build_script=True, features=[]))
        self.set_budget(4)
        self.assertEqual(self.run_check()[:2], (deps_check.EXIT_OK, []))
        # Another workspace member that is not an artifact: only the workspace closure sees its build dependency.
        write(self.fx.repo / "Cargo.toml", '[workspace]\nresolver = "2"\nmembers = ["crates/app", "crates/tool"]\n')
        write(
            self.fx.repo / "crates" / "tool" / "Cargo.toml",
            '[package]\nname = "tool"\nversion = "0.1.0"\nedition = "2021"\n[build-dependencies]\nomega = "1"\n',
        )
        write(self.fx.repo / "crates" / "tool" / "src" / "lib.rs", "//\n")
        write(self.fx.repo / "crates" / "tool" / "build.rs", "fn main() {}\n")
        self.fx.first_party.append(("tool", "crates/tool"))
        self.fx.lock()
        rc, findings, out = self.run_check()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertTrue(any(f["code"] == "unlisted" and "omega@1.0.0 (build scope)" in f["message"] for f in findings), out)

    def test_sw_78_a_build_script_a_listing_exception_or_manifest_names_is_declared_by_either(self) -> None:
        self.fx.app_build["buildy"] = '"1"'
        self.fx.write_app()
        self.fx.lock()
        self.set_budget(4)
        # Not listed: the exception declares build_script and nothing else does.
        exc = (
            '[[exception]]\nname = "buildy"\nversion = "1.0.0"\nchecksum = "{ck}"\nroot = "fixture"\nartifacts = ["app"]\n'
            'scopes = ["build"]\nbuild_script = {bs}\nallowed_features = []\nreason = "fixture"\nruled_by = "test"\nexpires = ' + FUTURE
        )
        self.fx.exceptions = [exc.format(ck=pkgsum("buildy", "1.0.0"), bs="true")]
        self.assertEqual(self.run_check()[:2], (deps_check.EXIT_OK, []))
        self.fx.exceptions = [exc.format(ck=pkgsum("buildy", "1.0.0"), bs="false")]
        rc, findings, out = self.run_check()
        self.assertEqual(codes(findings), {"build-script-unlisted"}, out)
        # Listed with the flag, and an exception without it: the listing declares it.
        self.fx.foundation.append(entry("buildy", "1.0.0", ["build"], build_script=True, features=[]))
        self.assertEqual(self.run_check()[:2], (deps_check.EXIT_OK, []))

    # -- privileged features (DEP-1/DEP-7) ----------------------------------------------------------------------------------

    def sighook_app(self, extra_target: str = "", features: str = '"channel"', artifact_feature: str = "") -> None:
        # sighook is the one vendored crate with features; `extended-siginfo-raw` pulls in its optional `cc` build dependency.
        text = (
            '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n'
            'alpha = "1"\nmacro-a = "1"\n'
            f'sighook = {{ version = "0.3.18", default-features = false, features = [{features}] }}\n{extra_target}\n'
            '[features]\ndefault = []\nextra = ["sighook/extended-siginfo-raw"]\n'
        )
        write(self.fx.app_manifest, text)
        self.fx.lock()

    def test_sw_79_features_an_artifact_enables_on_any_target_must_each_be_allowed(self) -> None:
        # `extended-siginfo-raw` is switched on for Linux targets only, so the last target measured does not carry it.
        self.sighook_app('[target.\'cfg(target_os = "linux")\'.dependencies]\nsighook = { version = "0.3.18", default-features = false, features = ["extended-siginfo-raw"] }\n')
        self.fx.foundation.append(entry("sighook", "0.3.18", ["runtime"], build_script=True, features=["channel"]))
        self.fx.foundation = [e for e in self.fx.foundation if 'name = "cc"' not in e] + [entry("cc", "1.0.0", ["build"], features=[])]
        self.fx.native_allow = ['[[allow]]\nname = "sighook"\nversions = ["0.3.18"]\nreason = "fixture ruling"']
        self.set_budget(5)
        rc, findings, out = self.run_check()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"features-unlisted"}, out)
        self.assertTrue(any("['extended-siginfo-raw']" in f["message"] for f in findings), out)
        # Allowing exactly what is enabled passes; allowing more than is enabled passes too (a subset check, not equality).
        for allowed in (["channel", "extended-siginfo-raw"], ["channel", "extended-siginfo-raw", "unused"]):
            self.fx.foundation = [e for e in self.fx.foundation if 'name = "sighook"' not in e] + [entry("sighook", "0.3.18", ["runtime"], build_script=True, features=allowed)]
            self.assertEqual(self.run_check()[:2], (deps_check.EXIT_OK, []), allowed)

    def test_sw_80_an_exception_and_a_listing_for_one_crate_use_the_listings_features(self) -> None:
        self.sighook_app()
        self.fx.foundation.append(entry("sighook", "0.3.18", ["runtime"], build_script=True, features=["channel"]))
        exc = (
            '[[exception]]\nname = "sighook"\nversion = "0.3.18"\nchecksum = "{ck}"\nroot = "fixture"\nartifacts = ["app"]\n'
            'scopes = ["runtime"]\nbuild_script = true\nallowed_features = []\nreason = "fixture"\nruled_by = "test"\nexpires = ' + FUTURE
        )
        self.fx.exceptions = [exc.format(ck=pkgsum("sighook", "0.3.18"))]
        self.set_budget(4)
        self.assertEqual(self.run_check()[:2], (deps_check.EXIT_OK, []))

    def test_sw_81_a_forbidden_feature_only_an_artifact_feature_turns_on_is_still_forbidden(self) -> None:
        # The workspace closure (default features) has no `extended-siginfo-raw`; the artifact's own `-F extra` does.
        self.sighook_app()
        self.fx.foundation.append(entry("sighook", "0.3.18", ["runtime"], build_script=True))
        self.fx.native_allow = ['[[allow]]\nname = "sighook"\nversions = ["0.3.18"]\nforbid_features = ["extended-siginfo-raw"]\nreason = "fixture no-C rule"']
        write(
            self.fx.policy / "budgets.toml",
            'schema = 1\n[[artifact]]\nid = "app"\nroot = "fixture"\npackage = "app"\nfeatures = ["extra"]\nprivileged = false\nbaseline = 5\nceiling = 5\n',
        )
        self.fx.foundation = [e for e in self.fx.foundation if 'name = "cc"' not in e] + [entry("cc", "1.0.0", ["build"], features=[])]
        rc, findings, out = self.run_check()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"native-forbidden-feature"}, out)

    # -- native code that only shows in what a crate ships or declares (DEP-2 T3) --------------------------------------------

    def test_sw_82_shipped_native_files_are_found_only_when_asked_and_by_every_listed_extension(self) -> None:
        self.fx.app_deps["prebuilt"] = '"1"'
        self.fx.write_app()
        self.fx.lock()
        self.fx.foundation.append(entry("prebuilt", "1.0.0", ["runtime"], features=[]))
        self.set_budget(4)
        self.assertEqual(self.run_check()[:2], (deps_check.EXIT_OK, []))  # no flag: not looked for
        self.fx.extra_args = ["--scan-native-sources"]
        rc, findings, out = self.run_check()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"native-unruled"}, out)
        self.assertTrue(any("1 C/asm/prebuilt file(s), e.g. lib/prebuilt.a" in f["message"] for f in findings), out)
        self.fx.native_allow = ['[[allow]]\nname = "prebuilt"\nversions = ["1.0.0"]\nreason = "fixture ruling"']
        self.assertEqual(self.run_check()[:2], (deps_check.EXIT_OK, []))

    def test_sw_83_a_build_dependency_on_cc_that_only_another_platform_uses_still_makes_a_crate_native(self) -> None:
        self.fx.app_deps["winnative"] = '"1"'
        self.fx.write_app()
        self.fx.lock()
        self.fx.foundation.append(entry("winnative", "1.0.0", ["runtime"], build_script=True, features=[]))
        self.set_budget(4)
        rc, findings, out = self.run_check()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"native-unruled"}, out)
        self.assertTrue(any("build-dependency on cc" in f["message"] for f in findings), out)

    def test_sw_84_a_ruled_and_denied_native_crate_shows_only_the_denial(self) -> None:
        self.fx.app_deps["zlibish-sys"] = '"1"'
        self.fx.write_app()
        self.fx.lock()
        self.set_budget(5)
        self.fx.native_deny = ['[[deny]]\nname = "zlibish-sys"\nreason = "fixture ban"']
        self.fx.native_allow = ['[[allow]]\nname = "zlibish-sys"\nforbid_build_dependencies = ["cc"]\nreason = "fixture ruling"']
        rc, findings, out = self.run_check()
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"native-denied"}, out)
        self.fx.native_deny = []
        rc, findings, out = self.run_check()
        self.assertEqual(codes(findings), {"native-forbidden-build-dep"}, out)
        self.fx.native_allow = []
        rc, findings, out = self.run_check()
        self.assertEqual(codes(findings), {"native-unruled"}, out)


class PolicyFiles(unittest.TestCase):
    """Every way a policy file can be malformed is a policy error (exit 2), and each valid edge is accepted."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-policy-files-")
        self.pol = Path(self._tmp.name) / "policy"
        self.pol.mkdir()
        # The smallest valid registry: one root and nothing else. Each case replaces one file.
        self.good = {"roots.toml": "schema = 1\n" + self.ROOT}
        for name in ("budgets.toml", "foundation.toml", "exceptions.toml", "skip.toml", "native.toml"):
            self.good[name] = "schema = 1\n"
        for fname, body in self.good.items():
            (self.pol / fname).write_text(body)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def load(self, name: str, text: str):
        for fname, body in self.good.items():
            (self.pol / fname).write_text(body)
        (self.pol / "first_party.toml").unlink(missing_ok=True)
        (self.pol / name).write_text(text)
        return deps_check.load_policy(self.pol)

    def refused(self, name: str, text: str, needle: str) -> None:
        with self.assertRaises(deps_check.PolicyError) as ctx:
            self.load(name, text)
        self.assertIn(needle, str(ctx.exception), text)

    ROOT = f'[[root]]\nid = "a"\nrepo = "o/a"\ntargets = {TARGETS_TOML}\nfirst_party = []\n'

    def test_sw_100_roots_and_budgets(self) -> None:
        for text, needle in (
            ("schema = 1\n", "no roots"),
            ("schema = 1\n[root]\n", "array of tables"),
            ("schema = 1\nroot = []\n", "no roots"),
            ("schema = 1\nx = 1\n" + self.ROOT, "unknown key"),
            ("schema = 1\n" + self.ROOT + self.ROOT, "duplicate root id"),
            ("schema = 1\n" + self.ROOT.replace("first_party = []\n", ""), "missing required key 'first_party'"),
            ("schema = 1\n" + self.ROOT.replace("first_party = []", "first_party = [1]"), "must be a table"),
            ("schema = 1\n" + self.ROOT.replace("first_party = []", 'first_party = [{ name = "x", path = "y", z = 1 }]'), "unknown key"),
            ("schema = 1\n" + self.ROOT.replace("first_party = []", 'first_party = [{ name = "x" }]'), "missing required key 'path'"),
            ("schema = 1\n" + self.ROOT.replace('repo = "o/a"', 'repo = "o/a"\nx = 1'), "unknown key"),
            ("schema = 2\n" + self.ROOT, "schema = 1"),
            ("this is [not toml", "TOMLDecodeError"),
        ):
            with self.subTest(text[:50]):
                self.refused("roots.toml", text, needle)
        ok = self.load("roots.toml", "schema = 1\n" + self.ROOT.replace("first_party = []", 'first_party = [{ name = "x", path = "\\\\a\\\\b\\\\" }]'))
        self.assertEqual(ok.roots["a"].first_party, {"a/b": "x"})  # backslashes and outer slashes are normalised
        self.assertEqual(self.load("roots.toml", "schema = 1\n" + self.ROOT.replace("first_party = []", 'first_party = [{ name = "x", path = "/" }]')).roots["a"].first_party, {".": "x"})
        one_root = "schema = 1\n" + self.ROOT
        art = '[[artifact]]\nid = "x"\nroot = "{root}"\npackage = "p"\nbaseline = 3\nceiling = 3\n'
        for text, needle in (
            ("schema = 1\n" + art.format(root="a") * 2, "duplicate artifact id"),
            ("schema = 1\n" + art.format(root="nope"), "unknown root"),
            ("schema = 1\n" + art.format(root="a").replace("baseline = 3\nceiling = 3", "baseline = 3\nceiling = 4"), "exceeds baseline"),
        ):
            with self.subTest(needle):
                self.refused("budgets.toml", text, needle)

    def test_sw_101_foundation_entries(self) -> None:
        e = lambda **kw: "schema = 1\n[[crate]]\n" + "\n".join(
            f"{k} = {json.dumps(v)}" for k, v in {"name": "a", "version": "1.0.0", "checksum": "a" * 64, "scopes": ["runtime"], "reason": "r", "owner": "o", **kw}.items() if v is not None
        ) + "\n"
        self.assertEqual(len(self.load("foundation.toml", e()).foundation), 1)
        self.assertEqual(self.load("foundation.toml", e(allowed_features=["a"])).foundation[("a", "1.0.0")].allowed_features, ["a"])
        for label, text, needle in (
            ("duplicate", e() + e()[len("schema = 1\n"):], "duplicate entry"),
            ("unknown top-level key", "schema = 1\nx = 1\n", "unknown key"),
            ("63 hex", e(checksum="a" * 63), "64 lowercase hex"),
            ("65 hex", e(checksum="a" * 65), "64 lowercase hex"),
            ("upper hex", e(checksum="A" * 64), "64 lowercase hex"),
            ("no checksum", e(checksum=None), "64 lowercase hex"),
            ("empty scopes", e(scopes=[]), "non-empty subset"),
            ("unknown scope", e(scopes=["runtime", "test"]), "non-empty subset"),
            ("scopes as a string", e(scopes="runtime"), "list of strings"),
            ("build_script as a string", e(build_script="yes"), "must be a boolean"),
            ("allowed_features as a string", e(allowed_features="a"), "list of strings"),
            ("unknown key", e(x=1), "unknown key"),
            ("no owner", e(owner=None), "missing required key 'owner'"),
            ("no reason", e(reason=None), "missing required key 'reason'"),
            ("version a number", e(version=1), "must be str"),
        ):
            with self.subTest(label):
                self.refused("foundation.toml", text, needle)

    def test_sw_102_exceptions_and_patch_exceptions(self) -> None:
        x = lambda **kw: "schema = 1\n[[exception]]\n" + "\n".join(
            f"{k} = {v}" for k, v in {
                "name": '"a"', "version": '"1.0.0"', "checksum": f'"{"a" * 64}"', "root": '"a"', "artifacts": '["app"]',
                "scopes": '["runtime"]', "reason": '"r"', "ruled_by": '"t"', "expires": "2027-01-01", **kw,
            }.items() if v is not None
        ) + "\n"
        self.assertEqual(len(self.load("exceptions.toml", x()).exceptions), 1)
        self.assertEqual(self.load("exceptions.toml", x(expires='"2027-01-01"')).exceptions[0].expires, __import__("datetime").date(2027, 1, 1))
        for label, text, needle in (
            ("blank reason", x(reason='"   "'), "reason must not be empty"),
            ("unknown root", x(root='"zz"'), "unknown root"),
            ("no artifacts", x(artifacts="[]"), "per artifact"),
            ("unknown key", x(x="1"), "unknown key"),
            ("bad date text", x(expires='"2027-01-01xyz"'), "ISO date"),
            ("datetime", x(expires="2027-01-01T00:00:00Z"), "ISO date"),
            ("no date", x(expires=None), "missing required key 'expires'"),
            ("no ruling", x(ruled_by=None), "missing required key 'ruled_by'"),
            ("not an array of tables", "schema = 1\nexception = 5\n", "array of tables"),
            ("unknown top key", "schema = 1\nx = 1\n", "unknown key"),
        ):
            with self.subTest(label):
                self.refused("exceptions.toml", text, needle)
        p = lambda **kw: "schema = 1\n[[patch]]\n" + "\n".join(
            f"{k} = {v}" for k, v in {"root": '"a"', "manifest": '"Cargo.toml"', "package": '"p"', "reason": '"r"', "ruled_by": '"t"', "expires": "2027-01-01", **kw}.items()
        ) + "\n"
        self.assertEqual(self.load("exceptions.toml", p(manifest='"\\\\crates\\\\app\\\\Cargo.toml"')).patches[0].manifest, "crates/app/Cargo.toml")
        for label, text, needle in (("blank reason", p(reason='"  "'), "reason must not be empty"), ("unknown key", p(x="1"), "unknown key")):
            with self.subTest("patch " + label):
                self.refused("exceptions.toml", text, needle)

    def test_sw_103_native_and_skip_files(self) -> None:
        for label, text, needle in (
            ("native unknown top key", "schema = 1\nx = 1\n", "unknown key"),
            ("native unknown detect key", 'schema = 1\n[detect]\nx = []\n', "unknown key"),
            ("native versions not a list", 'schema = 1\n[[allow]]\nname = "x"\nreason = "r"\nversions = "1"\n', "list of strings"),
            ("native allow unknown key", 'schema = 1\n[[allow]]\nname = "x"\nreason = "r"\nx = 1\n', "unknown key"),
            ("native no name", 'schema = 1\n[[allow]]\nreason = "r"\n', "missing required key 'name'"),
        ):
            with self.subTest(label):
                self.refused("native.toml", text, needle)
        sk = lambda **kw: "schema = 1\n[[skip]]\n" + "\n".join(
            f"{k} = {v}" for k, v in {"name": '"g"', "version": '"1.0.0"', "root": '"a"', "reason": '"r"', "expires": "2027-01-01", **kw}.items()
        ) + "\n"
        self.assertEqual(self.load("skip.toml", sk()).skips[0].expires.isoformat(), "2027-01-01")
        for label, text, needle in (
            ("unknown root", sk(root='"zz"'), "unknown root"),
            ("blank reason", sk(reason='"  "'), "reason must not be empty"),
            ("unknown key", sk(x="1"), "unknown key"),
            ("bad date", sk(expires='"soon"'), "ISO date"),
            ("datetime", sk(expires="2027-01-01T00:00:00Z"), "ISO date"),
            ("date with a tail", sk(expires='"2027-01-01xyz"'), "ISO date"),
        ):
            with self.subTest("skip " + label):
                self.refused("skip.toml", text, needle)

    def test_sw_104_small_validators_have_exact_edges(self) -> None:
        self.assertEqual(deps_check._checksum("f" * 64, "w"), "f" * 64)
        for bad in ("f" * 63, "f" * 65, "F" * 64, "g" * 64, ("f" * 64) + "\n", 5, None):
            with self.assertRaises(deps_check.PolicyError):
                deps_check._checksum(bad, "w")
        self.assertEqual(deps_check._scopes({"scopes": ["dev", "build"]}, "w"), ["dev", "build"])
        for bad in ([], ["x"], ["runtime", "x"]):
            with self.assertRaises(deps_check.PolicyError):
                deps_check._scopes({"scopes": bad}, "w")
        self.assertEqual(deps_check._str_list({}, "k", "w", default=["d"]), ["d"])
        default = ["d"]
        self.assertIsNot(deps_check._str_list({}, "k", "w", default=default), default)
        with self.assertRaises(deps_check.PolicyError):
            deps_check._str_list({}, "k", "w")
        with self.assertRaises(deps_check.PolicyError):
            deps_check._str_list({"k": "a"}, "k", "w")
        with self.assertRaises(deps_check.PolicyError):
            deps_check._str_list({"k": ["a", 1]}, "k", "w")
        self.assertEqual(deps_check._opt_str({}, "k", "w", "dflt"), "dflt")
        with self.assertRaises(deps_check.PolicyError):
            deps_check._opt_str({"k": 5}, "k", "w")
        with self.assertRaises(deps_check.PolicyError):
            deps_check._req({"k": "x"}, "k", int, "w")
        with self.assertRaises(deps_check.PolicyError):
            deps_check._req({"k": True}, "k", int, "w")
        self.assertIs(deps_check._req({"k": True}, "k", bool, "w"), True)
        self.assertIs(deps_check._bool({}, "k", "w", True), True)
        for bad in ("false", 0, 1, None):
            with self.assertRaises(deps_check.PolicyError):
                deps_check._bool({"k": bad}, "k", "w")
        D = __import__("datetime")
        self.assertEqual(deps_check._date("2027-01-31", "w"), D.date(2027, 1, 31))
        self.assertEqual(deps_check._date(D.date(2027, 1, 31), "w"), D.date(2027, 1, 31))
        for bad in ("2027-01-31xyz", "2027-13-01", "", 5, D.datetime(2027, 1, 31), "2027-01-31T00:00:00"):
            with self.assertRaises(deps_check.PolicyError):
                deps_check._date(bad, "w")
        for ok in ("a b", "a\x7fb", "é", 5, None):
            deps_check._no_control(ok, "w")
        for bad in ("a\x00b", "a\x1fb", "a\nb", "a\tb"):
            with self.assertRaises(deps_check.PolicyError):
                deps_check._no_control(bad, "w")
        with self.assertRaises(deps_check.PolicyError):
            deps_check._only({"a": 1, "b": 2}, {"a"}, "w")
        deps_check._only({"a": 1}, {"a", "b"}, "w")
        self.assertEqual(deps_check._tables({}, "t", "w"), [])
        for bad in ({"t": {}}, {"t": {"x": 1}}, {"t": [1]}, {"t": "x"}, {"t": [{}, 1]}):
            with self.assertRaises(deps_check.PolicyError):
                deps_check._tables(bad, "t", "w")
        self.assertEqual(deps_check._norm_rel("\\a\\b\\"), "a/b")
        self.assertEqual(deps_check._norm_rel("  a/b/  "), "a/b")
        self.assertEqual(deps_check._norm_rel("/"), ".")
        self.assertEqual(deps_check._norm_rel(""), ".")

    def test_sw_105_a_checked_in_date_is_read_in_utc_and_the_environment_can_pin_it(self) -> None:
        D = __import__("datetime")
        self.assertEqual(deps_check._today("2027-02-03"), D.date(2027, 2, 3))
        with unittest.mock.patch.dict(os.environ, {"DEPS_CHECK_TODAY": "2026-05-06"}):
            self.assertEqual(deps_check._today(None), D.date(2026, 5, 6))
            self.assertEqual(deps_check._today("2027-02-03"), D.date(2027, 2, 3))  # the flag wins
        env = {k: v for k, v in os.environ.items() if k != "DEPS_CHECK_TODAY"}
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(deps_check._today(None), D.datetime.now(D.timezone.utc).date())

    def test_sw_106_a_dangling_first_party_list_is_not_the_same_as_no_list(self) -> None:
        self.assertEqual(self.load("native.toml", "schema = 1\n").first_party_crates, {})
        (self.pol / "first_party.toml").symlink_to(Path(self._tmp.name) / "nowhere.toml")
        with self.assertRaises(deps_check.PolicyError) as ctx:
            deps_check.load_policy(self.pol)
        self.assertIn("policy file missing", str(ctx.exception))

    def test_sw_107_first_party_names_have_exact_limits_and_one_spelling_per_crate(self) -> None:
        def fp(*names, repo="private"):
            return first_party_toml(list(names), repo=repo)

        for name in ("a" * 64, "a" + "-" * 62 + "b", "a_b-c9", "a", "ab", "a9", "a-9"):
            self.assertEqual(set(self.load("first_party.toml", fp(name)).first_party_crates), {name})
        for name in ("a" * 65, "a" + "-" * 63, "a-", "a_", "ab-", "9a", "-a", "A", "a*", "a?b", "a b", "a.b", "", "a\n", "é"):
            with self.subTest(name):
                self.refused("first_party.toml", fp(name), "exact crate name")
        self.refused("first_party.toml", fp("a-b", "a_b"), "same crate name")
        self.refused("first_party.toml", fp("a_b", "a-b"), "same crate name")
        self.refused("first_party.toml", fp("a", "a"), "duplicate crate")
        self.refused("first_party.toml", fp("a-b", "a-b"), "duplicate crate")
        for repo in ("o/r", "o.x/r-y_z.git", "private"):
            self.assertEqual(self.load("first_party.toml", fp("a", repo=repo)).first_party_crates["a"].repo, repo)
        for repo in ("", "o", "/r", "o/", "o/r/s", ".o/r", "o/.r", "o r/x", "Private/", "o/r\n"):
            with self.subTest(repo):
                self.refused("first_party.toml", fp("a", repo=repo), "plain <owner>/<name> slug")
        self.refused("first_party.toml", fp("a").replace(TEAM, "github:slash-builder:crate"), "owner_team must be")
        self.refused("first_party.toml", fp("a").replace(TEAM, TEAM + "x"), "owner_team must be")
        self.refused("first_party.toml", fp("a") + "x = 1\n", "unknown key")  # inside the last entry
        self.refused("first_party.toml", fp("a").replace("schema = 1\n", "schema = 1\nx = 1\n", 1), "unknown key")  # top level
        self.refused("first_party.toml", fp("a").replace('repo = "private"\n', 'repo = "private"\nx = 1\n'), "unknown key")

    def test_sw_108_the_owner_allowlist_takes_exact_lowercase_logins_of_the_right_length_and_shape(self) -> None:
        def teams(*extra):
            return first_party_toml(["a"], teams=(TEAM, *extra))

        for ok in ("github:o:t", "github:" + "a" * 39 + ":t", "github:o:" + "t" * 64, "github:o-x:t_c-d", "github:0:0"):
            with self.subTest(ok):
                self.assertIn(ok, self.load("first_party.toml", teams(ok)).first_party_owners.teams)
        for bad in (
            "gitlab:o:t", "github:O:t", "github:o:T", "GITHUB:o:t", "github:o", "github::t", "github:o:t:x", "github:-o:t",
            "github:o:-t", "github:o:_t", "github:" + "a" * 40 + ":t", "github:o:" + "t" * 65, "github:o:t ", "github:o: t",
            "github:o:t*", "github:*:t", "", "x",
        ):
            with self.subTest(bad):
                self.refused("first_party.toml", teams(bad), "must be one exact lowercase team login")
        for ok in ("a", "a-b", "a" * 39, "0a", "a--b"):
            with self.subTest(ok):
                self.assertIn(ok, self.load("first_party.toml", first_party_toml(["a"], users=(ok,))).first_party_owners.users)
        for bad in ("A", "-a", "a-", "a b", "", "a*", "a" * 40, "a_b", "a\n", " a"):
            with self.subTest(bad):
                self.refused("first_party.toml", first_party_toml(["a"], users=(bad,)), "must be one exact lowercase user login")
        self.refused("first_party.toml", first_party_toml(["a"], users=("a", "a")), "duplicate user login")
        self.refused("first_party.toml", first_party_toml(["a"], teams=(TEAM, TEAM)), "duplicate team login")
        self.refused("first_party.toml", first_party_toml(["a"], allowlist=False), "missing")
        self.refused("first_party.toml", first_party_toml(["a"], allowlist=False).replace("schema = 1\n", 'schema = 1\nallowed_owner_teams = ["%s"]\n' % TEAM), "allowed_owner_users: missing")
        self.refused("first_party.toml", first_party_toml(["a"]).replace(f'allowed_owner_teams = ["{TEAM}"]', f'allowed_owner_teams = "{TEAM}"'), "must be a list")
        self.refused("first_party.toml", first_party_toml(["a"]).replace(f'allowed_owner_teams = ["{TEAM}"]', "allowed_owner_teams = [1]"), "must be a list")
        self.refused("first_party.toml", first_party_toml(["a"], teams=("github:o:t",)), "is not in allowed_owner_teams")
        self.refused("first_party.toml", first_party_toml(["a"]).replace("schema = 1\n", "schema = 1\nx = 1\n", 1), "unknown key")
        self.assertEqual(self.load("first_party.toml", first_party_toml(["a"])).first_party_owners.users, (USER,))
        self.assertEqual(self.load("first_party.toml", first_party_toml(["a"], users=())).first_party_owners.users, ())

    def test_sw_109_the_native_detect_lists_come_from_the_file_and_fall_back_to_the_defaults(self) -> None:
        both = 'schema = 1\n[detect]\nbuild_dependencies = ["only-this"]\nsource_extensions = [".z"]\n'
        policy = self.load("native.toml", both)
        self.assertEqual((policy.native_detect_build_deps, policy.native_source_extensions), (["only-this"], [".z"]))
        policy = self.load("native.toml", "schema = 1\n")
        self.assertEqual((policy.native_detect_build_deps, policy.native_source_extensions), (list(deps_check.DEFAULT_NATIVE_BUILD_DEPS), []))
        policy = self.load("native.toml", 'schema = 1\n[detect]\nbuild_dependencies = []\n')
        self.assertEqual(policy.native_detect_build_deps, [])


def _crate_tarball(path: Path, name: str, ver: str, files: dict[str, str]) -> str:
    import io
    import tarfile

    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tf:
        for rel, text in {"Cargo.toml": f'[package]\nname = "{name}"\nversion = "{ver}"\n', **files}.items():
            data = text.encode()
            info = tarfile.TarInfo(f"{name}-{ver}/{rel}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return hashlib.sha256(path.read_bytes()).hexdigest()


class SourceReading(unittest.TestCase):
    """How a registry crate's source is found and verified against the Cargo.lock checksum (DEP-1), without cargo."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-source-")
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def vendored(self, name="c", ver="1.0.0", package_in_json=True, json_text=None, checksum="a" * 64) -> Path:
        d = self.base / "vendor" / f"{name}-{ver}"
        write(d / "Cargo.toml", f'[package]\nname = "{name}"\nversion = "{ver}"\nbuild = "build.rs"\n')
        write(d / "build.rs", "fn main() {}\n")
        write(d / "src" / "lib.rs", "//\n")
        if json_text is not None:
            (d / ".cargo-checksum.json").write_text(json_text)
        elif package_in_json:
            (d / ".cargo-checksum.json").write_text(json.dumps({"files": {}, "package": checksum}))
        return self.base / "vendor"

    def test_sw_110_a_vendored_crate_is_verified_by_the_package_checksum_in_its_own_json(self) -> None:
        read = deps_check.read_crate_source
        v = self.vendored()
        src = read("c", "1.0.0", "a" * 64, v)
        self.assertTrue(src.verified_checksum)
        self.assertTrue(src.has_build_script)
        self.assertEqual(src.files, [".cargo-checksum.json", "Cargo.toml", "build.rs", "src/lib.rs"])
        self.assertFalse(read("c", "1.0.0", "b" * 64, v).verified_checksum)  # a different checksum
        self.assertFalse(read("c", "1.0.0", None, v).verified_checksum)  # the lock has none
        self.assertIsNone(read("c", "2.0.0", "a" * 64, v))  # not there at that version
        self.assertIsNone(read("zz", "1.0.0", "a" * 64, v))
        # Without the json, or with a json that names no package, the checksum is not verified, even if the lock has none.
        (v / "c-1.0.0" / ".cargo-checksum.json").write_text(json.dumps({"files": {}}))
        self.assertFalse(read("c", "1.0.0", None, v).verified_checksum)
        self.assertFalse(read("c", "1.0.0", "a" * 64, v).verified_checksum)
        (v / "c-1.0.0" / ".cargo-checksum.json").unlink()
        self.assertFalse(read("c", "1.0.0", "a" * 64, v).verified_checksum)
        self.assertFalse(read("c", "1.0.0", None, v).verified_checksum)
        for junk in ("not json", "[]", '"x"', '{"package": 5}'):
            (v / "c-1.0.0" / ".cargo-checksum.json").write_text(junk)
            self.assertFalse(read("c", "1.0.0", "a" * 64, v).verified_checksum, junk)
        # A manifest that cannot be read is an unverifiable crate, not a missing one and not a good one.
        (v / "c-1.0.0" / "Cargo.toml").write_text("this is [not toml\n")
        unreadable = read("c", "1.0.0", "a" * 64, v)
        self.assertEqual((unreadable.manifest, unreadable.verified_checksum, unreadable.files), ({}, False, []))

    def test_sw_110b_a_stale_versioned_vendor_directory_is_skipped_for_the_unversioned_one(self) -> None:
        read = deps_check.read_crate_source
        v = self.base / "vendor"
        # `foo-1.0.1/` holds an older manifest (1.0.0): it is not foo 1.0.1 and must not be read as it. `foo/` is.
        write(v / "foo-1.0.1" / "Cargo.toml", '[package]\nname = "foo"\nversion = "1.0.0"\n')
        (v / "foo-1.0.1" / ".cargo-checksum.json").write_text(json.dumps({"files": {}, "package": "a" * 64}))
        write(v / "foo" / "Cargo.toml", '[package]\nname = "foo"\nversion = "1.0.1"\nbuild = "build.rs"\n')
        write(v / "foo" / "build.rs", "fn main() {}\n")
        (v / "foo" / ".cargo-checksum.json").write_text(json.dumps({"files": {}, "package": "b" * 64}))
        src = read("foo", "1.0.1", "b" * 64, v)
        self.assertEqual(src.manifest["package"]["version"], "1.0.1")
        self.assertTrue(src.verified_checksum)
        self.assertTrue(src.has_build_script)
        self.assertIn("build.rs", src.files)
        self.assertFalse(read("foo", "1.0.1", "a" * 64, v).verified_checksum)  # the stale directory's checksum is not used
        # With only the stale directory there is nothing for 1.0.1; and a directory of the right version is used first.
        shutil.rmtree(v / "foo")
        self.assertIsNone(read("foo", "1.0.1", "a" * 64, v))
        write(v / "foo-1.0.0" / "Cargo.toml", '[package]\nname = "foo"\nversion = "1.0.0"\n')
        self.assertEqual(read("foo", "1.0.0", None, v).manifest["package"]["version"], "1.0.0")
        write(v / "bar" / "Cargo.toml", '[package]\nname = "bar"\nversion = "2.0.0"\n')
        self.assertIsNone(read("bar", "1.0.0", None, v))
        write(v / "baz" / "Cargo.toml", "[package]\n")  # no version at all
        self.assertIsNone(read("baz", "1.0.0", None, v))
        write(v / "qux" / "Cargo.toml", "package = 5\n")
        self.assertIsNone(read("qux", "1.0.0", None, v))

    def test_sw_111_a_cached_crate_file_is_verified_by_its_own_sha256(self) -> None:
        home = self.base / "cargo-home"
        crate = home / "registry" / "cache" / "index-1" / "c-1.0.0.crate"
        ck = _crate_tarball(crate, "c", "1.0.0", {"build.rs": "fn main() {}\n", "src/lib.rs": "//\n"})
        with unittest.mock.patch.dict(os.environ, {"CARGO_HOME": str(home)}):
            read = deps_check.read_crate_source
            src = read("c", "1.0.0", ck, None)
            self.assertTrue(src.verified_checksum)
            self.assertTrue(src.has_build_script)
            self.assertEqual(src.files, ["Cargo.toml", "build.rs", "src/lib.rs"])
            self.assertEqual(src.manifest["package"]["name"], "c")
            self.assertFalse(read("c", "1.0.0", "0" * 64, None).verified_checksum)
            self.assertFalse(read("c", "1.0.0", None, None).verified_checksum)
            self.assertIsNone(read("c", "2.0.0", ck, None))
            crate.write_bytes(b"not a tarball")
            broken = read("c", "1.0.0", ck, None)
            self.assertEqual((broken.manifest, broken.verified_checksum), ({}, False))
        with unittest.mock.patch.dict(os.environ, {"CARGO_HOME": str(self.base / "empty")}):
            self.assertIsNone(deps_check.read_crate_source("c", "1.0.0", ck, None))

    ROOT = f'[[root]]\nid = "r"\nrepo = "o/r"\ntargets = {TARGETS_TOML}\nfirst_party = [{{ name = "app", path = "crates/app" }}]\n'

    def analyse(self, tree: str, lock: str, *, vendor: Path | None = None, cache: Path | None = None) -> set[str]:
        repo = self.base / "repo"
        write(repo / "Cargo.lock", lock)
        write(repo / "Cargo.toml", "[workspace]\n")
        write(repo / ".github" / "CODEOWNERS", "* @x\n")
        write(repo / "crates" / "app" / "Cargo.toml", "x = 1\n")
        pol = self.base / "policy"
        for name in ("budgets", "foundation", "exceptions", "skip", "native"):
            write(pol / f"{name}.toml", "schema = 1\n")
        write(pol / "roots.toml", "schema = 1\n" + self.ROOT)
        policy = deps_check.load_policy(pol)
        text = tree.replace("{repo}", str(repo.resolve()))
        with unittest.mock.patch.object(deps_check, "run_cargo_tree", side_effect=lambda *a, **k: deps_check.parse_tree(_new_tree(text))):
            with unittest.mock.patch.dict(os.environ, {"CARGO_HOME": str(cache or self.base / "no-cache")}):
                res = deps_check.analyse_root(policy, policy.roots["r"], repo, today=TODAY_DATE, vendor_dir=vendor)
        self.found = res.findings
        return {f.code for f in res.findings} - {"unlisted"}

    LOCK = (
        'version = 3\n\n[[package]]\nname = "c"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
        'checksum = "{ck}"\n'
    )
    TREE = "app v0.1.0 ({repo}/crates/app)|\n└── c v1.0.0|\n"

    def test_sw_112_a_crate_whose_source_cannot_be_read_or_checked_is_a_finding(self) -> None:
        lock = self.LOCK.format(ck="a" * 64)
        self.assertEqual(self.analyse(self.TREE, lock), {"source-unavailable"})
        self.assertTrue(any(f.crate == "c@1.0.0" and "not in the offline cache" in f.message for f in self.found))
        # Present and matching: nothing to say. Present with another checksum: a mismatch.
        v = self.vendored()
        self.assertEqual(self.analyse(self.TREE, lock, vendor=v), set())
        self.assertEqual(self.analyse(self.TREE, self.LOCK.format(ck="b" * 64), vendor=v), {"checksum-mismatch"})
        self.assertTrue(any("does not match the Cargo.lock checksum" in f.message for f in self.found))

    def test_sw_113_a_crate_cargo_resolved_that_the_lock_does_not_have_is_a_finding(self) -> None:
        codes_ = self.analyse("app v0.1.0 ({repo}/crates/app)|\n├── c v1.0.0|\n└── ghost v2.0.0|\n", self.LOCK.format(ck="a" * 64), vendor=self.vendored())
        self.assertIn("lock-mismatch", codes_)
        self.assertTrue(any(f.code == "lock-mismatch" and f.crate == "ghost@2.0.0" for f in self.found))
        self.assertFalse(any(f.code == "lock-mismatch" and f.crate == "c@1.0.0" for f in self.found))
        # A lock entry with no checksum and a crates.io source is the lock's own business, not a mismatch.
        nock = self.LOCK.replace('checksum = "{ck}"\n', "")
        self.assertNotIn("lock-mismatch", self.analyse(self.TREE, nock, vendor=self.vendored()))

    def test_sw_114_a_crate_reached_from_two_sources_is_first_party_only_if_both_are(self) -> None:
        pol = self.base / "policy"
        lock = self.LOCK.format(ck="a" * 64).replace('"c"', '"fpc"')
        tree = "app v0.1.0 ({repo}/crates/app)|\n├── fpc v1.0.0|\n└── other v1.0.0|\n    └── fpc v1.0.0 (git+https://example.invalid/fpc.git#abc)|\n"
        self.analyse(tree, lock)  # lay the files down
        write(pol / "first_party.toml", first_party_toml(["fpc"]))
        policy = deps_check.load_policy(pol)
        repo = self.base / "repo"
        for order, text in (
            ("good first", tree),
            ("good last", "app v0.1.0 ({repo}/crates/app)|\n├── other v1.0.0|\n│   └── fpc v1.0.0 (git+https://example.invalid/fpc.git#abc)|\n└── fpc v1.0.0|\n"),
        ):
            with self.subTest(order), unittest.mock.patch.object(
                deps_check, "run_cargo_tree", side_effect=lambda *a, **k: deps_check.parse_tree(_new_tree(text.replace("{repo}", str(repo.resolve()))))
            ), unittest.mock.patch.dict(os.environ, {"CARGO_HOME": str(self.base / "no-cache")}):
                res = deps_check.analyse_root(policy, policy.roots["r"], repo, today=TODAY_DATE)
                self.assertFalse(res.crates[("fpc", "1.0.0")].first_party)
                self.assertIn("first-party-source", {f.code for f in res.findings})

    def test_sw_115_a_plain_path_crate_is_not_a_first_party_source_finding_unless_listed(self) -> None:
        tree = "app v0.1.0 ({repo}/crates/app)|\n└── stray v0.1.0 ({repo}/stray)|\n"
        self.assertEqual(self.analyse(tree, "version = 3\n"), {"path-not-first-party"})
        pol = self.base / "policy"
        write(pol / "first_party.toml", first_party_toml(["stray"]))
        policy = deps_check.load_policy(pol)
        repo = self.base / "repo"
        with unittest.mock.patch.object(deps_check, "run_cargo_tree", side_effect=lambda *a, **k: deps_check.parse_tree(_new_tree(tree.replace("{repo}", str(repo.resolve()))))):
            res = deps_check.analyse_root(policy, policy.roots["r"], repo, today=TODAY_DATE)
        self.assertEqual({f.code for f in res.findings} - {"unlisted"}, {"path-not-first-party", "first-party-source"})

    def test_sw_116_a_parent_the_lock_does_not_vouch_for_is_not_a_registry_parent(self) -> None:
        # The direct-duplicate escape (DJ-1) needs the older version reached from crates.io crates ONLY. A parent that cargo
        # prints without a source (so crates.io) but the lock has under another source, or not at all, is not one of them.
        reg = "registry+https://github.com/rust-lang/crates.io-index"

        def pkg(name: str, ver: str, source: str | None = reg) -> str:
            src = f'source = "{source}"\n' if source else ""
            return f'[[package]]\nname = "{name}"\nversion = "{ver}"\n{src}checksum = "{"a" * 64}"\n\n'

        head = "app v0.1.0 ({repo}/crates/app)|\n├── gamma v2.0.0|\n"
        base = "version = 3\n\n" + pkg("gamma", "1.0.0") + pkg("gamma", "2.0.0") + pkg("alpha", "1.0.0")
        cases = {
            # parent: where the lock vouches for it  ->  (reached from the registry, reached from elsewhere)
            "alpha only": (head + "└── alpha v1.0.0|\n    └── gamma v1.0.0|\n", base, (True, False)),
            "ghost only, not in the lock": (head + "└── ghost v1.0.0|\n    └── gamma v1.0.0|\n", base, (False, True)),
            "ghost only, lock has it from git": (
                head + "└── ghost v1.0.0|\n    └── gamma v1.0.0|\n",
                base + pkg("ghost", "1.0.0", "git+https://example.invalid/ghost.git#abc"),
                (False, True),
            ),
            "alpha and ghost": (
                head + "├── alpha v1.0.0|\n│   └── gamma v1.0.0|\n└── ghost v1.0.0|\n    └── gamma v1.0.0|\n",
                base,
                (True, True),
            ),
        }
        for label, (tree, lock, (from_reg, from_other)) in cases.items():
            with self.subTest(label):
                self.analyse(tree, lock)
                policy = deps_check.load_policy(self.base / "policy")
                repo = self.base / "repo"
                with unittest.mock.patch.object(
                    deps_check, "run_cargo_tree", side_effect=lambda *a, **k: deps_check.parse_tree(_new_tree(tree.replace("{repo}", str(repo.resolve()))))
                ), unittest.mock.patch.dict(os.environ, {"CARGO_HOME": str(self.base / "no-cache")}):
                    res = deps_check.analyse_root(policy, policy.roots["r"], repo, today=TODAY_DATE)
                old = res.crates[("gamma", "1.0.0")]
                self.assertEqual((old.reached_from_registry, old.reached_from_non_registry), (from_reg, from_other))
                self.assertTrue(res.crates[("gamma", "2.0.0")].direct)
                # End to end through the escape: it applies only when the lock vouches for every parent of the older version.
                policy.direct_duplicate_pairs = frozenset({("r", "gamma")})
                policy.skips = [
                    deps_check.SkipEntry(
                        "gamma", "1.0.0", "r", "DJ-1", TODAY_DATE + __import__("datetime").timedelta(days=30),
                        allow_direct_duplicate=True, upstream_blocker="alpha 1.0.0",
                    )
                ]
                out: list = []
                deps_check._check_duplicates(policy, policy.roots["r"], res.crates, out, TODAY_DATE)
                self.assertEqual([f.code for f in out], [] if (from_reg and not from_other) else ["duplicate-direct"])


class OverlayRules(unittest.TestCase):
    """What an overlay may and may not say, without cargo: its files, its paths and its names are checked before anything runs."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-overlay-rules-")
        self.base = Path(self._tmp.name)
        self.pol = self.base / "policy"
        shutil.copytree(REPO_ROOT / "policy", self.pol)
        self.deps = self.base / "repo" / "deps"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def root(self, rid="ov", repo="ov/repo", manifest=None, extra="", fp="[]") -> str:
        m = f"manifest = {json.dumps(manifest)}\n" if manifest is not None else ""
        return f'[[root]]\nid = "{rid}"\nrepo = "{repo}"\n{m}targets = {TARGETS_TOML}\nfirst_party = {fp}\n{extra}'

    def write_overlay(self, roots: str, budgets: str = "schema = 1\n", skip: str | None = None, extra_files: dict | None = None) -> Path:
        shutil.rmtree(self.deps, ignore_errors=True)
        write(self.deps / "roots.toml", "schema = 1\n" + roots)
        write(self.deps / "budgets.toml", budgets)
        if skip is not None:
            write(self.deps / "skip.toml", skip)
        for name, text in (extra_files or {}).items():
            write(self.deps / name, text)
        return self.deps

    def load(self, **kw):
        return deps_check.load_policy(self.pol, [self.write_overlay(**kw)])

    def refused(self, needle: str, **kw) -> None:
        with self.assertRaises(deps_check.PolicyError) as ctx:
            self.load(**kw)
        self.assertIn(needle, str(ctx.exception))

    def test_sw_120_an_overlay_may_carry_none_of_the_rulings_and_each_is_refused_on_its_own(self) -> None:
        for name in ("foundation.toml", "exceptions.toml", "native.toml", "first_party.toml"):
            with self.subTest(name):
                self.refused(f"carries {name}", roots=self.root(), extra_files={name: "schema = 1\n"})
        # A dangling symlink named like a ruling is carried too.
        self.write_overlay(self.root())
        (self.deps / "native.toml").symlink_to(self.base / "nowhere")
        with self.assertRaises(deps_check.PolicyError) as ctx:
            deps_check.load_policy(self.pol, [self.deps])
        self.assertIn("carries native.toml", str(ctx.exception))
        self.assertEqual(self.load(roots=self.root()).overlays[0].roots, ["ov"])

    def test_sw_121_an_overlay_directory_must_be_a_real_directory_called_deps(self) -> None:
        with self.assertRaises(deps_check.PolicyError) as ctx:
            deps_check.load_policy(self.pol, [self.base / "missing" / "deps"])
        self.assertIn("not a directory", str(ctx.exception))
        for wrong in ("Deps", "DEPS", "dep", "deps2"):
            with self.subTest(wrong):
                d = self.base / "other" / wrong
                write(d / "roots.toml", "schema = 1\n" + self.root())
                write(d / "budgets.toml", "schema = 1\n")
                with self.assertRaises(deps_check.PolicyError) as ctx:
                    deps_check.load_policy(self.pol, [d])
                self.assertIn("must be a repository's deps/ directory", str(ctx.exception))

    def test_sw_122_optional_and_required_overlay_files_may_not_be_symlinks(self) -> None:
        self.write_overlay(self.root(), skip="schema = 1\n")
        for name in ("roots.toml", "budgets.toml", "skip.toml"):
            with self.subTest(name):
                self.write_overlay(self.root(), skip="schema = 1\n")
                real = self.base / f"real-{name}"
                shutil.move(self.deps / name, real)
                (self.deps / name).symlink_to(real)
                with self.assertRaises(deps_check.PolicyError) as ctx:
                    deps_check.load_policy(self.pol, [self.deps])
                self.assertIn(f"{name} is a symlink", str(ctx.exception))

    def test_sw_123_paths_in_an_overlay_stay_inside_its_own_repository(self) -> None:
        for key, val in (("manifest", "../x/Cargo.toml"), ("lock", "/abs/Cargo.lock"), ("manifest", "C:/x"), ("lock", "c:/x"), ("manifest", "a\\..\\b"), ("lock", "a/../b")):
            with self.subTest((key, val)):
                self.refused("relative path inside the overlay's own repository", roots=self.root(extra=f"{key} = {json.dumps(val)}\n"))
        self.refused("must be a string", roots=self.root(extra="lock = 5\n"))
        self.refused("must be a string", roots=self.root(manifest="x").replace('manifest = "x"', "manifest = 5"))
        self.refused("must be a relative path", roots=self.root(fp='[{ name = "x", path = "../y" }]'))
        self.refused("must be a relative path", roots=self.root(fp='[{ name = "x", path = "/y" }]'))
        self.refused("must be a relative path", roots=self.root(fp='[{ name = "ok", path = "a" }, { name = "x", path = "../y" }]'))
        self.refused("missing required key 'path'", roots=self.root(fp='[{ name = "x" }]'))
        self.load(roots=self.root(fp='[{ name = "x", path = "crates/x" }]', extra='lock = "sub/Cargo.lock"\n'))

    def test_sw_124_own_repo_paths_have_exact_character_edges(self) -> None:
        check = deps_check._own_repo_path
        for ok in ("a b/Cargo.toml", "a.b/c", "x", "a..b/c", "é/c", "a/./b"):
            check(ok, "w")
        for bad in ("", "  ", "a\x1fb", "a\x00b", "a\tb", "a\nb", "/a", "\\a", "c:/x", "c:x", "Z:\\x", "a/../b", "..", "a\\..\\b", "../a", 5, None):
            with self.subTest(repr(bad)):
                with self.assertRaises(deps_check.PolicyError):
                    check(bad, "w")
        check("  a/b  ", "w")  # surrounding blanks are stripped before the checks

    def test_sw_125_repository_slugs_and_keys(self) -> None:
        slug = deps_check._REPO_SLUG_RE
        for ok in ("o/r", "O.x/r_y-z", "a1/b2.git", "0/0"):
            self.assertIsNotNone(slug.fullmatch(ok), ok)
        for bad in ("", "o", "o/", "/r", ".o/r", "-o/r", "o/.r", "o/-r", "o//r", "o/r/s", "o/r\n", "o r/x", "o/r x"):
            self.assertIsNone(slug.fullmatch(bad), bad)
        self.assertEqual(deps_check._repo_key("Owner/Repo.GIT"), "owner/repo")
        self.assertEqual(deps_check._repo_key("o/r.git.git"), "o/r.git")
        self.assertEqual(deps_check._manifest_key(" A\\B\\..\\C/Cargo.toml "), "a/c/cargo.toml")
        self.assertEqual(deps_check._manifest_key("./Cargo.toml"), "cargo.toml")

    def test_sw_126_one_workspace_is_one_root_whatever_its_spelling_but_two_repositories_may_share_a_manifest_name(self) -> None:
        two = lambda a, b: self.root("one", *a) + "\n" + self.root("two", *b)
        # Two different repositories, same manifest path: two workspaces.
        self.assertEqual(self.load(roots=two(("ov/a", "Cargo.toml"), ("ov/b", "Cargo.toml"))).overlays[0].roots, ["one", "two"])
        # The same repository, a different workspace: fine.
        self.load(roots=two(("ov/a", "Cargo.toml"), ("ov/a", "app/Cargo.toml")))
        for label, b in {
            "same spelling": ("ov/a", "Cargo.toml"),
            "case of the repository": ("OV/A", "Cargo.toml"),
            ".git suffix": ("ov/a.git", "Cargo.toml"),
            "case of the manifest": ("ov/a", "CARGO.TOML"),
            "dot segment": ("ov/a", "./Cargo.toml"),
            "leading blank": ("ov/a", " Cargo.toml"),
            "trailing blank": ("ov/a", "Cargo.toml "),
        }.items():
            with self.subTest(label):
                self.refused("one workspace is one root", roots=two(("ov/a", "Cargo.toml"), b))
        # A backslash is the same separator as a slash.
        self.refused("one workspace is one root", roots=two(("ov/a", "app/Cargo.toml"), ("ov/a", "app\\Cargo.toml")))

    def test_sw_127_an_overlay_may_not_take_a_public_root_id_a_public_repository_or_its_own_id_twice(self) -> None:
        public = next(iter(deps_check.load_policy(self.pol).roots.values()))
        self.refused("public-registry root", roots=self.root(public.id, "ov/x"))
        self.refused("already registered as root", roots=self.root("ov", public.repo))
        self.refused("already registered as root", roots=self.root("ov", public.repo.upper() + ".git"))
        self.refused("duplicate root id", roots=self.root("ov", "ov/a") + self.root("ov", "ov/b"))
        self.refused("a plain <owner>/<name> slug", roots=self.root("ov", "ov"))
        self.refused("a plain <owner>/<name> slug", roots=self.root("ov", "ov/r/s"))
        self.refused("no roots", roots="")

    def test_sw_128_overlay_budgets_and_skips_name_only_the_overlays_own_roots(self) -> None:
        art = lambda root, aid="a": f'[[artifact]]\nid = "{aid}"\nroot = "{root}"\npackage = "p"\nbaseline = 3\nceiling = 3\n'
        public = next(iter(deps_check.load_policy(self.pol).roots.values()))
        public_art = next(iter(deps_check.load_policy(self.pol).artifacts)).id
        self.assertEqual(self.load(roots=self.root(), budgets="schema = 1\n" + art("ov")).overlays[0].artifacts, ["a"])
        self.refused("public-registry root", roots=self.root(), budgets="schema = 1\n" + art(public.id))
        self.refused("unknown root", roots=self.root(), budgets="schema = 1\n" + art("zz"))
        self.refused("duplicate artifact id", roots=self.root(), budgets="schema = 1\n" + art("ov", public_art))
        self.refused("duplicate artifact id", roots=self.root(), budgets="schema = 1\n" + art("ov") + art("ov"))
        sk = lambda root: f'schema = 1\n[[skip]]\nname = "g"\nversion = "1.0.0"\nroot = "{root}"\nreason = "r"\nexpires = 2027-01-01\n'
        pol = self.load(roots=self.root(), skip=sk("ov"))
        self.assertTrue(pol.skips[-1].overlay)
        self.assertEqual(pol.skips[-1].root, "ov")
        self.assertFalse(any(s.overlay for s in deps_check.load_policy(self.pol).skips))
        self.refused("public-registry root", roots=self.root(), skip=sk(public.id))
        self.refused("unknown root", roots=self.root(), skip=sk("zz"))
        # Two overlays: the second may not reuse the first's artifact id, and may not claim its repository.
        a = self.base / "a" / "deps"
        b = self.base / "b" / "deps"
        for d, rid, repo in ((a, "oa", "ov/a"), (b, "ob", "ov/b")):
            write(d / "roots.toml", "schema = 1\n" + self.root(rid, repo))
            write(d / "budgets.toml", "schema = 1\n" + art(rid))
        with self.assertRaises(deps_check.PolicyError) as ctx:
            deps_check.load_policy(self.pol, [a, b])
        self.assertIn("duplicate artifact id", str(ctx.exception))
        write(b / "budgets.toml", "schema = 1\n" + art("ob", "b"))
        two = deps_check.load_policy(self.pol, [a, b])
        self.assertEqual([o.roots for o in two.overlays], [["oa"], ["ob"]])
        write(b / "roots.toml", "schema = 1\n" + self.root("ob", "OV/A"))
        with self.assertRaises(deps_check.PolicyError) as ctx:
            deps_check.load_policy(self.pol, [a, b])
        self.assertIn("already registered as root 'oa'", str(ctx.exception))
        self.assertEqual(sorted(two.roots), sorted(set(deps_check.load_policy(self.pol).roots) | {"oa", "ob"}))
        self.assertEqual(two.overlays[0].dir, a.resolve())
        self.assertEqual(two.roots["oa"].overlay_repo, a.resolve().parent)
        self.assertEqual(two.roots["oa"].overlay_dir, a.resolve())
        self.assertEqual(len(two.artifacts), len(deps_check.load_policy(self.pol).artifacts) + 2)

    def test_sw_129_a_public_registry_never_names_an_overlay_root(self) -> None:
        # The public files are validated against the public roots alone, with or without overlays loaded.
        with_ov = self.write_overlay(self.root("ovx", "ov/x"))
        pub = deps_check.load_policy(self.pol)
        sk = self.pol / "skip.toml"
        sk.write_text(sk.read_text() + '\n[[skip]]\nname = "g"\nversion = "1.0.0"\nroot = "ovx"\nreason = "r"\nexpires = 2027-01-01\n')
        with self.assertRaises(deps_check.PolicyError) as ctx:
            deps_check.load_policy(self.pol, [with_ov])
        self.assertIn("unknown root 'ovx'", str(ctx.exception))
        self.assertGreater(len(pub.roots), 0)

    def test_sw_132_an_overlay_reached_through_a_symlink_or_a_dot_dot_is_the_directory_it_really_is(self) -> None:
        # The overlay directory is resolved before anything is read or recorded, so a path that goes through a symlink, or
        # through `..` after a symlink (which the shell and the file system read differently from a text-only cleanup), is
        # the real directory. The test builds its own links, so it does not depend on where the temporary directory lives.
        real = (self.base / "real-repo").resolve()
        write(real / "deps" / "roots.toml", "schema = 1\n" + self.root())
        write(real / "deps" / "budgets.toml", "schema = 1\n")
        (real / "inner").mkdir()
        via = self.base / "via"
        via.symlink_to(real, target_is_directory=True)
        hop = self.base / "hop"
        hop.symlink_to(real / "inner", target_is_directory=True)
        for label, arg in {
            "through a symlinked parent": via / "deps",
            "through a symlink and then ..": self.base / "hop" / ".." / "deps",
            "with a dot and a doubled slash": Path(f"{real}/./deps/../deps"),
        }.items():
            with self.subTest(label):
                policy = deps_check.load_policy(self.pol, [arg])
                ov = policy.overlays[0]
                self.assertEqual(ov.dir, real / "deps")
                self.assertEqual(ov.repo, real)
                self.assertEqual(policy.roots["ov"].overlay_dir, real / "deps")
                self.assertEqual(policy.roots["ov"].overlay_repo, real)
        # A symlink that is the directory itself is still never read through.
        link = self.base / "deps"
        link.symlink_to(real / "deps", target_is_directory=True)
        with self.assertRaises(deps_check.PolicyError) as ctx:
            deps_check.load_policy(self.pol, [link])
        self.assertIn("symlinked overlay directory", str(ctx.exception))

    def test_sw_130_generate_deny_never_writes_an_overlays_names_into_the_public_file(self) -> None:
        ov = self.write_overlay(self.root())
        public = deps_check.DEFAULT_DENY_PATH
        before = public.read_bytes()
        try:
            for spelling in (str(public), str(public.parent / ".." / "deny" / "deny.toml"), str(public.parent / "." / "deny.toml")):
                with self.subTest(spelling):
                    proc = subprocess.run(
                        [sys.executable, str(CHECKER), "--policy-dir", str(self.pol), "generate-deny", "--overlay", str(ov), "--output", spelling],
                        capture_output=True, text=True,
                    )
                    self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
                    self.assertIn("must write elsewhere", proc.stderr)
            # Anywhere else it is allowed, including a path that merely ends in deny.toml.
            out = self.base / "elsewhere" / "deny.toml"
            proc = subprocess.run(
                [sys.executable, str(CHECKER), "--policy-dir", str(self.pol), "generate-deny", "--overlay", str(ov), "--output", str(out)],
                capture_output=True, text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertTrue(out.is_file())
            # Without an overlay the public path is the default and is allowed (checked, never written, here).
            proc = subprocess.run([sys.executable, str(CHECKER), "generate-deny", "--check"], capture_output=True, text=True, cwd=REPO_ROOT)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        finally:
            if public.read_bytes() != before:
                public.write_bytes(before)
                self.fail("generate-deny with an overlay overwrote the public deny/deny.toml")

    def test_sw_131_generate_deny_creates_the_output_directory_and_a_missing_file_is_drift(self) -> None:
        out = self.base / "new" / "dir" / "deny.toml"
        proc = subprocess.run([sys.executable, str(CHECKER), "--policy-dir", str(self.pol), "generate-deny", "--output", str(out)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(out.is_file())
        gone = self.base / "gone" / "deny.toml"
        proc = subprocess.run([sys.executable, str(CHECKER), "--policy-dir", str(self.pol), "generate-deny", "--output", str(gone), "--check"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
        self.assertFalse(gone.exists())


class _Seq(dict):
    """Answers for _OwnerApi that change from one request to the next: name -> a list, the last one repeats."""

    def get(self, key, default=None):
        seq = dict.get(self, key)
        if seq is None:
            return default
        return seq.pop(0) if len(seq) > 1 else seq[0]


class FirstPartyRetries(unittest.TestCase):
    """The owner check's patience and limits, against a loopback server (the only network use, and not even that here)."""

    def ask(self, answers, retries=2):
        with _OwnerApi(_Seq(answers)) as api:
            teams = deps_check._owner_teams(api.base, "crate-a", 5, retries, 0)
            return teams, len(api.requests)

    def test_sw_140_a_busy_or_failing_registry_is_retried_exactly_as_many_times_as_asked(self) -> None:
        ok = (200, {"teams": [_team()]}, {})
        for status in (429, 500, 502, 503, 599):
            with self.subTest(status):
                teams, n = self.ask({"crate-a": [(status, {}, {}), ok]}, retries=1)
                self.assertEqual((len(teams), n), (1, 2))
                with self.assertRaises(RuntimeError) as ctx:
                    self.ask({"crate-a": [(status, {}, {}), ok]}, retries=0)
                self.assertEqual(str(ctx.exception), f"HTTP {status}")
        for status in (400, 401, 403, 410, 499):
            with self.subTest(status):
                with self.assertRaises(RuntimeError) as ctx:
                    self.ask({"crate-a": [(status, {}, {}), ok]}, retries=3)  # a refusal is final: no second request
                self.assertEqual(str(ctx.exception), f"HTTP {status}")
        with _OwnerApi(_Seq({"crate-a": [(500, {}, {})] * 4})) as api:
            with self.assertRaises(RuntimeError):
                deps_check._owner_teams(api.base, "crate-a", 5, 2, 0)
            self.assertEqual(len(api.requests), 3)  # one try and two retries
        with self.assertRaises(RuntimeError) as ctx:
            self.ask({}, retries=2)
        self.assertEqual(str(ctx.exception), "not published on crates.io (HTTP 404)")

    def test_sw_141_an_unreachable_registry_is_retried_and_then_fails(self) -> None:
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        base = f"http://127.0.0.1:{port}"
        with self.assertRaises(RuntimeError) as ctx:
            deps_check._owner_teams(base, "crate-a", 2, 1, 0)
        self.assertRegex(str(ctx.exception), r"^unreachable \(")
        # A connection that is dropped once and then answers is retried to success.
        hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                hits.append(1)
                if len(hits) == 1:
                    self.connection.close()
                    return
                data = json.dumps({"teams": [_team()]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            self.assertEqual(len(deps_check._owner_teams(base, "crate-a", 5, 1, 0)), 1)
            self.assertEqual(len(hits), 2)
        finally:
            server.shutdown()
            server.server_close()
            t.join()

    def test_sw_142_an_answer_is_read_up_to_one_megabyte_and_no_further(self) -> None:
        doc = json.dumps({"teams": [_team()]}).encode()
        exactly = b" " * (1_000_000 - len(doc)) + doc
        over = b" " * (1_000_001 - len(doc)) + doc
        self.assertEqual((len(exactly), len(over)), (1_000_000, 1_000_001))
        teams, _ = self.ask({"crate-a": [(200, exactly, {})]}, retries=0)
        self.assertEqual(len(teams), 1)
        with self.assertRaises(RuntimeError) as ctx:
            self.ask({"crate-a": [(200, over, {})]}, retries=0)
        self.assertEqual(str(ctx.exception), "answer larger than 1 MB")

    def test_sw_143_a_hostile_answer_is_a_runtime_error_never_a_crash(self) -> None:
        for label, body, needle in (
            ("deeply nested", b"[" * 200_000 + b"]" * 200_000, "answer is not JSON"),
            ("not json", b"{", "answer is not JSON"),
            ("a list", b"[]", "answer has no 'teams' list"),
            ("a string", b'"x"', "answer has no 'teams' list"),
            ("no teams", b'{"users": []}', "answer has no 'teams' list"),
            ("team items", b'{"teams": [1]}', "answer has no 'teams' list"),
            ("teams a dict", b'{"teams": {}}', "answer has no 'teams' list"),
        ):
            with self.subTest(label):
                with self.assertRaises(RuntimeError) as ctx:
                    self.ask({"crate-a": [(200, body, {})]}, retries=0)
                self.assertEqual(str(ctx.exception), needle)
        teams, _ = self.ask({"crate-a": [(200, b'{"teams": []}', {})]}, retries=0)
        self.assertEqual(teams, [])

    def test_sw_144_the_api_base_and_the_options_have_exact_limits(self) -> None:
        base = deps_check._api_base
        for ok in ("https://crates.io/api/v1", "https://crates.io/api/v1/", "http://127.0.0.1:1234", "http://localhost", "http://[::1]:80"):
            self.assertEqual(base(ok), ok.rstrip("/"))
        for bad in (
            "http://crates.io/api", "ftp://127.0.0.1", "http://127.0.0.2", "http://localhost.evil.example", "http://127.0.0.1.evil.example",
            "https://u:p@crates.io", "https://u@crates.io", "https://crates.io/?x=1", "https://crates.io/#f", "https:///x", "crates.io", "",
        ):
            with self.subTest(bad):
                with self.assertRaises(deps_check.PolicyError):
                    base(bad)
        with tempfile.TemporaryDirectory(prefix="fp-opts-") as tmp:
            pol = Path(tmp) / "policy"
            shutil.copytree(REPO_ROOT / "policy", pol)
            (pol / "first_party.toml").write_text(first_party_toml(["crate-a"]))

            def run(*extra):
                return subprocess.run(
                    [sys.executable, str(CHECKER), "--policy-dir", str(pol), "check-first-party", "--online", "--api-base", "http://127.0.0.1:9", "--retries", "0", "--delay", "0", *extra],
                    capture_output=True, text=True, timeout=60,
                )

            for bad in (("--timeout", "0"), ("--timeout", "-1"), ("--retries", "-1"), ("--delay", "-1")):
                with self.subTest(bad):
                    proc = run(*bad) if bad[0] != "--retries" and bad[0] != "--delay" else subprocess.run(
                        [sys.executable, str(CHECKER), "--policy-dir", str(pol), "check-first-party", "--online", "--api-base", "http://127.0.0.1:9", "--timeout", "1", *([] if bad[0] == "--retries" else ["--retries", "0"]), *bad],
                        capture_output=True, text=True, timeout=60)
                    self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
                    self.assertIn("must be positive", proc.stderr)
            proc = run("--timeout", "1")  # nothing listens on port 9: the run fails, it does not crash
            self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout + proc.stderr)
            self.assertIn("FAIL crate-a: unreachable", proc.stdout)
            (pol / "first_party.toml").unlink()
            proc = run("--timeout", "1")
            self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
            self.assertIn("lists no crates", proc.stderr)

    def test_sw_145_a_redirect_is_not_an_answer(self) -> None:
        answers = {"crate-a": (302, b"", {"Location": "{base}/crates/crate-b/owner_team"}), "crate-b": (200, {"teams": [_team()]}, {})}
        with _OwnerApi(answers) as api:
            with self.assertRaises(RuntimeError) as ctx:
                deps_check._owner_teams(api.base, "crate-a", 5, 0, 0)
        self.assertEqual(str(ctx.exception), "HTTP 302")
        self.assertEqual([r[0] for r in api.requests], ["/crates/crate-a/owner_team"])
        self.assertIsNone(deps_check._NoRedirect().redirect_request(None, None, 302, "x", {}, "http://x"))

    def test_sw_146_a_crate_name_is_quoted_in_the_url(self) -> None:
        with _OwnerApi({}) as api:
            with self.assertRaises(RuntimeError):
                deps_check._owner_teams(api.base, "a b?c#d", 5, 0, 0)
        self.assertEqual(api.requests[0][0], "/crates/a%20b%3Fc%23d/owner_team")


@unittest.skipIf(shutil.which("cargo") is None, "cargo is required for the gate-proof suite")
class GenerateDeny(unittest.TestCase):
    """The generated cargo-deny configuration says what the policy says, line by line."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-deny-")
        self.pol = Path(self._tmp.name) / "policy"
        self.pol.mkdir()
        self.out = Path(self._tmp.name) / "deny.toml"
        extra_root = f'[[root]]\nid = "b"\nrepo = "o/b"\ntargets = {TARGETS_TOML[:-1]}, "riscv64gc-unknown-linux-gnu"]\nfirst_party = [{{ name = "member-b", path = "b" }}]\n'
        write(self.pol / "roots.toml", "schema = 1\n" + PolicyFiles.ROOT.replace("first_party = []", 'first_party = [{ name = "member-a", path = "a" }]') + extra_root)
        write(self.pol / "budgets.toml", "schema = 1\n")
        e = lambda n, v, **kw: entry(n, v, ["runtime"], **kw)
        (self.pol / "foundation.toml").write_text(
            "schema = 1\n\n" + "\n\n".join([e("g", "1.0.0"), e("g", "2.0.0"), e("h", "1.0.0", build_script=True), e("pubcrate", "1.0.0")]) + "\n"
        )
        (self.pol / "exceptions.toml").write_text(
            "schema = 1\n\n" + EXC.format(name="exc", ver="1.0.0", ck="b" * 64, root="a", arts='["x"]', exp=FUTURE).replace("scopes", "build_script = true\nscopes", 1) + "\n"
            + "\n" + EXC.format(name="pubcrate", ver="1.0.0", ck="c" * 64, root="a", arts='["x"]', exp=FUTURE) + "\n"
        )
        (self.pol / "skip.toml").write_text(
            'schema = 1\n[[skip]]\nname = "g"\nversion = "1.0.0"\nroot = "a"\nreason = "a \\"quoted\\" back\\\\slash"\nexpires = 2027-03-01\n'
            '[[skip]]\nname = "g"\nversion = "1.0.0"\nroot = "b"\nreason = "second"\nexpires = 2027-04-01\n'
        )
        (self.pol / "native.toml").write_text(
            'schema = 1\n[[deny]]\nname = "bad-sys"\nreason = "say \\"no\\" \\\\ always"\n[[deny]]\nname = "zstd-*"\nreason = "glob"\n[[allow]]\nname = "x"\nreason = "r"\n'
        )
        (self.pol / "first_party.toml").write_text(first_party_toml(["pubcrate"]))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def gen(self) -> tuple[str, dict]:
        proc = subprocess.run([sys.executable, str(CHECKER), "--policy-dir", str(self.pol), "generate-deny", "--output", str(self.out)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        text = self.out.read_text()
        return text, tomllib.loads(text)

    def test_sw_150_the_generated_file_lists_exactly_what_the_policy_allows_denies_and_skips(self) -> None:
        text, deny = self.gen()
        allow = {a["crate"]: a["reason"] for a in deny["bans"]["allow"]}
        self.assertEqual(allow["member-a"], "T0 first-party (CODEOWNERS)")
        self.assertEqual(allow["member-b"], "T0 first-party (CODEOWNERS)")
        self.assertIn("pubcrate", allow)
        self.assertEqual(allow["pubcrate"], "first-party published crate (policy/first_party.toml)")
        self.assertNotIn("pubcrate@1.0.0", allow)  # a published crate is allowed by name, never by version
        self.assertEqual(allow["h@1.0.0"], "T1 Foundation")
        self.assertEqual(allow["exc@1.0.0"], f"T2 exception, expires {FUTURE}")
        # `g` is on the skip list, so cargo-deny wants it allowed by name; the checker keeps the exact versions.
        self.assertEqual(allow["g"], "listed versions 1.0.0, 2.0.0 (skip-listed name; exact versions enforced by the checker)")
        self.assertNotIn("g@1.0.0", allow)
        self.assertEqual(len(deny["bans"]["allow"]), len(allow))
        self.assertEqual(deny["graph"]["targets"], sorted({*COUNTED_TARGETS, "riscv64gc-unknown-linux-gnu"}))
        self.assertEqual(deny["bans"]["build"]["allow-build-scripts"], [{"crate": "exc@1.0.0"}, {"crate": "h@1.0.0"}])
        self.assertEqual(
            deny["bans"]["deny"],
            [{"crate": "bad-sys", "reason": 'say "no" \\ always'}],  # quotes and backslashes survive; the glob is only a comment
        )
        self.assertIn("# native.toml denies the pattern 'zstd-*' (glob); enforced by the checker", text)
        self.assertEqual(
            deny["bans"]["skip"],
            [{"crate": "g@1.0.0", "reason": 'a "quoted" back\\slash (a until 2027-03-01; b until 2027-04-01)'}],
        )
        self.assertEqual(deny["bans"]["multiple-versions"], "deny")
        self.assertEqual(deny["bans"]["wildcards"], "deny")
        self.assertTrue(deny["bans"]["allow-wildcard-paths"])
        self.assertEqual(deny["bans"]["build"]["executables"], "deny")
        self.assertIs(deny["bans"]["build"]["include-workspace"], False)
        self.assertIs(deny["bans"]["build"]["include-dependencies"], False)
        self.assertEqual(deny["sources"], {
            "unknown-registry": "deny", "unknown-git": "deny", "allow-registry": [deps_check.CRATES_IO_INDEX], "allow-git": [],
        })
        self.assertIs(deny["graph"]["all-features"], False)
        self.assertIs(deny["graph"]["no-default-features"], False)
        self.assertTrue(text.startswith("# GENERATED by"))
        self.assertTrue(text.endswith("\n"))
        self.assertFalse(text.endswith("\n\n"))

    def test_sw_151_check_fails_on_a_missing_file_and_names_the_difference(self) -> None:
        proc = subprocess.run([sys.executable, str(CHECKER), "--policy-dir", str(self.pol), "generate-deny", "--output", str(self.out), "--check"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout)
        self.assertIn("+[bans]", proc.stdout)
        self.assertIn("has drifted from policy/", proc.stderr)
        self.assertFalse(self.out.exists())


class VersionRules(unittest.TestCase):
    """DEP-4 on bare crate lists: which versions of one name may live in one lock."""

    def infos(self, *versions: str, direct: tuple[str, ...] = ()) -> dict:
        return {("g", v): deps_check.CrateInfo("g", v, None, None, direct=v in direct) for v in versions}

    def found(self, infos: dict, skips=()) -> list[str]:
        policy = _bare_policy()
        policy.skips = [deps_check.SkipEntry("g", v, "r", "r", __import__("datetime").date(2027, 1, 1)) for v in skips]
        root = deps_check.Root("r", "o/r", "Cargo.toml", "Cargo.lock", list(COUNTED_TARGETS), {})
        out: list = []
        deps_check._check_duplicates(policy, root, infos, out, TODAY_DATE)
        return [f.code for f in out]

    def test_sw_160_semver_classes(self) -> None:
        cc = deps_check.compat_class
        for version, cls in (
            ("1.2.3", "1"), ("1.0.0-beta.1", "1"), ("2.0.0-rc.1+build.5", "2"), ("0.3.9", "0.3"), ("0.3.0-alpha", "0.3"),
            ("0.0.4", "0.0.4"), ("0.0.4-rc.1", "0.0.4"), ("0.0.0", "0.0.0"), ("0.1", "0.1"), ("1", "1"), ("1.2", "1"),
            ("x", "x"), ("1.x.3", "1.x.3"),
        ):
            self.assertEqual(cc(version), cls, version)
        self.assertNotEqual(cc("0.0.4"), cc("0.0.5"))
        self.assertNotEqual(cc("0.3.9"), cc("0.4.0"))
        self.assertEqual(cc("0.3.1"), cc("0.3.9"))

    def test_sw_161_two_versions_in_one_semver_class_are_patch_skew_and_never_skippable(self) -> None:
        self.assertEqual(self.found(self.infos("1.0.0", "1.0.1")), ["patch-skew"])
        self.assertEqual(self.found(self.infos("1.0.0", "1.0.1"), skips=["1.0.0", "1.0.1"]), ["patch-skew"])
        self.assertEqual(self.found(self.infos("0.3.1", "0.3.9")), ["patch-skew"])
        self.assertEqual(self.found(self.infos("1.0.0-beta.1", "1.0.0")), ["patch-skew"])
        self.assertEqual(self.found(self.infos("1.0.0")), [])
        self.assertEqual(self.found(self.infos("1.0.0", "1.0.1", "1.5.0")), ["patch-skew"])  # one finding for the class

    def test_sw_162_incompatible_versions_need_a_skip_and_a_direct_crate_is_never_skipped(self) -> None:
        self.assertEqual(self.found(self.infos("1.0.0", "2.0.0")), ["duplicate-version"])
        self.assertEqual(self.found(self.infos("1.0.0", "2.0.0"), skips=["1.0.0"]), [])
        self.assertEqual(self.found(self.infos("1.0.0", "2.0.0"), skips=["2.0.0"]), [])
        self.assertEqual(self.found(self.infos("1.0.0", "2.0.0"), skips=["3.0.0"]), ["duplicate-version"])
        self.assertEqual(self.found(self.infos("1.0.0", "2.0.0", "3.0.0"), skips=["1.0.0"]), ["duplicate-version"])  # still two classes left
        self.assertEqual(self.found(self.infos("1.0.0", "2.0.0", "3.0.0"), skips=["1.0.0", "2.0.0"]), [])
        self.assertEqual(self.found(self.infos("1.0.0", "2.0.0"), skips=["1.0.0", "2.0.0"]), [])
        self.assertEqual(self.found(self.infos("1.0.0", "2.0.0", direct=("1.0.0",)), skips=["1.0.0", "2.0.0"]), ["duplicate-direct"])
        self.assertEqual(self.found(self.infos("1.0.0", "2.0.0", direct=("2.0.0",))), ["duplicate-direct"])
        self.assertEqual(self.found(self.infos("1.0.0", "1.0.1", "2.0.0", direct=("2.0.0",))), ["patch-skew", "duplicate-direct"])
        # A skip of another root's is not this root's.
        policy = _bare_policy()
        policy.skips = [deps_check.SkipEntry("g", "1.0.0", "other", "r", __import__("datetime").date(2027, 1, 1))]
        root = deps_check.Root("r", "o/r", "Cargo.toml", "Cargo.lock", list(COUNTED_TARGETS), {})
        out: list = []
        deps_check._check_duplicates(policy, root, self.infos("1.0.0", "2.0.0"), out, TODAY_DATE)
        self.assertEqual([f.code for f in out], ["duplicate-version"])
        self.assertIn("['1.0.0', '2.0.0']", out[0].message)

    def test_sw_163_semver_key_precedence_and_fail_closed(self) -> None:
        sk = deps_check._semver_key
        ordered = [
            "0.2.0", "0.10.0", "1.0.0-2", "1.0.0-10", "1.0.0-alpha", "1.0.0-alpha.1",
            "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
            "1.0.0-rc.1", "1.0.0", "2.0.0-rc.1", "2.0.0", "10.0.0",
        ]
        keys = [sk(v) for v in ordered]
        self.assertTrue(all(k is not None for k in keys), keys)
        for a, b, ka, kb in zip(ordered, ordered[1:], keys, keys[1:]):
            self.assertLess(ka, kb, f"expected {a} < {b}")
        # Build metadata is ignored for precedence.
        self.assertEqual(sk("1.0.0+a"), sk("1.0.0+b"))
        self.assertEqual(sk("1.0.0+a"), sk("1.0.0"))
        # Malformed versions fail closed (None).
        for bad in ("", "1.0", "01.0.0", "1.0.0-", "1.0.0+a\n", "abc", "1.0.0-a..b", "1.0.0 "):
            self.assertIsNone(sk(bad), bad)

    def test_sw_164_direct_duplicate_escape_all_four_guardrails(self) -> None:
        import datetime as dt

        def make_infos(
            name: str,
            *versions: str,
            direct: tuple[str, ...] = (),
            reg: tuple[str, ...] = (),
            non_reg: tuple[str, ...] = (),
        ) -> dict:
            out = {}
            for v in versions:
                ci = deps_check.CrateInfo(name, v, None, None, direct=v in direct)
                ci.reached_from_registry = v in reg
                ci.reached_from_non_registry = v in non_reg
                out[(name, v)] = ci
            return out

        def run(
            infos: dict,
            entries: list[deps_check.SkipEntry],
            today: dt.date = TODAY_DATE,
        ) -> list[str]:
            policy = _bare_policy()
            policy.skips = entries
            # Test-only seam: the pair under test is allowed, so these cases reach the four guardrails and the denylist.
            policy.direct_duplicate_pairs = frozenset(("r", n) for n, _v in infos)
            root = deps_check.Root("r", "o/r", "Cargo.toml", "Cargo.lock", list(COUNTED_TARGETS), {})
            out: list = []
            deps_check._check_duplicates(policy, root, infos, out, today)
            return [f.code for f in out]

        def dskip(
            name: str,
            ver: str,
            *,
            expires: dt.date = TODAY_DATE + dt.timedelta(days=30),
            allow: bool = True,
            blocker: str = "upstream 0.1.0",
            overlay: bool = False,
        ) -> deps_check.SkipEntry:
            return deps_check.SkipEntry(
                name=name, version=ver, root="r", reason="DJ-1", expires=expires,
                overlay=overlay, allow_direct_duplicate=allow, upstream_blocker=blocker,
            )

        # Happy path: all four guardrails hold.
        good_infos = make_infos("thiserror", "1.0.69", "2.0.21", direct=("2.0.21",), reg=("1.0.69",))
        self.assertEqual(run(good_infos, [dskip("thiserror", "1.0.69")]), [])

        # Guardrail 1: SemVer numeric ordering (10.0.0 > 2.0.0, 0.10.0 > 0.2.0, prerelease < release).
        self.assertEqual(
            run(make_infos("g", "2.0.0", "10.0.0", direct=("10.0.0",), reg=("2.0.0",)), [dskip("g", "2.0.0")]),
            [],
        )
        self.assertEqual(
            run(make_infos("g", "0.2.0", "0.10.0", direct=("0.10.0",), reg=("0.2.0",)), [dskip("g", "0.2.0")]),
            [],
        )
        self.assertEqual(
            run(make_infos("g", "2.0.0", "10.0.0", direct=("2.0.0",), reg=("10.0.0",)), [dskip("g", "10.0.0")]),
            ["duplicate-direct"],
        )
        # Strictly greater (build-metadata equal version in a 3-version lock must still refuse).
        self.assertEqual(
            run(
                make_infos("g", "1.0.0", "2.0.0", "2.0.0+b", direct=("2.0.0",), reg=("1.0.0", "2.0.0+b")),
                [dskip("g", "1.0.0"), dskip("g", "2.0.0+b")],
            ),
            ["patch-skew", "duplicate-direct"],
        )
        # Multiple direct versions -> refused (regardless of order in the crate map).
        for order in (("1.0.0", "2.0.0"), ("2.0.0", "1.0.0")):
            self.assertEqual(
                run(
                    make_infos("g", *order, direct=("1.0.0", "2.0.0"), reg=("1.0.0",)),
                    [dskip("g", "1.0.0")],
                ),
                ["duplicate-direct"],
            )
        # Direct is not highest in a 3-version lock -> refused; when highest, every older version needs a valid skip.
        self.assertEqual(
            run(
                make_infos("g", "1.0.0", "2.0.0", "3.0.0", direct=("2.0.0",), reg=("1.0.0", "3.0.0")),
                [dskip("g", "1.0.0"), dskip("g", "3.0.0")],
            ),
            ["duplicate-direct"],
        )
        self.assertEqual(
            run(
                make_infos("g", "1.0.0", "2.0.0", "3.0.0", direct=("3.0.0",), reg=("1.0.0", "2.0.0")),
                [dskip("g", "1.0.0")],
            ),
            ["duplicate-direct"],
        )
        self.assertEqual(
            run(
                make_infos("g", "1.0.0", "2.0.0", "3.0.0", direct=("3.0.0",), reg=("1.0.0", "2.0.0")),
                [dskip("g", "1.0.0"), dskip("g", "2.0.0")],
            ),
            [],
        )
        # Malformed SemVer on direct or older version -> fail closed.
        self.assertEqual(
            run(make_infos("g", "1.0.0", "bad", direct=("bad",), reg=("1.0.0",)), [dskip("g", "1.0.0")]),
            ["duplicate-direct"],
        )
        self.assertEqual(
            run(make_infos("g", "bad", "2.0.0", direct=("2.0.0",), reg=("bad",)), [dskip("g", "bad")]),
            ["duplicate-direct"],
        )

        # Guardrail 2: older version must be reached through registry crates and NEVER non-registry/first-party.
        self.assertEqual(
            run(make_infos("g", "1.0.0", "2.0.0", direct=("2.0.0",), reg=()), [dskip("g", "1.0.0")]),
            ["duplicate-direct"],
        )
        self.assertEqual(
            run(
                make_infos("g", "1.0.0", "2.0.0", direct=("2.0.0",), reg=("1.0.0",), non_reg=("1.0.0",)),
                [dskip("g", "1.0.0")],
            ),
            ["duplicate-direct"],
        )

        # Guardrail 3: non-overlay, allow_direct_duplicate=True, non-empty upstream_blocker, expires in [today, today+90].
        self.assertEqual(run(good_infos, [dskip("thiserror", "1.0.69", allow=False)]), ["duplicate-direct"])
        self.assertEqual(run(good_infos, [dskip("thiserror", "1.0.69", overlay=True)]), ["duplicate-direct"])
        self.assertEqual(run(good_infos, [dskip("thiserror", "1.0.69", blocker="")]), ["duplicate-direct"])
        self.assertEqual(run(good_infos, [dskip("thiserror", "1.0.69", blocker="   ")]), ["duplicate-direct"])
        self.assertEqual(run(good_infos, [dskip("thiserror", "1.0.69", expires=TODAY_DATE)]), [])
        self.assertEqual(
            run(good_infos, [dskip("thiserror", "1.0.69", expires=TODAY_DATE + dt.timedelta(days=90))]),
            [],
        )
        self.assertEqual(
            run(good_infos, [dskip("thiserror", "1.0.69", expires=TODAY_DATE + dt.timedelta(days=91))]),
            ["duplicate-direct"],
        )
        self.assertEqual(
            run(good_infos, [dskip("thiserror", "1.0.69", expires=TODAY_DATE - dt.timedelta(days=1))]),
            ["duplicate-direct"],
        )

        # Guardrail 4: crypto, TLS and secret-handling families are refused in _check_duplicates even if a SkipEntry is constructed directly.
        denied = DJ1_DENIED_NAMES
        for name in denied:
            with self.subTest(name):
                infos = make_infos(name, "0.1.0", "1.0.0", direct=("1.0.0",), reg=("0.1.0",))
                self.assertEqual(run(infos, [dskip(name, "0.1.0")]), ["duplicate-direct"])

    def test_sw_164b_the_denylist_matches_names_and_anchored_prefixes_and_not_their_neighbours(self) -> None:
        denied = deps_check._is_direct_skip_denied
        for name in DJ1_DENIED_NAMES:
            with self.subTest(name):
                self.assertTrue(denied(name), name)
        for name in DJ1_NOT_DENIED_NAMES:
            with self.subTest(name):
                self.assertFalse(denied(name), name)
        # Each prefix on its own (the member after the dash is arbitrary), and its bare spelling only where it is a crate.
        for prefix in ("aws-lc-", "openssl-", "rand-", "rustls-"):
            with self.subTest(prefix):
                self.assertIn(prefix, deps_check.DIRECT_SKIP_DENY_PREFIXES)
                self.assertTrue(denied(prefix + "anything"))
                self.assertTrue(denied(prefix.replace("-", "_") + "anything"))
                self.assertFalse(denied("x" + prefix + "anything"))
                self.assertFalse(denied(prefix[:-1] + "x"))
        self.assertEqual(len(deps_check.DIRECT_SKIP_DENY_PREFIXES), 4)
        # The exact names are all in the test list (so a name added to the code without a case here fails), in canonical form.
        for name in deps_check.DIRECT_SKIP_DENYLIST:
            self.assertEqual(name, name.lower().replace("_", "-"))
            self.assertIn(name, {n.lower().replace("_", "-") for n in DJ1_DENIED_NAMES}, name)

    @unittest.skipUnless((REPO_ROOT / "README.md").is_file(), "the README is not part of the sweep's scratch copy")
    def test_sw_164c_the_readme_lists_exactly_the_names_and_prefixes_the_code_refuses(self) -> None:
        text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        m = re.search(r"<!-- dj1-denylist:begin -->\n(.*?)\n<!-- dj1-denylist:end -->", text, re.S)
        self.assertIsNotNone(m, "README.md has no DJ-1 denylist block")
        listed = re.findall(r"`([^`]+)`", m.group(1))
        want = sorted(deps_check.DIRECT_SKIP_DENYLIST) + [p + "*" for p in deps_check.DIRECT_SKIP_DENY_PREFIXES]
        self.assertEqual(sorted(listed), sorted(want))
        self.assertEqual(len(listed), len(set(listed)), "a name is listed twice")

    def test_sw_165_the_escape_is_hard_coded_to_inference_kit_and_thiserror(self) -> None:
        import datetime as dt

        # The constant is exactly one pair. A change to it is a ruling, so this test names it.
        self.assertEqual(deps_check.DIRECT_DUPLICATE_ALLOWED_PAIRS, frozenset({("inference-kit", "thiserror")}))
        self.assertEqual(_bare_policy().direct_duplicate_pairs, deps_check.DIRECT_DUPLICATE_ALLOWED_PAIRS)

        def escaped(root_id: str, name: str, pairs=None) -> bool:
            infos = {}
            for v in ("1.0.0", "2.0.0"):
                ci = deps_check.CrateInfo(name, v, None, None, direct=v == "2.0.0")
                ci.reached_from_registry = v == "1.0.0"
                infos[(name, v)] = ci
            entry = deps_check.SkipEntry(
                name=name, version="1.0.0", root=root_id, reason="DJ-1", expires=TODAY_DATE + dt.timedelta(days=30),
                allow_direct_duplicate=True, upstream_blocker="upstream 0.1.0",
            )
            policy = _bare_policy()
            policy.skips = [entry]
            if pairs is not None:
                policy.direct_duplicate_pairs = pairs
            out: list = []
            root = deps_check.Root(root_id, "o/r", "Cargo.toml", "Cargo.lock", list(COUNTED_TARGETS), {})
            deps_check._check_duplicates(policy, root, infos, out, TODAY_DATE)
            return not out

        # With the checker's own default, only the one pair clears a direct duplicate.
        self.assertTrue(escaped("inference-kit", "thiserror"))
        for root_id, name in (
            ("benixos", "serde"), ("benixos", "thiserror"), ("inference-kit", "serde"), ("inference-kit", "thiserror-impl"),
            ("inference-kit", "Thiserror"), ("inference-kit-x", "thiserror"), ("fixture", "gamma"),
        ):
            with self.subTest(f"{root_id}/{name}"):
                self.assertFalse(escaped(root_id, name))
        # The set is read from the policy, so an empty set refuses even the one pair, and a wider one admits what it names.
        self.assertFalse(escaped("inference-kit", "thiserror", frozenset()))
        self.assertTrue(escaped("benixos", "serde", frozenset({("benixos", "serde")})))
        self.assertFalse(escaped("benixos", "thiserror", frozenset({("benixos", "serde")})))
        self.assertFalse(escaped("inference-kit", "serde", frozenset({("benixos", "serde")})))

    def test_sw_165b_upstream_blocker_is_a_short_plain_crate_and_semver_and_needs_the_flag(self) -> None:
        pairs = frozenset({("inference-kit", "thiserror")})

        def parse(blocker, *, allow: bool = True, with_key: bool = True) -> deps_check.SkipEntry:
            table = {
                "root": "inference-kit", "name": "thiserror", "version": "1.0.69", "reason": "DJ-1",
                "expires": TODAY_DATE + __import__("datetime").timedelta(days=30), "allow_direct_duplicate": allow,
            }
            if with_key:
                table["upstream_blocker"] = blocker
            return deps_check._parse_skip(table, "skip[0]", pairs)

        def refused(blocker, needle: str, **kw) -> None:
            with self.assertRaises(deps_check.PolicyError) as ctx:
                parse(blocker, **kw)
            self.assertIn(needle, str(ctx.exception))
            self.assertNotIn("\x1b", str(ctx.exception))  # a refused value never reaches the terminal raw
            self.assertNotIn("\u202e", str(ctx.exception))

        # What is accepted: a crate and a SemVer version, one space between them, nothing else.
        for ok in ("oauth2 4.4.2", "a 0.0.0", "x_y-z9 10.20.30", "oauth2 4.4.2-rc.1", "oauth2 4.4.2+build.5", "oauth2 4.4.2-rc.1+b"):
            with self.subTest(ok):
                self.assertEqual(parse(ok).upstream_blocker, ok)
        # The length limit is on characters: 300 passes and 301 does not.
        at_limit = "a" * (deps_check.UPSTREAM_BLOCKER_MAX_LEN - len(" 1.0.0")) + " 1.0.0"
        self.assertEqual(len(at_limit), 300)
        self.assertEqual(deps_check.UPSTREAM_BLOCKER_MAX_LEN, 300)
        self.assertEqual(parse(at_limit).upstream_blocker, at_limit)
        refused("a" + at_limit, "longer than 300 characters")
        refused("a" * 100_000, "longer than 300 characters")
        # Control characters (escape, newline, tab, NUL, DEL, a C1 control) and line separators.
        for bad in ("\x1b[31moauth2 4.4.2", "oauth2 4.4.2\n", "oauth2\t4.4.2", "oauth2 4.4.2\x00", "oauth2 4.4.2\x7f", "oauth2 4.4.2\x85",
                    "oauth2 4.4.2\u2028", "oauth2 4.4.2\u2029", "oauth2 4.4.2\r\nSigned-off-by: x"):
            with self.subTest(repr(bad)):
                refused(bad, "control or line-separator character")
        # Bidirectional controls and other invisible format characters (Unicode category Cf).
        for bad in ("oauth2 4.4.2\u202e", "\u202eoauth2 4.4.2", "oauth2\u200b 4.4.2", "oauth2 4.4.2\u2066", "oauth2 4.4.2\u200e",
                    "oauth2 4.4.2\ufeff", "oauth2 4.4.2\u061c", "oauth2 4.4.2\u00ad"):
            with self.subTest(repr(bad)):
                refused(bad, "bidirectional or other format character")
        # Not `<crate> <semver>`: free text, wrong spacing, a partial version, a second crate, a lookalike letter.
        for bad in ("upstream", "alpha", "1.0.0", "alpha 1.0", "alpha v1.0.0", "alpha  1.0.0", " alpha 1.0.0", "alpha 1.0.0 ", "alpha 1.0.0 and beta 2.0.0",
                    "alpha 01.0.0", "alpha 1.0.0-", "-alpha 1.0.0", "_alpha 1.0.0", "al pha 1.0.0", "alpha,beta 1.0.0", "alpha 1.0.0;rm",
                    "\u0430lpha 1.0.0", "alpha 1.0.0 (see the issue tracker)", "see https://example.invalid/issue/1", "alpha1.0.0"):
            with self.subTest(repr(bad)):
                refused(bad, "must be '<crate> <semver>'")
        # Empty or blank is its own, plainer error.
        for bad in ("", "   ", " "):
            with self.subTest(repr(bad)):
                refused(bad, "requires a non-empty 'upstream_blocker'")
        refused(None, "requires a non-empty 'upstream_blocker'", with_key=False)
        # upstream_blocker without the flag is refused, valid or not, empty or not, even when the flag is spelled out as false.
        for allow in (False,):
            for blocker in ("oauth2 4.4.2", "", "not a blocker"):
                with self.subTest((allow, blocker)):
                    refused(blocker, "only meaningful with allow_direct_duplicate = true", allow=allow)
        with self.assertRaises(deps_check.PolicyError) as ctx:
            deps_check._parse_skip(
                {"root": "inference-kit", "name": "thiserror", "version": "1.0.69", "reason": "r",
                 "expires": TODAY_DATE, "upstream_blocker": "oauth2 4.4.2"},
                "skip[0]", pairs,
            )
        self.assertIn("only meaningful with allow_direct_duplicate = true", str(ctx.exception))
        # An ordinary skip, with neither key, still loads, and a blocker is not read for it.
        plain = deps_check._parse_skip(
            {"root": "benixos", "name": "syn", "version": "2.0.119", "reason": "r", "expires": TODAY_DATE}, "skip[0]", pairs
        )
        self.assertEqual((plain.allow_direct_duplicate, plain.upstream_blocker), (False, ""))

    def test_sw_165c_the_command_line_has_no_way_to_hand_the_checker_another_pair(self) -> None:
        import ast

        tree = ast.parse((HERE / "deps_check.py").read_text(encoding="utf-8"))
        users = set()
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {n.arg for n in ast.walk(fn) if isinstance(n, ast.arg)}
                kws = {k.arg for n in ast.walk(fn) if isinstance(n, ast.Call) for k in n.keywords}
                if "allowed_direct_pairs" in names | kws:
                    users.add(fn.name)
        # Only the loader and the skip parser take the seam; main(), the sub-commands and the parser never see it.
        self.assertEqual(users, {"load_policy", "_parse_skip"})
        text = (HERE / "deps_check.py").read_text(encoding="utf-8")
        parser_src = text[text.index("def build_parser"):text.index("def main(")]
        for needle in ("pair", "DEPS_CHECK_DIRECT", "allow_direct", "environ"):
            self.assertNotIn(needle, parser_src)
        # Nothing reads the pair from the environment: the constant is the only source besides the seam.
        self.assertNotRegex(text, r"environ[^\n]*(PAIR|DIRECT_DUP)")

    def test_sw_166_a_skip_outside_the_pair_is_a_policy_error_through_the_command_line(self) -> None:
        # No seam here: this is the real CLI, in a subprocess, against a copy of the real public policy.
        base = Path(tempfile.mkdtemp(prefix="deps-pair-"))
        self.addCleanup(shutil.rmtree, base, True)
        pol = base / "policy"
        shutil.copytree(REPO_ROOT / "policy", pol)

        def skip(root: str, name: str) -> str:
            return (
                f'\n[[skip]]\nroot = "{root}"\nname = "{name}"\nversion = "0.1.0"\nreason = "r"\n'
                f'expires = {NEAR}\nallow_direct_duplicate = true\nupstream_blocker = "upstream 0.1.0"\n'
            )

        base_skips = (pol / "skip.toml").read_text(encoding="utf-8")

        def cli(root: str, name: str) -> subprocess.CompletedProcess:
            (pol / "skip.toml").write_text(base_skips + skip(root, name), encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(CHECKER), "--policy-dir", str(pol), "check", "--mode", "strict", "--repo", str(base), "--root", "benixos"],
                cwd=base, capture_output=True, text=True,
            )

        for root, name in (
            ("benixos", "serde"), ("benixos", "thiserror"), ("inference-kit", "serde"), ("inference-kit", "thiserror-impl"),
            ("inference-kit", "Thiserror"), ("identity-kit", "thiserror"),
        ):
            with self.subTest(f"{root}/{name}"):
                proc = cli(root, name)
                self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
                self.assertIn("allowed only for inference-kit/thiserror (DJ-1)", proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)
        # The one pair loads: whatever the run says next, it is not a policy error about the pair.
        proc = cli("inference-kit", "thiserror")
        self.assertNotIn("DJ-1", proc.stderr, proc.stdout + proc.stderr)
        policy = deps_check.load_policy(pol)
        self.assertTrue(any(s.allow_direct_duplicate and (s.root, s.name) == ("inference-kit", "thiserror") for s in policy.skips))

    def test_sw_167_unrelated_names_are_not_duplicates(self) -> None:
        infos = {("a", "1.0.0"): deps_check.CrateInfo("a", "1.0.0", None, None), ("b", "2.0.0"): deps_check.CrateInfo("b", "2.0.0", None, None)}
        self.assertEqual(self.found(infos), [])

    def test_sw_168_findings_are_reported_once(self) -> None:
        f = deps_check.Finding("c", "r", "m")
        g = deps_check.Finding("c", "r", "m2")
        h = deps_check.Finding("c", "r2", "m")
        i = deps_check.Finding("c2", "r", "m")
        self.assertEqual(deps_check._dedupe([f, f, g, h, i, f]), [f, g, h, i])


@unittest.skipIf(shutil.which("cargo") is None, "cargo is required for the gate-proof suite")
class CliAndBom(unittest.TestCase):
    """Invocation errors fail closed (exit 2) and the BOM says what it should, and fails when the closure is unknown."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-gate-cli-")
        self.fx = Fixture(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def refuses(self, *args: str, needle: str) -> None:
        proc = self.fx.run(*args)
        self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
        self.assertIn(needle, proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_sw_170_a_run_that_does_not_say_what_to_check_is_refused(self) -> None:
        self.refuses("check", "--mode", "strict", needle="give --repo PATH (with --root ID) or --all")
        self.refuses("bom", needle="give --repo PATH (with --root ID) or --all")
        self.refuses("check", "--repo", str(self.fx.repo), "--root", "nope", needle="unknown root 'nope'")
        # No --root, and nothing to infer it from (no remote, a directory that is no root's name).
        (self.fx.base / "nothing-here").mkdir()
        self.refuses("check", "--repo", str(self.fx.base / "nothing-here"), needle="cannot infer the root for")

    def test_sw_171_the_root_is_inferred_from_the_remote_in_every_spelling_and_not_from_a_longer_name(self) -> None:
        # The checkout's directory name must not match the root's name, or the name would answer and hide the remote.
        checkout = self.fx.base / "checkout"
        self.fx.repo.rename(checkout)
        subprocess.run(["git", "init", "-q", str(checkout)], check=True)

        def infer(url: str) -> str | None:
            subprocess.run(["git", "-C", str(checkout), "remote", "remove", "origin"], capture_output=True)
            subprocess.run(["git", "-C", str(checkout), "remote", "add", "origin", url], check=True)
            proc = self.fx.run("check", "--repo", str(checkout), "--vendor-dir", str(self.fx.vendor), "--today", TODAY, "--json")
            return json.loads(proc.stdout)["roots"][0]["root"] if proc.returncode in (0, 1) and proc.stdout.startswith("{") else None

        for url in (
            "https://example.invalid/fixture/repo.git", "https://example.invalid/fixture/repo.git/", "https://example.invalid/fixture/repo/",
            "git@example.invalid:fixture/repo.git", "https://example.invalid/fixture/repo",
        ):
            with self.subTest(url):
                self.assertEqual(infer(url), "fixture")
        self.assertIsNone(infer("https://example.invalid/fixture/other.git"))
        self.assertIsNone(infer("https://example.invalid/fixture/repo-extra.git"))

    def test_sw_172_a_bom_is_for_one_root_and_a_known_artifact(self) -> None:
        self.refuses("bom", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor), "--artifact", "nope", needle="unknown artifact 'nope' for root 'fixture'")
        # Two roots of one overlay in one repository: --root is needed to pick one.
        deps = self.fx.base / "oprepo" / "deps"
        write(deps / "roots.toml", "schema = 1\n" + "".join(f'[[root]]\nid = "o{i}"\nrepo = "ov/r{i}"\ntargets = {TARGETS_TOML}\nfirst_party = []\n' for i in (1, 2)))
        write(deps / "budgets.toml", "schema = 1\n")
        self.refuses("bom", "--repo", str(deps.parent), "--overlay", str(deps), needle="bom takes exactly one root")
        self.refuses("check", "--repo", str(self.fx.repo), "--root", "o1", "--overlay", str(deps), needle="comes from the overlay in")

    def test_sw_173_a_bom_of_a_closure_that_cannot_be_measured_fails_but_findings_alone_do_not(self) -> None:
        def bom(*extra: str) -> subprocess.CompletedProcess:
            return self.fx.run("bom", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor), "--today", TODAY, *extra)

        self.assertEqual(bom().returncode, 0)
        self.fx.app_deps["omega"] = '"1"'  # unlisted: a finding, but the BOM is still a faithful list
        self.fx.write_app()
        self.fx.lock()
        self.assertEqual(bom().returncode, 0)
        self.fx.app_deps["not-vendored"] = '"1"'  # cannot be resolved: the closure is unknown
        self.fx.write_app()
        self.assertEqual(bom().returncode, deps_check.EXIT_VIOLATIONS)
        self.fx.app_deps.pop("not-vendored")
        self.fx.write_app()
        (self.fx.repo / "Cargo.lock").unlink()
        self.assertEqual(bom().returncode, deps_check.EXIT_VIOLATIONS)

    def test_sw_174_bom_scopes_and_tiers_follow_how_a_crate_is_used(self) -> None:
        proc = self.fx.run("bom", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor), "--today", TODAY)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        bom = json.loads(proc.stdout)
        comps = {c["bom-ref"]: c for c in bom["components"]}
        self.assertEqual(comps["pkg:cargo/alpha@1.0.0"]["scope"], "required")
        self.assertEqual(comps["pkg:cargo/devonly@1.0.0"]["scope"], "optional")  # dev scope only
        self.assertEqual(comps["pkg:cargo/macro-a@1.0.0"]["scope"], "optional")  # proc-macro scope only
        self.assertEqual(comps["pkg:cargo/alpha@1.0.0"]["version"], "1.0.0")
        self.assertEqual(comps["path:app"]["scope"], "required")
        self.assertEqual({c["bom-ref"] for c in bom["components"]}, set(comps))
        self.assertEqual(bom["metadata"]["component"], {"type": "application", "bom-ref": "benixos:fixture", "name": "fixture"})
        props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        self.assertEqual(props, {"benixos:root": "fixture", "benixos:repo": "fixture/repo", "benixos:targets": ",".join(COUNTED_TARGETS)})
        self.assertEqual(bom["metadata"]["tools"]["components"], [{"type": "application", "name": "deps_check", "version": deps_check.TOOL_VERSION}])
        self.assertNotIn("timestamp", bom["metadata"])
        env = {**self.fx.env(), "SOURCE_DATE_EPOCH": "86400"}
        stamped = subprocess.run(
            [sys.executable, str(CHECKER), "--policy-dir", str(self.fx.policy), "bom", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor), "--today", TODAY],
            env=env, capture_output=True, text=True, cwd=self.fx.base,
        )
        self.assertEqual(json.loads(stamped.stdout)["metadata"]["timestamp"], "1970-01-02T00:00:00Z")
        env["SOURCE_DATE_EPOCH"] = "not-a-number"
        junk = subprocess.run(
            [sys.executable, str(CHECKER), "--policy-dir", str(self.fx.policy), "bom", "--repo", str(self.fx.repo), "--root", "fixture", "--vendor-dir", str(self.fx.vendor), "--today", TODAY],
            env=env, capture_output=True, text=True, cwd=self.fx.base,
        )
        self.assertNotIn("timestamp", json.loads(junk.stdout)["metadata"])
        self.assertEqual(deps_check._purl("a", "1.2.3"), "pkg:cargo/a@1.2.3")


class OverlayCodeownersPath(unittest.TestCase):
    def test_sw_180_an_overlay_directory_nested_in_its_repository_is_checked_under_its_own_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="deps-ov-co-") as tmp:
            repo = Path(tmp).resolve() / "repo"
            write(repo / "sub" / "deps" / "roots.toml", "schema = 1\n")
            write(repo / ".github" / "CODEOWNERS", "/deps/ @x\n")  # covers deps/, not sub/deps/
            root = deps_check.Root("ov", "o/r", "Cargo.toml", "Cargo.lock", list(COUNTED_TARGETS), {}, overlay_repo=repo, overlay_dir=repo / "sub" / "deps")
            found = deps_check.scan_static(_bare_policy(), root, repo, TODAY_DATE)
            self.assertEqual([(f.code, f.crate) for f in found], [("codeowners", "sub/deps")])
            write(repo / ".github" / "CODEOWNERS", "/sub/deps/ @x\n")
            self.assertEqual(deps_check.scan_static(_bare_policy(), root, repo, TODAY_DATE), [])
            # A directory that is not under the checked repository is named plainly.
            other = Path(tmp).resolve() / "other"
            write(other / "deps" / "roots.toml", "schema = 1\n")
            root.overlay_dir = other / "deps"
            write(repo / ".github" / "CODEOWNERS", "/nothing/ @x\n")
            found = deps_check.scan_static(_bare_policy(), root, repo, TODAY_DATE)
            self.assertEqual([f.crate for f in found], ["deps"])


class OwnerAllowlistProof(unittest.TestCase):
    """The owner allowlist of check-first-party: exact logins only, near misses are refused, and the pacing is real."""

    def test_sw_190_a_login_must_equal_an_allowed_login_not_resemble_one(self) -> None:
        problems = deps_check._owner_problems
        allowed_teams = ("github:slash-builder:crates", "github:o:t")
        for login in (
            "github:slash-builder:crates-x", "xgithub:slash-builder:crates", "xgithub:slash-builder:cratesx", " github:slash-builder:crates",
            "github:slash-builder:crates ", "github:slash-builder:crates\n", "GITHUB:SLASH-BUILDER:CRATES", "github:slash-builder:crate",
            "github:o:t2", "", "github",
        ):
            with self.subTest(login):
                _seen, found = problems([{"kind": "team", "login": login}], "team", allowed_teams)
                self.assertEqual(found, [f"{login!r} is not an allowed owner team"])
        for login in allowed_teams:
            self.assertEqual(problems([{"kind": "team", "login": login}], "team", allowed_teams), ([login], []))
        allowed_users = ("alice", "bob-2")
        for login in ("alice2", "xalice", "ali", " alice", "alice\n", "Alice", "bob", "bob-22", "alice,bob-2"):
            with self.subTest(login):
                self.assertEqual(problems([{"kind": "user", "login": login}], "user", allowed_users)[1], [f"{login!r} is not an allowed owner user"])
        self.assertEqual(problems([{"kind": "user", "login": "bob-2"}, {"kind": "user", "login": "alice"}], "user", allowed_users), (["bob-2", "alice"], []))
        self.assertEqual(problems([], "team", allowed_teams), ([], []))
        self.assertEqual(problems([{"kind": "team", "login": "x"}], "team", ()), (["x"], ["'x' is not an allowed owner team"]))

    def test_sw_191_the_kind_must_be_exactly_the_kind_asked_for_and_one_owner_is_one_problem(self) -> None:
        problems = deps_check._owner_problems
        for kind in ("user", "teams", "team-x", "Team", " team", "", None, 5):
            with self.subTest(repr(kind)):
                seen, found = problems([{"kind": kind, "login": "github:o:t"}], "team", ("github:o:t",))
                self.assertEqual(seen, ["github:o:t"])
                self.assertEqual(len(found), 1)
                self.assertIn("expected 'team'", found[0])
        # Wrong kind AND not on the list: one problem for that owner, and it is the kind.
        _seen, found = problems([{"kind": "user", "login": "stranger"}], "team", ("github:o:t",))
        self.assertEqual(found, ["'stranger' has kind 'user', expected 'team'"])
        _seen, found = problems([{"kind": "users", "login": "alice"}], "user", ("alice",))
        self.assertEqual(found, ["'alice' has kind 'users', expected 'user'"])
        # An owner without a usable login is shown as such, and is never allowed.
        for owner in ({"kind": "team"}, {"kind": "team", "login": None}, {"kind": "team", "login": 5}, {"kind": "team", "login": ["github:o:t"]}):
            with self.subTest(owner):
                seen, found = problems([owner], "team", ("github:o:t", "5"))
                self.assertEqual((seen, found), (["<no login>"], ["'<no login>' is not an allowed owner team"]))
        self.assertEqual(problems([{"login": "github:o:t"}], "team", ("github:o:t",))[1], ["'github:o:t' has kind 'None', expected 'team'"])

    def run_check(self, teams, users, *, delay="0", allowed_teams=(TEAM, TEAM + "-x", "github:other:crates"), allowed_users=(USER,)):
        with tempfile.TemporaryDirectory(prefix="owner-allow-") as tmp:
            pol = Path(tmp) / "policy"
            shutil.copytree(REPO_ROOT / "policy", pol)
            (pol / "first_party.toml").write_text(first_party_toml(["crate-a"], teams=allowed_teams, users=allowed_users))
            with _OwnerApi({"crate-a": (200, {"teams": teams}, {})}, {"crate-a": (200, {"users": users}, {})}) as api:
                return subprocess.run(
                    [sys.executable, str(CHECKER), "--policy-dir", str(pol), "check-first-party", "--online", "--api-base", api.base, "--delay", delay, "--retries", "0", "--timeout", "5"],
                    capture_output=True, text=True, timeout=120,
                )

    def test_sw_192_the_crates_own_team_must_be_one_of_its_owners_exactly_and_the_report_says_so_first(self) -> None:
        good = self.run_check([_team()], [_user()])
        self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
        for label, teams in {
            "an allowed near miss (prefix)": [_team(TEAM + "-x")],
            "another allowed team": [_team("github:other:crates")],
            "the login as a user": [_team(TEAM, kind="user")],
            "no teams at all": [],
        }.items():
            with self.subTest(label):
                proc = self.run_check(teams, [_user()])
                self.assertEqual(proc.returncode, deps_check.EXIT_VIOLATIONS, proc.stdout)
                line = next(l for l in proc.stdout.splitlines() if l.startswith("FAIL crate-a:"))
                self.assertTrue(line.startswith(f"FAIL crate-a: not owned by {TEAM}"), line)
        # Both a missing own team and a stranger: the own team is named first, then the rest, in order.
        proc = self.run_check([_team("github:other:crates")], [_user("stranger")])
        line = next(l for l in proc.stdout.splitlines() if l.startswith("FAIL crate-a:"))
        self.assertRegex(line, rf"^FAIL crate-a: not owned by {re.escape(TEAM)}; 'stranger' is not an allowed owner user \(teams: github:other:crates; users: stranger\)$")

    def test_sw_193_nothing_is_checked_without_the_allowlist_and_the_files_keys_are_required(self) -> None:
        policy = _bare_policy(["crate-a"])
        self.assertIsNone(policy.first_party_owners)
        args = argparse.Namespace(online=True, api_base="http://127.0.0.1:9", timeout=1.0, retries=0, delay=0.0)
        with self.assertRaises(deps_check.PolicyError) as ctx:
            deps_check.cmd_check_first_party(policy, args)
        self.assertIn("carries no owner allowlist", str(ctx.exception))

    def serve_and_run(self, names, delay, **api) -> list[float]:
        stamps: list[float] = []
        with tempfile.TemporaryDirectory(prefix="owner-pace-") as tmp:
            pol = Path(tmp) / "policy"
            shutil.copytree(REPO_ROOT / "policy", pol)
            (pol / "first_party.toml").write_text(first_party_toml(names))
            policy = deps_check.load_policy(pol)
            answers = {n: (200, {"teams": [_team()]}, {}) for n in names}
            with _OwnerApi(answers) as server:
                args = argparse.Namespace(online=True, api_base=server.base, timeout=5.0, retries=0, delay=delay)
                with unittest.mock.patch.object(deps_check.time, "sleep", side_effect=lambda s: stamps.append(s)):
                    with contextlib.redirect_stdout(io.StringIO()):
                        deps_check.cmd_check_first_party(policy, args)
        return stamps

    def test_sw_194_every_request_but_the_first_is_preceded_by_the_delay(self) -> None:
        self.assertEqual(self.serve_and_run(["crate-a"], 7.5), [7.5])  # team, pause, user: nothing before the first
        self.assertEqual(self.serve_and_run(["crate-a", "crate-b", "crate-c"], 2.5), [2.5] * 5)  # 6 requests, 5 pauses

    def test_sw_195_a_retry_waits_the_delay_and_the_first_try_does_not(self) -> None:
        pauses: list[float] = []
        ok = (200, {"teams": [_team()]}, {})
        with _OwnerApi({"crate-a": [(500, {}, {}), (500, {}, {}), ok]}) as api:
            with unittest.mock.patch.object(deps_check.time, "sleep", side_effect=lambda s: pauses.append(s)):
                teams = deps_check._owner_teams(api.base, "crate-a", 3.0, 2, 4.5)
        self.assertEqual(len(teams), 1)
        self.assertEqual(pauses, [4.5, 4.5])  # two retries, each after one pause; not the 3.0 timeout, not before the first try
        pauses.clear()
        with _OwnerApi({"crate-a": ok}) as api, unittest.mock.patch.object(deps_check.time, "sleep", side_effect=lambda s: pauses.append(s)):
            deps_check._owner_teams(api.base, "crate-a", 3.0, 2, 4.5)
        self.assertEqual(pauses, [])

    def test_sw_196_a_network_error_is_retried_like_a_busy_registry(self) -> None:
        import urllib.error

        class Resp:
            def __init__(self, body: bytes) -> None:
                self.body = body

            def __enter__(self):
                return self

            def __exit__(self, *a) -> None:
                return None

            def read(self, n: int) -> bytes:
                return self.body[:n]

        calls: list[int] = []

        class Opener:
            def open(self, req, timeout=None):
                calls.append(1)
                if len(calls) == 1:
                    raise urllib.error.URLError("connection refused")
                if len(calls) == 2:
                    raise TimeoutError("timed out")
                return Resp(json.dumps({"teams": [_team()]}).encode())

        with unittest.mock.patch.object(deps_check.urllib.request, "build_opener", return_value=Opener()):
            self.assertEqual(len(deps_check._owner_teams("http://127.0.0.1:1", "crate-a", 1.0, 2, 0)), 1)
            self.assertEqual(len(calls), 3)
            calls.clear()
            with self.assertRaises(RuntimeError) as ctx:
                deps_check._owner_teams("http://127.0.0.1:1", "crate-a", 1.0, 1, 0)
            self.assertEqual(str(ctx.exception), "unreachable (TimeoutError)")
            self.assertEqual(len(calls), 2)


@unittest.skipIf(shutil.which("git") is None, "git is required for the ratchet tests")
class RatchetObjects(unittest.TestCase):
    """A base commit whose objects cannot be read is a policy error, whatever part of the object database is missing."""

    setUp, tearDown, ratchet = Ratchet.setUp, Ratchet.tearDown, Ratchet.ratchet

    def drop(self, rev: str) -> None:
        sha = _git(self.top, "rev-parse", rev)
        obj = self.top / ".git" / "objects" / sha[:2] / sha[2:]
        self.assertTrue(obj.is_file(), obj)
        obj.chmod(0o644)
        obj.unlink()

    def test_sw_60_a_base_whose_root_tree_is_missing_cannot_be_listed(self) -> None:
        self.assertEqual(self.ratchet(self.base).returncode, deps_check.EXIT_OK)
        self.drop(f"{self.base}^{{tree}}")
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
        self.assertIn("git ls-tree", proc.stderr)
        self.assertIn("cannot ratchet (fail closed)", proc.stderr)

    def test_sw_61_a_base_whose_budgets_file_object_is_missing_cannot_be_read(self) -> None:
        self.drop(f"{self.base}:policy/budgets.toml")
        proc = self.ratchet(self.base)
        self.assertEqual(proc.returncode, deps_check.EXIT_ERROR, proc.stdout + proc.stderr)
        self.assertIn("git show", proc.stderr)
        self.assertIn("cannot ratchet (fail closed)", proc.stderr)


def _git_repo(path: Path, files: dict[str, str] | None = None) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    for rel, text in (files or {}).items():
        write(path / rel, text)
    if files:
        subprocess.run(["git", "-C", str(path), "add", "-A"], check=True)
    return path


class TreeParseClosure(unittest.TestCase):
    """The `cargo tree` line format `<features>|<package>|`: what the parse refuses, since it must be exact or raise."""

    def refuses(self, text: str) -> None:
        with self.assertRaises(RuntimeError):
            deps_check.parse_tree(text)

    def test_sw_200_a_package_line_has_exactly_the_shape_cargo_prints(self) -> None:
        for bad in (
            "|a|b v1.0.0|",  # a name that is not a crate name
            "|a.b v1.0.0|",
            "|a(b v1.0.0|",
            "|a v1.0|x|",  # a version that holds a bar
            "|a v1.0(x)|",  # ... or a parenthesis
            "|a v1.0.0 extra|",
            "|a v1.0.0 (|",
            "|a v1.0.0 ()x|",
            "|a v1.0.0 (proc-macro) junk|",
            "    |a v1.0.0|",  # indentation without a branch mark
            "|a v1.0.0|\n    |b v1.0.0|\n",  # ... also under a line that is one level up: still no branch mark
            "|├── a v1.0.0|",  # a branch mark after the bar is part of the package text
            "a v1.0.0|",  # no features field
            "|a v1.0.0",  # no closing bar
            "f g|a v1.0.0|",  # a space in the features
        ):
            with self.subTest(bad):
                self.refuses(bad + "\n")
        for ok, name, src in (
            ("|a v1.0.0|", "a", None),
            ("f1,f2|a v1.0.0 (/r/x)|", "a", "path:/r/x"),
            ("|a v1.0.0 (/r/ev|il)|", "a", "path:/r/ev|il"),
            ("|a v1.0.0 (/r/ev(il)|", "a", "path:/r/ev(il"),
            ("|a v1.0.0 (/r/x (/r/crates/app))|", "a", "path:/r/x (/r/crates/app)"),
            ("|a v1.0.0 (proc-macro) (/r/x)|", "a", "path:/r/x"),
            ("|a v1.0.0 (git+https://e.invalid/a.git#1)|", "a", "git+https://e.invalid/a.git#1"),
            ("|a v1.0.0 (C:\\\\r\\\\x)|", "a", "path:C:\\\\r\\\\x"),
            ("|a v1.0.0 (D:/r/x)|", "a", "path:D:/r/x"),
            ("|a v1.0.0| (*)", "a", None),
        ):
            with self.subTest(ok):
                (n,) = deps_check.parse_tree(ok + "\n")
                self.assertEqual((n.name, n.source), (name, src))
        (n,) = deps_check.parse_tree("|a v1.0.0 (proc-macro)|\n")
        self.assertTrue(n.proc_macro)
        (n,) = deps_check.parse_tree("|a v1.0.0 (/proc-macro)|\n")
        self.assertFalse(n.proc_macro)
        (n,) = deps_check.parse_tree("f1,,f2|a v1.0.0|\n")
        self.assertEqual(n.features, ["f1", "f2"])
        (n,) = deps_check.parse_tree("|a v1.0.0 (/r/line\u2028sep\x85x)|\n")  # not a line break to the parse
        self.assertEqual(n.source, "path:/r/line\u2028sep\x85x")
        nodes = deps_check.parse_tree("|a v1.0.0|\n└── |b v1.0.0|\n    └── |c v1.0.0|\n")
        self.assertEqual([x.depth for x in nodes], [0, 1, 2])
        nodes = deps_check.parse_tree("|a v1.0.0|\n├── |b v1.0.0|\n│   └── |c v1.0.0|\n└── |d v1.0.0|\n")
        self.assertEqual([(x.name, x.depth) for x in nodes], [("a", 0), ("b", 1), ("c", 2), ("d", 1)])

    def test_sw_200b_a_line_cannot_be_deeper_than_one_level_below_the_line_above_it(self) -> None:
        # Anything else would make the line a root of its own, with a runtime scope and no parent: `evil` below is not
        # a dependency of `app`, so it is refused rather than read as one more crate of the closure.
        for bad in (
            "|app v0.1.0 (/r)|\n        └── |evil v1.0.0|\n",
            "|app v0.1.0 (/r)|\n└── |a v1.0.0|\n        └── |evil v1.0.0|\n",
            "    └── |a v1.0.0|\n",  # a block that starts indented
            "|a v1.0.0|\n\n└── |b v1.0.0|\n",  # a blank line ends the tree: the next line starts a new one at depth 0
            "|a v1.0.0|\n├── |b v1.0.0|\n│   │   └── |c v1.0.0|\n",
        ):
            with self.subTest(bad):
                with self.assertRaises(RuntimeError) as ctx:
                    deps_check.parse_tree(bad)
                self.assertIn("deeper than the line above it", str(ctx.exception))
        # What cargo prints is accepted: one level down, any number of levels back up, a new tree after a blank line.
        text = "|a v1.0.0|\n├── |b v1.0.0|\n│   └── |c v1.0.0|\n│       └── |d v1.0.0|\n└── |e v1.0.0|\n\n|f v1.0.0|\n└── |g v1.0.0|\n"
        nodes = deps_check.parse_tree(text)
        self.assertEqual([(n.name, n.depth, n.parent.name if n.parent else None) for n in nodes],
                         [("a", 0, None), ("b", 1, "a"), ("c", 2, "b"), ("d", 3, "c"), ("e", 1, "a"), ("f", 0, None), ("g", 1, "f")])

    def test_sw_201_a_directory_name_with_a_branch_mark_in_it_is_not_a_branch(self) -> None:
        (n,) = deps_check.parse_tree("|a v1.0.0 (/r/├── x/└── y)|\n")
        self.assertEqual((n.depth, n.source), (0, "path:/r/├── x/└── y"))

    def test_sw_202_a_path_package_is_what_its_directory_says_it_is(self) -> None:
        with tempfile.TemporaryDirectory(prefix="verify-") as tmp:
            d = Path(tmp) / "pkg"
            write(d / "Cargo.toml", '[package]\nname = "a"\nversion = "1.0.0"\n')
            line = lambda name, ver, path: deps_check.parse_tree(f"|{name} v{ver} ({path})|\n")
            deps_check.verify_path_nodes(line("a", "1.0.0", d))
            write(d / "Cargo.toml", '[package]\nname = "a"\nversion.workspace = true\n')
            deps_check.verify_path_nodes(line("a", "1.0.0", d))  # an inherited version is a table: not compared
            for name, ver in (("b", "1.0.0"), ("a", "2.0.0")):
                write(d / "Cargo.toml", '[package]\nname = "a"\nversion = "1.0.0"\n')
                with self.assertRaises(deps_check.CargoError):
                    deps_check.verify_path_nodes(line(name, ver, d))
            write(d / "Cargo.toml", '[package]\nname = 5\nversion = "1.0.0"\n')
            with self.assertRaises(deps_check.CargoError):
                deps_check.verify_path_nodes(line("a", "1.0.0", d))
            for text in ("this is [not toml", '[workspace]\nmembers = []\n', "[package]\n"):
                write(d / "Cargo.toml", text)
                with self.assertRaises(deps_check.CargoError):
                    deps_check.verify_path_nodes(line("a", "1.0.0", d))
            with self.assertRaises(deps_check.CargoError):
                deps_check.verify_path_nodes(line("a", "1.0.0", Path(tmp) / "missing"))
            # A registry crate has no directory to check, and a directory is read once however many nodes name it.
            deps_check.verify_path_nodes(deps_check.parse_tree("|a v1.0.0|\n"))
            write(d / "Cargo.toml", '[package]\nname = "a"\nversion = "1.0.0"\n')
            deps_check.verify_path_nodes(deps_check.parse_tree(f"|a v1.0.0 ({d})|\n└── |a v1.0.0 ({d})|\n"))


class TrackedNamesClosure(unittest.TestCase):
    """The names git tracks, read exactly, and what is made of them."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tracked-")
        self.base = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_sw_210_tracked_names_are_the_index_exactly_and_the_environment_cannot_redirect_them(self) -> None:
        a = _git_repo(self.base / "a", {"a.txt": "1", "dir/b.txt": "2"})
        b = _git_repo(self.base / "b", {"other.txt": "x"})
        self.assertEqual(sorted(deps_check.tracked_files(a)), ["a.txt", "dir/b.txt"])
        self.assertEqual(deps_check.tracked_files(_git_repo(self.base / "empty")), [])
        for var, value in (
            ("GIT_DIR", str(b / ".git")),
            ("GIT_INDEX_FILE", str(b / ".git" / "index")),
            ("GIT_WORK_TREE", str(b)),
            ("GIT_COMMON_DIR", str(b / ".git")),
        ):
            with self.subTest(var), unittest.mock.patch.dict(os.environ, {var: value}):
                self.assertEqual(sorted(deps_check.tracked_files(a)), ["a.txt", "dir/b.txt"])

    def test_sw_211_a_configured_fsmonitor_hook_is_never_run(self) -> None:
        repo = _git_repo(self.base / "r", {"a.txt": "1"})
        mark = self.base / "MARK"
        hook = self.base / "hook.sh"
        hook.write_text(f'#!/bin/sh\ntouch {mark}\nprintf "\\0"\n')
        hook.chmod(0o755)
        subprocess.run(["git", "-C", str(repo), "config", "core.fsmonitor", str(hook)], check=True)
        self.assertEqual(deps_check.tracked_files(repo), ["a.txt"])
        self.assertFalse(mark.exists(), "a repository's own fsmonitor hook ran")

    def test_sw_212_what_is_not_a_checkout_has_no_tracked_names_and_what_is_a_broken_checkout_is_an_error(self) -> None:
        export = self.base / "export"
        write(export / "a.txt", "1")
        self.assertIsNone(deps_check.tracked_files(export))
        # `.git` as a file (a worktree or a submodule) that points nowhere, and as a directory that is not a repository.
        (export / ".git").write_text("gitdir: /nonexistent/for/sure\\n")
        with self.assertRaises(deps_check.GitError):
            deps_check.tracked_files(export)
        (export / ".git").unlink()
        (export / ".git").mkdir()
        with self.assertRaises(deps_check.GitError):
            deps_check.tracked_files(export)

    def test_sw_213_names_are_decoded_from_bytes_without_losing_any_and_empty_entries_are_dropped(self) -> None:
        fake = subprocess.CompletedProcess([], 0, stdout=b"a/\xffb\x00c\x00\x00", stderr=b"")
        with unittest.mock.patch.object(deps_check.subprocess, "run", return_value=fake):
            names = deps_check.tracked_files(self.base)
        self.assertEqual(names, [os.fsdecode(b"a/\xffb"), "c"])
        self.assertNotEqual(names[0], "a/b")

    def test_sw_214_caseless_keys_follow_unicode_matching(self) -> None:
        key = deps_check._caseless_key
        self.assertEqual(key("Crates/Foo"), key("crates/FOO"))
        self.assertEqual(key("caf\u00e9"), key("cafe\u0301"))  # composed and decomposed
        self.assertEqual(key("CAF\u00c9"), key("cafe\u0301"))
        self.assertEqual(key("stra\u00dfe"), key("STRASSE"))  # case folding, not lower-casing
        self.assertEqual(key("a\u0345\u0300"), key("a\u0300\u0345"))  # marks are put in canonical order before folding
        self.assertNotEqual(key("crates/foo"), key("crates/fo0"))
        self.assertNotEqual(key("crates/foo"), key("crates/foo "))

    def test_sw_215_a_tracked_path_that_is_inside_an_owned_directory_only_when_case_is_ignored_is_a_variant(self) -> None:
        variants = deps_check.case_variants
        tracked = ["crates/foo/a.rs", "crates/Foo/b.rs", "crates/FOO", "crates/foo", "crates/foolish/c.rs", "crates/foobar", "x/crates/foo/d.rs", "crates/f\u00f6o/e.rs"]
        self.assertEqual(variants(tracked, "crates/foo"), ["crates/FOO", "crates/Foo/b.rs"])
        self.assertEqual(variants(tracked, "crates/foo/"), ["crates/FOO", "crates/Foo/b.rs"])
        self.assertEqual(variants(["crates/Foo/b.rs", "crates/Fo/c"], "crates/Foo"), [])  # exact spelling is not a variant
        self.assertEqual(variants(["a/B", "a/b/c", "A/b"], "a/b"), ["A/b", "a/B"])
        self.assertEqual(variants(["README", "readme"], "."), [])
        self.assertEqual(variants(["b/Z", "b/z", "b/Y"], "B"), ["b/Y", "b/Z", "b/z"])  # sorted

    def test_sw_216_the_files_of_a_member_are_the_tracked_ones_exactly_spelled_plus_what_is_on_disk(self) -> None:
        repo = self.base / "repo"
        write(repo / "crates" / "app" / "Cargo.toml", "x = 1\n")
        write(repo / "crates" / "app" / "src" / "lib.rs", "//\n")
        tracked = ["crates/app/Cargo.toml", "crates/app/Cargo.toml", "crates/App/evil.rs", "crates/app/gone.rs", "crates/appx/y", "other"]
        self.assertEqual(
            deps_check._member_files(repo, "crates/app", tracked),
            ["crates/app/Cargo.toml", "crates/app/gone.rs", "crates/app/src/lib.rs"],
        )
        # A member that is missing on disk, or a symlink, is read from the index alone, still without duplicates.
        self.assertEqual(deps_check._member_files(repo, "crates/ghost", ["crates/ghost/a", "crates/ghost/a", "crates/ghost/b"]), ["crates/ghost/a", "crates/ghost/b"])
        outside = self.base / "outside"
        write(outside / "secret.rs", "//\n")
        (repo / "linked").symlink_to(outside, target_is_directory=True)
        self.assertEqual(deps_check._member_files(repo, "linked", ["linked/a"]), ["linked/a"])
        self.assertEqual(deps_check._member_files(repo, "linked"), [])
        # The repository root as a member takes every tracked path.
        self.assertEqual(deps_check._under(["a/b", "c"], "."), ["a/b", "c"])
        self.assertEqual(deps_check._under(["a/b", "c"], ""), ["a/b", "c"])
        self.assertEqual(deps_check._under(["a/b", "ab/c", "c"], "a"), ["a/b"])
        self.assertEqual(deps_check._under(["a/b", "ab/c", "c"], "/a/"), ["a/b"])

    def test_sw_217_control_characters_in_a_name_are_refused_wherever_the_name_is_seen(self) -> None:
        repo = self.base / "repo"
        names = ["a\nb", "c\td", "e\x7ff", "g\x01h", "i\rj", "k\x1fl", "m\x00n".replace("\x00", "\x1e"), "o\x0bp"]
        for n in names:
            write(repo / "dir" / n, "x")
        write(repo / "ok name é" / "f", "x")
        write(repo / "target" / "q\nr", "x")  # build directories are walked; .git is never entered
        write(repo / "node_modules" / "q\ns", "x")
        write(repo / ".git" / "q\nt", "x")
        found = deps_check._scan_control_names(repo, "r", None)
        self.assertEqual(
            [f.crate for f in found],
            sorted([*(f"dir/{n}" for n in names), "target/q\nr", "node_modules/q\ns"]),
        )
        self.assertTrue(all(f.code == "unsafe-path-name" and f.root == "r" for f in found))
        # A name only in the index (a path git tracks that the working tree does not show) is found too.
        empty = self.base / "empty-dir"
        empty.mkdir()
        found = deps_check._scan_control_names(empty, "r", ["x/ok", "x/bad\nname", "y\tz"])
        self.assertEqual([f.crate for f in found], ["x/bad\nname", "y\tz"])
        self.assertEqual(deps_check._scan_control_names(empty, "r", None), [])
        write(repo / "bigger" / "keep", "x")
        for i in range(8):
            write(repo / "many" / f"n{9 - i}\n", "x")  # enough names that a set's own order would not be sorted by chance
        found = deps_check._scan_control_names(repo, "r", None)
        self.assertEqual([f.crate for f in found], sorted(f.crate for f in found))

    def test_sw_218_a_case_collision_names_the_overlay_directory_by_its_path_in_the_repository(self) -> None:
        repo = _git_repo(self.base / "repo", {"sub/deps/roots.toml": "schema = 1\n", ".github/CODEOWNERS": "* @x\n"})
        blob = subprocess.run(["git", "-C", str(repo), "hash-object", "-w", "--stdin"], input=b"x", capture_output=True, check=True).stdout.decode().strip()
        subprocess.run(["git", "-C", str(repo), "update-index", "--add", "--cacheinfo", f"100644,{blob},Sub/deps/evil"], check=True)
        root = deps_check.Root("ov", "o/r", "Cargo.toml", "Cargo.lock", list(COUNTED_TARGETS), {}, overlay_repo=repo, overlay_dir=repo / "sub" / "deps")
        found = [f for f in deps_check.scan_static(_bare_policy(), root, repo, TODAY_DATE) if f.code == "case-collision"]
        self.assertEqual([f.crate for f in found], ["Sub/deps/evil"])
        self.assertIn("the overlay sub/deps/ (sub/deps/)", found[0].message)
        # A first-party member is checked the same way, and a repository that is not a checkout has no index to read.
        root2 = deps_check.Root("r", "o/r", "Cargo.toml", "Cargo.lock", list(COUNTED_TARGETS), {"sub/deps": "m"})
        found = [f for f in deps_check.scan_static(_bare_policy(), root2, repo, TODAY_DATE) if f.code == "case-collision"]
        self.assertEqual([f.crate for f in found], ["Sub/deps/evil"])
        self.assertIn("first-party member m (sub/deps/)", found[0].message)
        export = self.base / "export"
        write(export / "sub" / "deps" / "roots.toml", "schema = 1\n")
        write(export / ".github" / "CODEOWNERS", "* @x\n")
        self.assertEqual([f.code for f in deps_check.scan_static(_bare_policy(), root, export, TODAY_DATE) if f.code in ("case-collision", "git-unreadable")], [])
        (export / ".git").mkdir()
        self.assertEqual([f.code for f in deps_check.scan_static(_bare_policy(), root, export, TODAY_DATE) if f.code in ("case-collision", "git-unreadable")], ["git-unreadable"])


_CTRL_ODD = "pkg)|\nforged"  # a newline in a directory name: what splits a `cargo tree` line into two


def _unsafe_names(findings: list[dict]) -> list[str]:
    return sorted(f["crate"] for f in findings if f["code"] == "unsafe-path-name")


class ControlNameScanUnit(unittest.TestCase):
    """The control-character name scan also walks target/ and node_modules/ (never .git)."""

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
                self.make(f"{rel}/{_CTRL_ODD}")
                self.assertEqual(self.found(), [f"{rel}/{_CTRL_ODD}"])
                shutil.rmtree(self.repo / rel.split("/")[0])

    def test_b_a_control_character_file_name_under_target_is_found_too(self) -> None:
        try:
            write(self.repo / "target" / "debug" / "f\ng.d", "x\n")
        except OSError as exc:
            self.skipTest(f"cannot create a newline file name: {exc}")
        self.assertEqual(self.found(), ["target/debug/f\ng.d"])

    def test_c_git_is_never_entered(self) -> None:
        self.make(f".git/{_CTRL_ODD}")
        self.make(f"sub/.git/{_CTRL_ODD}")
        self.make(f".git/modules/x/{_CTRL_ODD}")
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
            "zz\nlast",
            f"crates/app/target/{_CTRL_ODD}",
            f"node_modules/{_CTRL_ODD}",
            "a/b/c\rd",
            "docs/f\ng.txt",
            f"target/debug/{_CTRL_ODD}",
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
        write(outside / _CTRL_ODD / "f.txt", "x\n")
        self.make(f"node_modules/real/{_CTRL_ODD}")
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
        self.assertEqual(found, sorted([f"node_modules/real/{_CTRL_ODD}", "node_modules/s\nlink"]))

    def test_h_a_directory_that_cannot_be_listed_is_a_finding_not_silence(self) -> None:
        locked = self.repo / "target" / "locked"
        write(locked / _CTRL_ODD / "f.txt", "x\n")
        os.chmod(locked, 0o111)
        try:
            if os.geteuid() == 0 or os.access(locked, os.R_OK):
                self.skipTest("this user can list a mode 0111 directory")
            (f,) = deps_check._scan_control_names(self.repo, "r", None)
        finally:
            os.chmod(locked, 0o755)  # tearDown must be able to delete it
        self.assertEqual((f.code, f.crate), ("unreadable-dir", "target/locked"))
        self.assertIn("fail closed", f.message)


class UnreadableDirectories(unittest.TestCase):
    """What `unreadable-dir` is, exactly: the mode for the checking user decides, never the owner or the name. These tests
    change modes, so they skip as root (root lists everything); the EPERM and root-less cases below do not need a mode."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-ctrl-")
        self.repo = Path(self._tmp.name)
        self.locked: list[Path] = []

    def tearDown(self) -> None:
        for path in reversed(self.locked):  # the outermost first: the inner ones cannot be reached before it
            os.chmod(path, 0o755)
        self._tmp.cleanup()

    def lock(self, rel: str, mode: int, *, files: tuple[str, ...] = ("f.txt",)) -> Path:
        """Make ``rel`` a directory holding ``files`` and a bad name, then take its mode away. Inner directories are locked first."""
        if os.geteuid() == 0:
            self.skipTest("root can list a directory of any mode")
        path = self.repo / rel if rel != "." else self.repo
        for name in files:
            write(path / name, "x\n")
        if rel != ".":
            write(path / _CTRL_ODD / "f.txt", "x\n")
        os.chmod(path, mode)
        self.locked.append(path)
        return path

    def found(self) -> list[tuple[str, str]]:
        return [(f.code, f.crate) for f in deps_check._scan_control_names(self.repo, "r", None)]

    def test_a_several_unreadable_directories_are_all_reported_in_sorted_order(self) -> None:
        # Planted so that sorted order (a-top before a/b/deep, since '-' < '/') differs from walk order (a entered before a-top).
        names = ["zz", "target/cache", "node_modules/pkg", "a/b/deep", "a-top", "crates/app/target"]
        for rel in names:
            self.lock(rel, 0o111)
        self.assertEqual(self.found(), [("unreadable-dir", n) for n in sorted(names)])

    def test_b_unreadable_inside_node_modules_and_deeper_is_reported(self) -> None:
        self.lock("node_modules/pkg/lib/inner", 0o111)
        self.assertEqual(self.found(), [("unreadable-dir", "node_modules/pkg/lib/inner")])

    def test_c_mode_0000_and_0111_fail_closed_and_0555_passes(self) -> None:
        self.lock("none", 0o000)
        self.lock("exec_only", 0o111)
        self.lock("read_exec", 0o555, files=("ok.txt",))
        # A 0555 directory is listable and traversable; the planted bad name inside it is found, not reported as unreadable.
        self.assertEqual(self.found(), [("unreadable-dir", "exec_only"), ("unreadable-dir", "none"), ("unsafe-path-name", f"read_exec/{_CTRL_ODD}")])

    def test_d_only_the_outermost_of_nested_unreadable_directories_is_reported(self) -> None:
        self.lock("outer/inner", 0o111)  # inner first, then the directory that hides it
        self.lock("outer", 0o111)
        self.assertEqual(self.found(), [("unreadable-dir", "outer")])

    def test_e_a_listable_but_not_traversable_directory_reports_each_subdirectory(self) -> None:
        # 0444: the names in it can be read, nothing under it can be entered. A bad file name directly inside is still found.
        ro = self.lock("ro", 0o444, files=())
        os.chmod(ro, 0o755)
        for rel in ["sub1/x", "sub2/x", "f\ng.txt"]:
            write(ro / rel, "x\n")
        os.chmod(ro, 0o444)
        self.assertEqual(
            self.found(),
            [  # the planted bad-named directory is a subdirectory too: it is named, and it cannot be entered
                ("unreadable-dir", f"ro/{_CTRL_ODD}"), ("unreadable-dir", "ro/sub1"), ("unreadable-dir", "ro/sub2"),
                ("unsafe-path-name", "ro/f\ng.txt"), ("unsafe-path-name", f"ro/{_CTRL_ODD}"),
            ],
        )

    def test_f_a_symlink_to_an_unreadable_directory_outside_the_tree_is_not_flagged(self) -> None:
        outside = Path(self._tmp.name + "-outside")
        self.addCleanup(shutil.rmtree, outside, True)
        write(outside / "d" / "f.txt", "x\n")
        os.chmod(outside / "d", 0o111)
        self.addCleanup(os.chmod, outside / "d", 0o755)
        if os.geteuid() == 0:
            self.skipTest("root can list a directory of any mode")
        write(self.repo / "node_modules" / "ok" / "f.txt", "x\n")
        try:
            os.symlink(outside / "d", self.repo / "node_modules" / "lnk")
        except OSError as exc:
            self.skipTest(f"cannot symlink: {exc}")
        self.assertEqual(self.found(), [])

    def test_g_an_unreadable_repository_root_is_reported_as_the_root(self) -> None:
        self.lock(".", 0o111, files=())
        self.assertEqual(self.found(), [("unreadable-dir", ".")])

    def test_h_an_eperm_from_the_walk_is_reported_like_an_eacces(self) -> None:
        # macOS privacy protection (TCC) answers a listing with EPERM, not EACCES; no mode is involved, so root does not skip it.
        denied = str(self.repo / "target" / "tcc")

        def fake_walk(top, onerror=None, **_kw):
            if onerror is not None:
                onerror(PermissionError(errno.EPERM, "Operation not permitted", denied))
            yield str(top), [], []

        with unittest.mock.patch.object(deps_check.os, "walk", fake_walk):
            (f,) = deps_check._scan_control_names(self.repo, "r", None)
        self.assertEqual((f.code, f.crate), ("unreadable-dir", "target/tcc"))
        self.assertIn("Operation not permitted", f.message)

    def test_i_an_error_with_no_filename_is_still_a_finding(self) -> None:
        def fake_walk(top, onerror=None, **_kw):
            if onerror is not None:
                onerror(OSError(errno.EIO, "Input/output error"))
            yield str(top), [], []

        with unittest.mock.patch.object(deps_check.os, "walk", fake_walk):
            self.assertEqual([(f.code, f.crate) for f in deps_check._scan_control_names(self.repo, "r", None)], [("unreadable-dir", ".")])

    def test_j_a_readable_tree_has_no_such_finding(self) -> None:
        write(self.repo / "target" / "debug" / "f.txt", "x\n")
        write(self.repo / "node_modules" / "p" / "f.txt", "x\n")
        self.assertEqual(self.found(), [])


@unittest.skipIf(shutil.which("cargo") is None, "cargo is required for the gate-proof suite")
class ControlNameExportProof(unittest.TestCase):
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
        self.plant(f"target/{_CTRL_ODD}")
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"unsafe-path-name"}, out)
        self.assertEqual(_unsafe_names(findings), [f"target/{_CTRL_ODD}"], out)

    def test_h_a_newline_directory_under_node_modules_fails_by_name_in_an_export(self) -> None:
        self.plant(f"node_modules/{_CTRL_ODD}")
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"unsafe-path-name"}, out)
        self.assertEqual(_unsafe_names(findings), [f"node_modules/{_CTRL_ODD}"], out)

    def test_i_a_checkout_does_not_read_the_name_inside_dot_git(self) -> None:
        env = {"GIT_CONFIG_NOSYSTEM": "1", "PATH": os.environ["PATH"], "HOME": self._tmp.name}
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.fx.repo)], check=True, capture_output=True, env=env)
        self.plant(f".git/{_CTRL_ODD}")
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(_unsafe_names(findings), [], out)

    def test_j_every_bad_name_fails_by_name_and_is_listed_in_order(self) -> None:
        for rel in [f"target/{_CTRL_ODD}", f"node_modules/{_CTRL_ODD}", "crates/app/q\nr", "a\nb"]:
            self.plant(rel)
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        listed = [f["crate"] for f in findings if f["code"] == "unsafe-path-name"]
        self.assertEqual(listed, sorted([f"target/{_CTRL_ODD}", f"node_modules/{_CTRL_ODD}", "crates/app/q\nr", "a\nb"]), out)

    def test_k_a_directory_that_cannot_be_listed_fails_strict(self) -> None:
        locked = self.fx.repo / "target" / "locked"
        self.plant("target/locked/" + _CTRL_ODD)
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
        self.plant(f".git/{_CTRL_ODD}")
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertEqual(codes(findings), {"git-unreadable"}, out)

    def test_m_a_dependency_that_reaches_into_a_planted_dot_git_still_fails(self) -> None:
        env = {"GIT_CONFIG_NOSYSTEM": "1", "PATH": os.environ["PATH"], "HOME": self._tmp.name}
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.fx.repo)], check=True, capture_output=True, env=env)
        odd_dir = self.fx.repo / ".git" / _CTRL_ODD
        try:
            write(odd_dir / "Cargo.toml", '[package]\nname = "evilpkg"\nversion = "0.3.0"\nedition = "2021"\n')
            write(odd_dir / "src" / "lib.rs", "// forged\n")
        except OSError as exc:
            self.skipTest(f"cannot create {_CTRL_ODD!r}: {exc}")
        self.fx.app_deps["evilpkg"] = "{ path = " + json.dumps(f"../../.git/{_CTRL_ODD}") + " }"
        self.fx.write_app()
        self.fx.lock()
        rc, findings, out = self.fx.check("strict")
        self.assertEqual(rc, deps_check.EXIT_VIOLATIONS, out)
        self.assertNotIn("unsafe-path-name", codes(findings), "the name scan is blind inside .git by design")
        self.assertLessEqual({"cargo-tree-failed", "path-not-first-party"}, codes(findings), out)


if __name__ == "__main__":
    unittest.main()
