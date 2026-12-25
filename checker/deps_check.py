#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""deps_check: the BenixOS third-party crate policy checker.

Python 3.11+ standard library only (``tomllib``). Hermetic and offline: every
closure is measured with ``cargo tree --locked --offline`` (never
``cargo metadata``), and cargo is run from a neutral working directory so a
repository's own ``.cargo/config.toml`` or ``rust-toolchain.toml`` is never
loaded. Those files are scanned statically instead.

Subcommands
  census          measure third-party closures for the artifacts in budgets.toml
  check           enforce the policy (--mode advisory|strict) on --repo PATH or --all
  generate-deny   write deny/deny.toml for cargo-deny 0.20.2 (--check for drift)
  bom             emit a CycloneDX 1.5 JSON bill of materials with tiers and checksums
  ratchet         prove budgets.toml only ratcheted down against a git ref (fails closed on a bad ref)
  check-first-party --online
                  confirm on crates.io that every crate in first_party.toml is owned by the studio team (the only network use)

--overlay <repo>/deps (on every subcommand that reads roots) merges a private repository's own roots.toml, budgets.toml
and optional skip.toml, so the public registry never names a private repository. See README.md, "Overlays".

Rules (DEP-1 to DEP-12) are described in README.md.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import difflib
import fnmatch
import hashlib
import http.client
import json
import math
import os
import posixpath
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

TOOL_NAME = "deps_check"
TOOL_VERSION = "0.1.0"
SCHEMA = 1

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_POLICY_DIR = REPO_ROOT / "policy"
DEFAULT_DENY_PATH = REPO_ROOT / "deny" / "deny.toml"

CRATES_IO_SOURCES = frozenset(
    {
        "registry+https://github.com/rust-lang/crates.io-index",
        "sparse+https://index.crates.io/",
    }
)
CRATES_IO_INDEX = "https://github.com/rust-lang/crates.io-index"

SCOPES = ("runtime", "build", "proc-macro", "dev")
CODEOWNERS_LOCATIONS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
SKIP_DIRS = frozenset({".git", "target", "node_modules"})
# The one directory the control-character name scan never enters. target/ and node_modules/ are walked there: in an export
# (no .git) a newline-named directory under either is still a name `cargo tree` would print raw.
NAME_SCAN_SKIP_DIRS = frozenset({".git"})
FORBIDDEN_CONFIG_KEYS = ("source", "patch", "registries", "registry", "paths")
DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")
# Build-dependencies that mean a crate compiles or links native code (overridable in native.toml [detect]).
DEFAULT_NATIVE_BUILD_DEPS = ("cc", "cmake", "bindgen", "pkg-config", "vcpkg", "cxx-build", "nasm-rs")
# Files whose symlinking would hide them from the static scan (os.walk never follows a symlinked directory).
SYMLINK_GUARDED = frozenset({".cargo", "Cargo.toml", "Cargo.lock"})

EXIT_OK = 0
EXIT_VIOLATIONS = 1
EXIT_ERROR = 2

# The counted host profiles: every root names these, and every budget is the maximum over them.
REQUIRED_TARGETS = (
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
)
# A target is handed to cargo, so it must be a plain target triple and can never look like an option: two to four
# dash-separated words of [a-z0-9_] (a dot only inside a word, the first word included), at most 64 characters, never a
# `.json` target file. It cannot start with '-' and cannot contain '=', a quote or whitespace. Matched with fullmatch,
# never `$`, which also accepts a trailing newline. Every entry of `rustc --print target-list` fits.
_WORD = r"[a-z0-9_]+(?:\.[a-z0-9_]+)*"
_TARGET_RE = re.compile(rf"{_WORD}(?:-{_WORD}){{1,3}}")
_TARGET_MAX_LEN = 64
# An overlay skip may name a date at most this many days after the check date (UTC today): it is the one relaxation a
# repository can grant itself, so it must be re-dated and re-reviewed.
OVERLAY_SKIP_MAX_DAYS = 90
# DJ-1 narrow direct-duplicate escape (public policy/skip.toml only): shares the same 90-day expiry cap (UTC today).
DIRECT_SKIP_MAX_DAYS = 90
# DJ-1: the ONE (root, crate) pair that may use the escape. DJ ruled: keep DEP-4 and add a single narrow, dated,
# security-reviewed escape for `thiserror` in `inference-kit` only, where the older duplicate comes from an upstream we
# cannot bump. It is a constant here and not a field of policy/skip.toml on purpose: policy data alone must never be able
# to add a pair, because CI runs this checker against the policy of the same pull request. Widening the set is a new
# ruling plus a reviewed change to this line (checker/ is covered by CODEOWNERS). `load_policy(allowed_direct_pairs=...)` is
# the only way to hand another set to the checker and it is a test seam: the command line never passes it.
DIRECT_DUPLICATE_ALLOWED_PAIRS = frozenset({("inference-kit", "thiserror")})
# DJ-1: `upstream_blocker` names the crates.io crate and version that pull in the OLDER duplicate, as `<crate> <semver>`.
# It is read by people and printed in reports, so it is short, ASCII, one line and carries no control or format character.
UPSTREAM_BLOCKER_MAX_LEN = 300
# DJ-1: crypto, TLS and secret-handling families may never use the direct-duplicate escape. Matched against the
# canonical crates.io spelling (lowercase, '_' folded to '-'): exact names below, plus the `aws-lc-*`, `openssl-*`, `rand-*`
# and `rustls-*` prefixes (covering aws-lc-rs, openssl-src, rand_core, rand_chacha, rustls-webpki, rustls-pki-types, etc.).
# README.md (DEP-4) lists the same names; a test keeps the two in step.
DIRECT_SKIP_DENYLIST = frozenset(
    {
        "aead",
        "aes",
        "aes-gcm",
        "aes-gcm-siv",
        "argon2",
        "bcrypt",
        "blake2",
        "blake3",
        "chacha20",
        "chacha20poly1305",
        "cipher",
        "constant-time-eq",
        "crypto-bigint",
        "crypto-box",
        "crypto-common",
        "curve25519-dalek",
        "curve25519-dalek-derive",
        "der",
        "digest",
        "ecdsa",
        "ed25519",
        "ed25519-dalek",
        "ed25519-zebra",
        "elliptic-curve",
        "getrandom",
        "hkdf",
        "hmac",
        "hpke",
        "hyper-rustls",
        "hyper-tls",
        "k256",
        "md-5",
        "md5",
        "native-tls",
        "openssl",
        "p256",
        "p384",
        "p521",
        "pbkdf2",
        "pem",
        "pkcs8",
        "poly1305",
        "rand",
        "rcgen",
        "ring",
        "ripemd",
        "rsa",
        "rustls",
        "salsa20",
        "schannel",
        "scrypt",
        "security-framework",
        "security-framework-sys",
        "sha-1",
        "sha1",
        "sha1-smol",
        "sha2",
        "sha3",
        "signature",
        "spki",
        "subtle",
        "tokio-native-tls",
        "tokio-rustls",
        "universal-hash",
        "untrusted",
        "webpki",
        "webpki-roots",
        "x25519-dalek",
        "xsalsa20poly1305",
        "zeroize",
    }
)
DIRECT_SKIP_DENY_PREFIXES = ("aws-lc-", "openssl-", "rand-", "rustls-")

# first_party.toml: the studio's own published crates. Each is named exactly (no prefix, no glob) and must be owned on
# crates.io by this team; `check-first-party --online` is the one place that verifies it.
FIRST_PARTY_FILE = "first_party.toml"
FIRST_PARTY_OWNER_TEAM = "github:slash-builder:crates"
# A crate whose source repository is private lists this word instead of a slug: a public registry never names a private repo.
FIRST_PARTY_PRIVATE_REPO = "private"
# One exact crate name, at most 64 characters: it starts with a letter and ends with a letter or a digit (a trailing '-' or
# '_' is how a truncated or half-typed name would pass), with letters, digits, '-' and '_' between.
_CRATE_NAME_RE = re.compile(r"[a-z](?:[a-z0-9_-]{0,62}[a-z0-9])?")
# The owner allowlist: exact, lowercase logins as crates.io reports them. A team is github:<org>:<team>; a user is a GitHub login.
_OWNER_TEAM_RE = re.compile(r"github:[a-z0-9][a-z0-9-]{0,38}:[a-z0-9][a-z0-9_-]{0,63}")
_OWNER_USER_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?")
_LOCK_CHECKSUM_RE = re.compile(r"[0-9a-f]{64}")
CRATES_IO_API = "https://crates.io/api/v1"
FIRST_PARTY_USER_AGENT = "deps-policy-check-first-party (https://github.com/benixos/deps-policy)"
# What a parser can raise on a hostile or broken TOML file besides a syntax error (a 5000-deep array is a RecursionError).
_TOML_ERRORS = (tomllib.TOMLDecodeError, UnicodeDecodeError, OSError, RecursionError)


class PolicyError(Exception):
    """A policy file or an invocation is malformed. Always fatal (fail closed)."""


# --------------------------------------------------------------------------- policy


def _req(table: dict, key: str, typ, where: str):
    if key not in table:
        raise PolicyError(f"{where}: missing required key '{key}'")
    val = table[key]
    # bool is a subclass of int in Python: `baseline = true` must not pass as the integer 1.
    if not isinstance(val, typ) or (isinstance(val, bool) and typ is int):
        raise PolicyError(f"{where}: key '{key}' must be {typ.__name__ if isinstance(typ, type) else typ}")
    return val


def _bool(table: dict, key: str, where: str, default: bool = False) -> bool:
    """A TOML boolean, never coerced: `privileged = "false"` or `privileged = 0` is a policy error."""
    if key not in table:
        return default
    val = table[key]
    if not isinstance(val, bool):
        raise PolicyError(f"{where}: key '{key}' must be a boolean (true or false), got {val!r}")
    return val


def _opt_str(table: dict, key: str, where: str, default: str = "") -> str:
    if key not in table:
        return default
    val = table[key]
    if not isinstance(val, str):
        raise PolicyError(f"{where}: key '{key}' must be a string")
    return val


def _only(table: dict, allowed: set[str], where: str) -> None:
    extra = set(table) - allowed
    if extra:
        raise PolicyError(f"{where}: unknown key(s) {sorted(extra)}")


def _str_list(table: dict, key: str, where: str, default=None) -> list[str]:
    if key not in table:
        if default is None:
            raise PolicyError(f"{where}: missing required key '{key}'")
        return list(default)
    val = table[key]
    if not isinstance(val, list) or not all(isinstance(v, str) for v in val):
        raise PolicyError(f"{where}: key '{key}' must be a list of strings")
    return list(val)


def _no_control(value, where: str) -> None:
    """A string handed to cargo or used as a key never carries a NUL or another control character."""
    if isinstance(value, str) and any(ord(c) < 32 for c in value):
        raise PolicyError(f"{where}: {value[:40]!r} contains a control character")


def _check_upstream_blocker(value: str, name: str, where: str) -> None:
    """DJ-1 ``upstream_blocker``: ``<crate> <semver>``, the registry crate (and its version) that pulls in the older ``name``.

    The value is read as written, never stripped: leading or trailing space, a newline, an escape sequence, a bidirectional or
    other invisible format character, and a value over UPSTREAM_BLOCKER_MAX_LEN characters are each a policy error."""
    if len(value) > UPSTREAM_BLOCKER_MAX_LEN:
        raise PolicyError(f"{where}: 'upstream_blocker' is longer than {UPSTREAM_BLOCKER_MAX_LEN} characters ({len(value)})")
    for c in value:
        cat = unicodedata.category(c)
        if cat == "Cc" or cat in ("Zl", "Zp"):
            raise PolicyError(f"{where}: 'upstream_blocker' {value[:40]!r} contains a control or line-separator character")
        if cat == "Cf":
            raise PolicyError(f"{where}: 'upstream_blocker' {value[:40]!r} contains a bidirectional or other format character")
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]* " + _SEMVER_RE.pattern, value) is None:
        raise PolicyError(
            f"{where}: 'upstream_blocker' {value[:40]!r} must be '<crate> <semver>', the crates.io crate and version that "
            f"pull in the older {name} (for example 'oauth2 4.4.2')"
        )


def _tables(doc: dict, key: str, where: str) -> list[dict]:
    """``[[key]]`` of a policy file: an array of tables, anything else (``key = [1, 2]``, ``[key]``) is a policy error."""
    val = doc.get(key, [])
    if not isinstance(val, list) or not all(isinstance(t, dict) for t in val):
        raise PolicyError(f"{where}: '{key}' must be an array of tables ([[{key}]])")
    return val


def _is_target(t: str) -> bool:
    return len(t) <= _TARGET_MAX_LEN and not t.endswith(".json") and _TARGET_RE.fullmatch(t) is not None


def _targets(table: dict, where: str) -> list[str]:
    """A root's counted targets. They are passed to ``cargo --target``, so a value that is not a plain target triple is
    refused (never reaches cargo), and the list may not be empty or leave out a counted target: a narrowed list would
    lower the measured maximum and switch a budget off."""
    targets = _str_list(table, "targets", where)
    for t in targets:
        if not _is_target(t):
            raise PolicyError(f"{where}: target {t[:80]!r} is not a plain target triple (it is passed to cargo, so it cannot look like an option)")
    if len(set(targets)) != len(targets):
        raise PolicyError(f"{where}: targets repeats a triple")
    missing = [t for t in REQUIRED_TARGETS if t not in targets]
    if missing:
        raise PolicyError(f"{where}: targets must contain the counted triples {list(REQUIRED_TARGETS)}; missing {missing}")
    return targets


def _date(val, where: str) -> _dt.date:
    if isinstance(val, _dt.date) and not isinstance(val, _dt.datetime):
        return val
    if isinstance(val, str):
        try:
            return _dt.date.fromisoformat(val)
        except ValueError:
            pass
    raise PolicyError(f"{where}: expiry must be an ISO date (YYYY-MM-DD), got {val!r}")


def _checksum(val, where: str) -> str:
    if not isinstance(val, str) or not re.fullmatch(r"[0-9a-f]{64}", val):
        raise PolicyError(f"{where}: checksum must be 64 lowercase hex characters")
    return val


def _scopes(table: dict, where: str) -> list[str]:
    scopes = _str_list(table, "scopes", where)
    bad = [s for s in scopes if s not in SCOPES]
    if bad or not scopes:
        raise PolicyError(f"{where}: scopes must be a non-empty subset of {list(SCOPES)}, got {scopes}")
    return scopes


@dataclass
class Root:
    id: str
    repo: str
    manifest: str
    lock: str
    targets: list[str]
    first_party: dict[str, str]  # relative dir -> package name
    measured_at: str = ""
    # Set only for a root that comes from a private repository's own deps/ overlay: that repository's directory.
    # A public-registry root is resolved from --repo or --src-root; an overlay root is always checked where it lives.
    overlay_repo: Path | None = None
    overlay_dir: Path | None = None


@dataclass
class Artifact:
    id: str
    root: str
    package: str
    features: list[str]
    no_default_features: bool
    privileged: bool
    baseline: int
    ceiling: int
    ruled_by: str = ""  # required by `ratchet` when the artifact id is new against the base ref


@dataclass
class FoundationEntry:
    name: str
    version: str
    checksum: str
    scopes: list[str]
    build_script: bool
    allowed_features: list[str] | None
    reason: str
    owner: str


@dataclass
class Exception_:
    name: str
    version: str
    checksum: str
    root: str
    artifacts: list[str]
    scopes: list[str]
    build_script: bool
    reason: str
    expires: _dt.date
    ruled_by: str
    allowed_features: list[str] | None = None


@dataclass
class PatchException:
    root: str
    manifest: str
    package: str
    reason: str
    expires: _dt.date
    ruled_by: str


@dataclass
class NativeRule:
    name: str  # glob
    reason: str
    versions: list[str] | None = None
    forbid_build_dependencies: list[str] = field(default_factory=list)
    forbid_features: list[str] = field(default_factory=list)


@dataclass
class SkipEntry:
    name: str
    version: str
    root: str
    reason: str
    expires: _dt.date
    overlay: bool = False  # from a private repository's own deps/skip.toml (see _merge_overlay)
    allow_direct_duplicate: bool = False  # DJ-1 narrow direct-duplicate escape (public policy/skip.toml only)
    upstream_blocker: str = ""  # required non-empty when allow_direct_duplicate is true


@dataclass
class FirstPartyCrate:
    """A crate the studio publishes on crates.io. Counted under its own repository's budget, not a consumer's."""

    name: str
    repo: str  # owner/name of its public source repository, or FIRST_PARTY_PRIVATE
    owner_team: str


@dataclass
class OwnerAllowlist:
    """Every owner a listed crate may have on crates.io. Any other owner, team or user, fails check-first-party --online."""

    teams: tuple[str, ...]
    users: tuple[str, ...]


@dataclass
class Overlay:
    """A private repository's own roots and budgets (--overlay <repo>/deps). It never edits the public registry."""

    dir: Path  # <repo>/deps
    repo: Path  # <repo>
    roots: list[str]
    artifacts: list[str]


@dataclass
class Policy:
    roots: dict[str, Root]
    artifacts: list[Artifact]
    foundation: dict[tuple[str, str], FoundationEntry]
    exceptions: list[Exception_]
    patches: list[PatchException]
    native_detect_build_deps: list[str]
    native_source_extensions: list[str]
    native_allow: list[NativeRule]
    native_deny: list[NativeRule]
    skips: list[SkipEntry]
    policy_dir: Path
    overlays: list[Overlay] = field(default_factory=list)
    first_party_crates: dict[str, FirstPartyCrate] = field(default_factory=dict)
    # Set whenever first_party.toml is present (the keys are required there); None when the file is absent.
    first_party_owners: OwnerAllowlist | None = None
    # DJ-1: the (root, crate) pairs that may use the direct-duplicate escape. Always the constant when loaded by the CLI.
    direct_duplicate_pairs: "frozenset[tuple[str, str]]" = DIRECT_DUPLICATE_ALLOWED_PAIRS


def _load_toml(path: Path) -> dict:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError:
        raise PolicyError(f"{path}: policy file missing") from None
    except _TOML_ERRORS as exc:
        raise PolicyError(f"{path}: {type(exc).__name__}: {exc}") from None
    if data.get("schema") != SCHEMA:
        raise PolicyError(f"{path}: expected 'schema = {SCHEMA}'")
    return data


def _parse_root(r: dict, where: str) -> Root:
    _only(r, {"id", "repo", "manifest", "lock", "targets", "first_party", "measured_at"}, where)
    fp: dict[str, str] = {}
    for j, m in enumerate(_req(r, "first_party", list, where)):
        w2 = f"{where} first_party[{j}]"
        if not isinstance(m, dict):
            raise PolicyError(f"{w2}: must be a table {{ name, path }}")
        _only(m, {"name", "path"}, w2)
        p = _norm_rel(_req(m, "path", str, w2))
        fp[p] = _req(m, "name", str, w2)
    return Root(
        id=_req(r, "id", str, where),
        repo=_req(r, "repo", str, where),
        manifest=_opt_str(r, "manifest", where, "Cargo.toml"),
        lock=_opt_str(r, "lock", where, "Cargo.lock"),
        targets=_targets(r, where),
        first_party=fp,
        measured_at=_opt_str(r, "measured_at", where),
    )


def _parse_artifact(a: dict, where: str) -> Artifact:
    _only(
        a,
        {"id", "root", "package", "features", "no_default_features", "privileged", "baseline", "ceiling", "note", "ruled_by"},
        where,
    )
    _opt_str(a, "note", where)
    for key in ("package", "id", "root"):
        _no_control(a.get(key), f"{where} {key}")
    for feat in a.get("features", []) if isinstance(a.get("features"), list) else []:
        _no_control(feat, f"{where} features")
    art = Artifact(
        id=_req(a, "id", str, where),
        root=_req(a, "root", str, where),
        package=_req(a, "package", str, where),
        features=_str_list(a, "features", where, default=[]),
        no_default_features=_bool(a, "no_default_features", where),
        privileged=_bool(a, "privileged", where),
        baseline=_req(a, "baseline", int, where),
        ceiling=_req(a, "ceiling", int, where),
        ruled_by=_opt_str(a, "ruled_by", where).strip(),
    )
    if art.ceiling > art.baseline:
        raise PolicyError(
            f"{where}: ceiling {art.ceiling} exceeds baseline {art.baseline}; budgets are ratchet-only (DEP-8)"
        )
    if art.ceiling < 0:
        raise PolicyError(f"{where}: ceiling must be >= 0")
    return art


def _is_direct_skip_denied(name: str) -> bool:
    norm = name.lower().replace("_", "-")
    return norm in DIRECT_SKIP_DENYLIST or norm.startswith(DIRECT_SKIP_DENY_PREFIXES)


def _parse_skip(
    s: dict, where: str, allowed_direct_pairs: "frozenset[tuple[str, str]]" = DIRECT_DUPLICATE_ALLOWED_PAIRS
) -> SkipEntry:
    _only(s, {"name", "version", "root", "reason", "expires", "allow_direct_duplicate", "upstream_blocker"}, where)
    reason = _req(s, "reason", str, where).strip()
    if not reason:
        raise PolicyError(f"{where}: reason must not be empty")
    name = _req(s, "name", str, where)
    root = _req(s, "root", str, where)
    allow_direct = _bool(s, "allow_direct_duplicate", where)
    upstream_blocker = _opt_str(s, "upstream_blocker", where)
    if "upstream_blocker" in s and not allow_direct:
        raise PolicyError(f"{where}: 'upstream_blocker' is only meaningful with allow_direct_duplicate = true; remove it")
    if allow_direct:
        if _is_direct_skip_denied(name):
            raise PolicyError(
                f"{where}: {name!r} is on the crypto/RNG denylist and may never use allow_direct_duplicate (DEP-4)"
            )
        if (root, name) not in allowed_direct_pairs:
            allowed = ", ".join(f"{r}/{n}" for r, n in sorted(allowed_direct_pairs)) or "none"
            raise PolicyError(
                f"{where}: allow_direct_duplicate is allowed only for {allowed} (DJ-1), not {root!r}/{name!r}"
            )
        if not upstream_blocker.strip():
            raise PolicyError(f"{where}: allow_direct_duplicate = true requires a non-empty 'upstream_blocker'")
        _check_upstream_blocker(upstream_blocker, name, where)
    return SkipEntry(
        name=name,
        version=_req(s, "version", str, where),
        root=root,
        reason=reason,
        expires=_date(_req(s, "expires", (str, _dt.date), where), where),
        allow_direct_duplicate=allow_direct,
        upstream_blocker=upstream_blocker,
    )


def _owner_list(doc: dict, key: str, shape: re.Pattern, what: str) -> tuple[str, ...]:
    """One allowlist key: a list of exact lowercase logins, no duplicates, nothing that could be read as a pattern."""
    where = f"{FIRST_PARTY_FILE} {key}"
    if key not in doc:
        raise PolicyError(f"{where}: missing; list every owner a listed crate may have on crates.io (fail closed)")
    raw = doc[key]
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        raise PolicyError(f"{where}: must be a list of {what} strings")
    seen: set[str] = set()
    for login in raw:
        if not shape.fullmatch(login):
            raise PolicyError(
                f"{where}: {login[:70]!r} must be one exact lowercase {what} (no glob, wildcard, whitespace or uppercase)"
            )
        if login in seen:
            raise PolicyError(f"{where}: duplicate {what} {login!r}")
        seen.add(login)
    return tuple(raw)


def _parse_first_party(doc: dict) -> tuple[dict[str, FirstPartyCrate], OwnerAllowlist]:
    """The published first-party list and its owner allowlist. Every entry names one crate exactly; nothing here is a pattern."""
    _only(doc, {"schema", "crate", "allowed_owner_teams", "allowed_owner_users"}, FIRST_PARTY_FILE)
    owners = OwnerAllowlist(
        teams=_owner_list(doc, "allowed_owner_teams", _OWNER_TEAM_RE, "team login (github:<org>:<team>)"),
        users=_owner_list(doc, "allowed_owner_users", _OWNER_USER_RE, "user login"),
    )
    out: dict[str, FirstPartyCrate] = {}
    spelled: dict[str, str] = {}
    for i, c in enumerate(_tables(doc, "crate", FIRST_PARTY_FILE)):
        where = f"{FIRST_PARTY_FILE} crate[{i}]"
        _only(c, {"name", "repo", "owner_team"}, where)
        name = _req(c, "name", str, where)
        if not _CRATE_NAME_RE.fullmatch(name):
            raise PolicyError(
                f"{where}: name {name[:70]!r} must be one exact crate name (lowercase letters, digits, '-' and '_'; "
                "no glob, prefix or wildcard)"
            )
        repo = _req(c, "repo", str, where)
        if repo != FIRST_PARTY_PRIVATE_REPO and not _REPO_SLUG_RE.fullmatch(repo):
            raise PolicyError(
                f"{where}: repo {repo[:70]!r} must be a plain <owner>/<name> slug, or {FIRST_PARTY_PRIVATE_REPO!r} "
                "for a crate whose source repository is private"
            )
        team = _req(c, "owner_team", str, where)
        if team != FIRST_PARTY_OWNER_TEAM:
            raise PolicyError(f"{where}: owner_team must be {FIRST_PARTY_OWNER_TEAM!r}, got {team[:70]!r}")
        if team not in owners.teams:
            raise PolicyError(f"{where}: owner_team {team!r} is not in allowed_owner_teams")
        if name in out:
            raise PolicyError(f"{where}: duplicate crate {name!r}")
        # crates.io treats '-' and '_' as one spelling: two entries that differ only there name one crate.
        norm = name.replace("_", "-")
        if norm in spelled:
            raise PolicyError(f"{where}: {name!r} and {spelled[norm]!r} are the same crate name on crates.io")
        spelled[norm] = name
        out[name] = FirstPartyCrate(name=name, repo=repo, owner_team=team)
    return out, owners


def load_policy(
    policy_dir: Path,
    overlays: "list[Path] | tuple[Path, ...]" = (),
    *,
    allowed_direct_pairs: "frozenset[tuple[str, str]]" = DIRECT_DUPLICATE_ALLOWED_PAIRS,
) -> Policy:
    """Load the public registry from ``policy_dir``, then merge each ``--overlay <repo>/deps`` (roots, budgets and skips only).

    The public files are validated against the public roots alone, so they can never name an overlay root and the
    public registry loads identically with or without overlays.

    ``allowed_direct_pairs`` is a TEST-ONLY seam for the DJ-1 escape (see DIRECT_DUPLICATE_ALLOWED_PAIRS): the command line
    never passes it, so a policy file cannot widen the set."""
    policy_dir = Path(policy_dir)
    roots_doc = _load_toml(policy_dir / "roots.toml")
    _only(roots_doc, {"schema", "root"}, "roots.toml")
    roots: dict[str, Root] = {}
    for i, r in enumerate(_tables(roots_doc, "root", "roots.toml")):
        root = _parse_root(r, f"roots.toml root[{i}]")
        if root.id in roots:
            raise PolicyError(f"roots.toml root[{i}]: duplicate root id {root.id!r}")
        roots[root.id] = root
    if not roots:
        raise PolicyError("roots.toml: no roots")

    budgets_doc = _load_toml(policy_dir / "budgets.toml")
    _only(budgets_doc, {"schema", "artifact"}, "budgets.toml")
    artifacts: list[Artifact] = []
    seen_art: set[str] = set()
    for i, a in enumerate(_tables(budgets_doc, "artifact", "budgets.toml")):
        where = f"budgets.toml artifact[{i}]"
        art = _parse_artifact(a, where)
        if art.id in seen_art:
            raise PolicyError(f"{where}: duplicate artifact id {art.id!r}")
        seen_art.add(art.id)
        if art.root not in roots:
            raise PolicyError(f"{where}: unknown root {art.root!r}")
        artifacts.append(art)

    found_doc = _load_toml(policy_dir / "foundation.toml")
    _only(found_doc, {"schema", "crate"}, "foundation.toml")
    foundation: dict[tuple[str, str], FoundationEntry] = {}
    for i, c in enumerate(_tables(found_doc, "crate", "foundation.toml")):
        where = f"foundation.toml crate[{i}]"
        _only(
            c,
            {"name", "version", "checksum", "scopes", "build_script", "allowed_features", "reason", "owner"},
            where,
        )
        af = None
        if "allowed_features" in c:
            af = _str_list(c, "allowed_features", where)
        e = FoundationEntry(
            name=_req(c, "name", str, where),
            version=_req(c, "version", str, where),
            checksum=_checksum(c.get("checksum"), where),
            scopes=_scopes(c, where),
            build_script=_bool(c, "build_script", where),
            allowed_features=af,
            reason=_req(c, "reason", str, where),
            owner=_req(c, "owner", str, where),
        )
        key = (e.name, e.version)
        if key in foundation:
            raise PolicyError(f"{where}: duplicate entry {e.name}@{e.version}")
        foundation[key] = e

    exc_doc = _load_toml(policy_dir / "exceptions.toml")
    _only(exc_doc, {"schema", "exception", "patch"}, "exceptions.toml")
    exceptions: list[Exception_] = []
    for i, x in enumerate(_tables(exc_doc, "exception", "exceptions.toml")):
        where = f"exceptions.toml exception[{i}]"
        _only(
            x,
            {"name", "version", "checksum", "root", "artifacts", "scopes", "build_script", "allowed_features", "reason", "expires", "ruled_by"},
            where,
        )
        reason = _req(x, "reason", str, where).strip()
        if not reason:
            raise PolicyError(f"{where}: reason must not be empty")
        root = _req(x, "root", str, where)
        if root not in roots:
            raise PolicyError(f"{where}: unknown root {root!r}")
        arts = _str_list(x, "artifacts", where)
        if not arts:
            raise PolicyError(f"{where}: an exception is per artifact; 'artifacts' must not be empty")
        exceptions.append(
            Exception_(
                name=_req(x, "name", str, where),
                version=_req(x, "version", str, where),
                checksum=_checksum(x.get("checksum"), where),
                root=root,
                artifacts=arts,
                scopes=_scopes(x, where),
                build_script=_bool(x, "build_script", where),
                reason=reason,
                expires=_date(_req(x, "expires", (str, _dt.date), where), where),
                ruled_by=_req(x, "ruled_by", str, where),
                allowed_features=_str_list(x, "allowed_features", where) if "allowed_features" in x else None,
            )
        )
    patches: list[PatchException] = []
    for i, x in enumerate(_tables(exc_doc, "patch", "exceptions.toml")):
        where = f"exceptions.toml patch[{i}]"
        _only(x, {"root", "manifest", "package", "reason", "expires", "ruled_by"}, where)
        reason = _req(x, "reason", str, where).strip()
        if not reason:
            raise PolicyError(f"{where}: reason must not be empty")
        patches.append(
            PatchException(
                root=_req(x, "root", str, where),
                manifest=_norm_rel(_req(x, "manifest", str, where)),
                package=_req(x, "package", str, where),
                reason=reason,
                expires=_date(_req(x, "expires", (str, _dt.date), where), where),
                ruled_by=_req(x, "ruled_by", str, where),
            )
        )

    nat_doc = _load_toml(policy_dir / "native.toml")
    _only(nat_doc, {"schema", "detect", "allow", "deny"}, "native.toml")
    detect = nat_doc.get("detect", {})
    _only(detect, {"build_dependencies", "source_extensions"}, "native.toml [detect]")
    nat_allow, nat_deny = [], []
    for kind, out in (("allow", nat_allow), ("deny", nat_deny)):
        allowed_keys = {"name", "reason", "versions", "forbid_build_dependencies", "forbid_features"} if kind == "allow" else {"name", "reason", "versions"}
        for i, n in enumerate(_tables(nat_doc, kind, "native.toml")):
            where = f"native.toml {kind}[{i}]"
            _only(n, allowed_keys, where)
            reason = _req(n, "reason", str, where).strip()
            if not reason:
                raise PolicyError(f"{where}: reason must not be empty")
            out.append(
                NativeRule(
                    name=_req(n, "name", str, where),
                    reason=reason,
                    versions=_str_list(n, "versions", where) if "versions" in n else None,
                    forbid_build_dependencies=_str_list(n, "forbid_build_dependencies", where, default=[]) if kind == "allow" else [],
                    forbid_features=_str_list(n, "forbid_features", where, default=[]) if kind == "allow" else [],
                )
            )

    skip_doc = _load_toml(policy_dir / "skip.toml")
    _only(skip_doc, {"schema", "skip"}, "skip.toml")
    skips: list[SkipEntry] = []
    for i, s in enumerate(_tables(skip_doc, "skip", "skip.toml")):
        where = f"skip.toml skip[{i}]"
        entry_ = _parse_skip(s, where, allowed_direct_pairs)
        if entry_.root not in roots:
            raise PolicyError(f"{where}: unknown root {entry_.root!r}")
        skips.append(entry_)

    # first_party.toml is optional: without it no crate is first-party, which only ever counts more.
    first_party_crates: dict[str, FirstPartyCrate] = {}
    first_party_owners: OwnerAllowlist | None = None
    if os.path.lexists(policy_dir / FIRST_PARTY_FILE):
        first_party_crates, first_party_owners = _parse_first_party(_load_toml(policy_dir / FIRST_PARTY_FILE))

    public_roots = dict(roots)  # public skip and exception entries were validated against these alone
    loaded: list[Overlay] = []
    for ov in overlays:
        loaded.append(_merge_overlay(Path(ov), public_roots, roots, artifacts, seen_art, skips))

    return Policy(
        roots=roots,
        artifacts=artifacts,
        foundation=foundation,
        exceptions=exceptions,
        patches=patches,
        native_detect_build_deps=_str_list(detect, "build_dependencies", "native.toml [detect]", default=list(DEFAULT_NATIVE_BUILD_DEPS)),
        native_source_extensions=_str_list(detect, "source_extensions", "native.toml [detect]", default=[]),
        native_allow=nat_allow,
        native_deny=nat_deny,
        skips=skips,
        policy_dir=policy_dir,
        overlays=loaded,
        first_party_crates=first_party_crates,
        first_party_owners=first_party_owners,
        direct_duplicate_pairs=allowed_direct_pairs,
    )


# --------------------------------------------------------------------------- overlays

# The rulings are crates.io facts and stay in the public registry: an overlay carries only its own repository's roots and
# budgets, plus an optional skip.toml for transitive duplicates under its own roots. A private repository must never be able
# to allow a crate, an exception or a native crate for itself.
OVERLAY_DIRNAME = "deps"
OVERLAY_FILES = ("roots.toml", "budgets.toml")
OVERLAY_OPTIONAL = ("skip.toml",)
OVERLAY_FORBIDDEN = ("foundation.toml", "exceptions.toml", "native.toml", FIRST_PARTY_FILE)
# An overlay's `repo` is a plain owner/name slug (it is a label, but it is also what the public-repo claim check compares).
_REPO_SLUG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*")


def _own_repo_path(value, where: str) -> None:
    """A path an overlay names must stay inside that overlay's own repository: relative, with no '..' segment."""
    if not isinstance(value, str):
        raise PolicyError(f"{where}: must be a string")
    v = value.strip().replace("\\", "/")
    if any(ord(c) < 32 for c in v):
        raise PolicyError(f"{where}: {value!r} contains a control character")
    if not v or v.startswith("/") or re.match(r"^[A-Za-z]:", v) or ".." in v.split("/"):
        raise PolicyError(f"{where}: {value!r} must be a relative path inside the overlay's own repository")


def _repo_key(slug: str) -> str:
    """The identity of a repository slug for the claim check: case-insensitive, without a trailing `.git`."""
    return slug.lower().removesuffix(".git")


def _manifest_key(manifest: str) -> str:
    return posixpath.normpath(manifest.strip().replace("\\", "/")).lower()


def _merge_overlay(
    arg: Path,
    public_roots: dict[str, Root],
    roots: dict[str, Root],
    artifacts: list[Artifact],
    seen_art: set[str],
    skips: list[SkipEntry],
) -> Overlay:
    """Merge one ``<repo>/deps`` overlay into the policy. Everything here fails closed.

    The overlay can add roots (several for its one repository: a library workspace and an app-server workspace, say),
    budgets and transitive skips for its own repository. It can never redefine or extend a public root, claim a public
    repository or one that another overlay owns, attach a budget or skip to a public root, name a path outside its own
    repository, or carry a Foundation, exception or native ruling."""
    where = f"overlay {arg}"
    if os.path.islink(arg):
        raise PolicyError(f"{where}: a symlinked overlay directory is never read through (fail closed)")
    if not arg.is_dir():
        raise PolicyError(f"{where}: not a directory")
    d = arg.resolve()
    if d.name != OVERLAY_DIRNAME:
        raise PolicyError(f"{where}: must be a repository's {OVERLAY_DIRNAME}/ directory (--overlay <repo>/{OVERLAY_DIRNAME})")
    for name in OVERLAY_FORBIDDEN:
        if os.path.lexists(d / name):
            raise PolicyError(
                f"{where}: carries {name}; an overlay may hold only {', '.join(OVERLAY_FILES + OVERLAY_OPTIONAL)}. "
                "The Foundation list, the first-party crate list, exceptions and native rulings stay in the public registry"
            )
    for name in OVERLAY_FILES + OVERLAY_OPTIONAL:
        if os.path.islink(d / name):
            raise PolicyError(f"{where}: {name} is a symlink; never read through (fail closed)")

    roots_doc = _load_toml(d / "roots.toml")
    _only(roots_doc, {"schema", "root"}, f"{where} roots.toml")
    own: list[Root] = []
    own_manifests: dict[tuple[str, str], str] = {}
    for i, r in enumerate(_tables(roots_doc, "root", f"{where} roots.toml")):
        w = f"{where} roots.toml root[{i}]"
        for key in ("manifest", "lock"):
            if key in r:
                _own_repo_path(r[key], f"{w} {key}")
        for j, m in enumerate(r.get("first_party", []) if isinstance(r.get("first_party"), list) else []):
            if isinstance(m, dict) and "path" in m:
                _own_repo_path(m["path"], f"{w} first_party[{j}] path")
        root = _parse_root(r, w)
        if not _REPO_SLUG_RE.fullmatch(root.repo):
            raise PolicyError(f"{w}: repo {root.repo!r} must be a plain <owner>/<name> slug")
        if root.id in public_roots:
            raise PolicyError(f"{w}: root id {root.id!r} is a public-registry root; an overlay cannot redefine or extend it")
        if root.id in roots or any(root.id == x.id for x in own):
            raise PolicyError(f"{w}: duplicate root id {root.id!r}")
        # One overlay may own several roots of its repository, but never a repository the public registry or another
        # overlay already owns (`roots` holds the public roots and the roots of the overlays merged before this one).
        clash = next((x.id for x in roots.values() if _repo_key(x.repo) == _repo_key(root.repo)), None)
        if clash is not None:
            raise PolicyError(f"{w}: repo {root.repo!r} is already registered as root {clash!r}; an overlay cannot claim it")
        # ... and never the same workspace twice under two ids.
        mk = (_repo_key(root.repo), _manifest_key(root.manifest))
        if mk in own_manifests:
            raise PolicyError(f"{w}: repo {root.repo!r} manifest {root.manifest!r} is already root {own_manifests[mk]!r}; one workspace is one root")
        own_manifests[mk] = root.id
        root.overlay_repo = d.parent
        root.overlay_dir = d
        own.append(root)
    if not own:
        raise PolicyError(f"{where} roots.toml: no roots")

    budgets_doc = _load_toml(d / "budgets.toml")
    _only(budgets_doc, {"schema", "artifact"}, f"{where} budgets.toml")
    own_ids = {r.id for r in own}
    new_arts: list[Artifact] = []
    for i, a in enumerate(_tables(budgets_doc, "artifact", f"{where} budgets.toml")):
        w = f"{where} budgets.toml artifact[{i}]"
        art = _parse_artifact(a, w)
        if art.id in seen_art:
            raise PolicyError(f"{w}: duplicate artifact id {art.id!r} (artifact ids are unique across the registry and every overlay)")
        if art.root in public_roots:
            raise PolicyError(f"{w}: root {art.root!r} is a public-registry root; an overlay cannot add a budget to it")
        if art.root not in own_ids:
            raise PolicyError(f"{w}: unknown root {art.root!r} (an overlay budget may name only its own roots)")
        seen_art.add(art.id)
        new_arts.append(art)

    # skip.toml (optional): dated skips of TRANSITIVE duplicates, for this overlay's own roots only. A direct crate can
    # never be skipped (the checker reports duplicate-direct whatever is listed), and an entry that names a crate that does
    # not occur under its root is a finding (skip-unused), so a skip cannot be parked for later.
    new_skips: list[SkipEntry] = []
    if os.path.lexists(d / "skip.toml"):
        skip_doc = _load_toml(d / "skip.toml")
        _only(skip_doc, {"schema", "skip"}, f"{where} skip.toml")
        for i, sk in enumerate(_tables(skip_doc, "skip", f"{where} skip.toml")):
            w = f"{where} skip.toml skip[{i}]"
            if "allow_direct_duplicate" in sk or "upstream_blocker" in sk:
                raise PolicyError(
                    f"{w}: direct-duplicate skips are allowed only in the public registry skip.toml, never in an overlay (DEP-4)"
                )
            entry_ = _parse_skip(sk, w)
            if entry_.root in public_roots:
                raise PolicyError(f"{w}: root {entry_.root!r} is a public-registry root; an overlay cannot add a skip to it")
            if entry_.root not in own_ids:
                raise PolicyError(f"{w}: unknown root {entry_.root!r} (an overlay skip may name only its own roots)")
            entry_.overlay = True
            new_skips.append(entry_)

    for r in own:
        roots[r.id] = r
    artifacts.extend(new_arts)
    skips.extend(new_skips)
    return Overlay(dir=d, repo=d.parent, roots=[r.id for r in own], artifacts=[a.id for a in new_arts])


def _norm_rel(p: str) -> str:
    p = p.strip().replace("\\", "/").strip("/")
    return p or "."


# --------------------------------------------------------------------------- cargo tree


@dataclass
class Node:
    name: str
    version: str
    source: str | None  # None = crates.io / registry as shown by cargo tree; "path:<abs>" for path; raw otherwise
    proc_macro: bool
    features: list[str]
    depth: int
    edge: str  # kind of edge from parent: normal | build | dev | root
    parent: "Node | None" = None
    scope: str = "runtime"
    current_kind: str = "normal"

    @property
    def is_path(self) -> bool:
        return self.source is not None and self.source.startswith("path:")

    @property
    def path(self) -> str | None:
        return self.source[5:] if self.is_path else None


# One `cargo tree` line is `<prefix><features>|<package>|`. The features come FIRST because a feature name can never contain
# `|` or whitespace, whereas the package text ends in the source of a path crate, which is a directory name and may contain
# anything (`|`, `(`, `)`, ` (proc-macro)`, ` (*)`). Putting the path last makes the split at the first `|` exact. With the
# path first, a member in `crates/a|b` or `crates/a (x)` was read as a registry crate with no source, and so was never
# checked as a path member. The closing `|` is there because cargo appends ` (*)` itself after the format, to a package it
# has already printed (a dev-dependency cycle shows it even with --no-dedupe): the line then ends `| (*)` and otherwise `|`,
# so the marker cannot be mistaken for the end of a directory name.
_TREE_FORMAT = "{f}|{p}|"
_FEATURES_RE = re.compile(r"^(?P<feat>[^|\s]*)\|(?P<pkg>.*)$")
# `{p}` is `name vVERSION`, then ` (proc-macro)` if the crate is one, then ` (SOURCE)` for anything that is not crates.io. The
# marker is a fixed prefix and the source always ends the text, so neither can be confused with a directory name.
_PKG_RE = re.compile(r"^(?P<name>[A-Za-z0-9_\-]+) v(?P<ver>[^\s|()]+)(?P<rest>.*)$")
_PROC_MACRO_MARK = " (proc-macro)"
# 4 columns per level: `│   ` or `    ` for each ancestor, then `├── ` or `└── `. Matched from the start of the line only, so
# a directory name that contains `├── ` cannot be read as a branch.
_PREFIX_RE = re.compile(r"^(?:(?:│   |    )*(?:├── |└── ))?")
_ABS_PATH_RE = re.compile(r"^(?:/|[A-Za-z]:[\\/])")


def _split_source(rest: str) -> tuple[bool, str | None]:
    """Split what follows `name vVERSION` into (is proc-macro, source). Anything else is not a line cargo prints."""
    pm = rest.startswith(_PROC_MACRO_MARK)
    if pm:
        rest = rest[len(_PROC_MACRO_MARK) :]
    if rest == "":
        return pm, None
    if len(rest) < 4 or not rest.startswith(" (") or not rest.endswith(")"):
        raise RuntimeError(f"unparseable package text after the version: {rest!r}")
    return pm, rest[2:-1]


def parse_tree(text: str) -> list[Node]:
    """Parse ``cargo tree --prefix indent --no-dedupe --format '{f}|{p}|'`` output.

    The parse is injective or it raises: every line that is not a dependency-kind header must have exactly the shape above,
    and the source of a path crate is whatever stands between ` (` and the closing `)` that ends the line, however many
    `|`, `(` or `)` it contains. A line that does not fit (for example one cut in two by a newline in a directory name)
    raises RuntimeError, which the caller reports as a ``cargo-tree-failed`` finding. Nothing is skipped."""
    nodes: list[Node] = []
    stack: list[Node] = []
    # Not splitlines(): that also splits on \r, \x85, U+2028 and others, which are ordinary characters in a directory name.
    for raw in text.split("\n"):
        if not raw.strip():
            stack = []
            continue
        stripped = raw.lstrip("│ ")
        if stripped.startswith("[") and stripped.rstrip().endswith("dependencies]"):
            col = len(raw) - len(stripped)
            pdepth = col // 4
            kind = "build" if "build" in stripped else ("dev" if "dev" in stripped else "normal")
            if pdepth < len(stack):
                stack[pdepth].current_kind = kind
            continue
        pm_ = _PREFIX_RE.match(raw)
        depth = pm_.end() // 4
        fm = _FEATURES_RE.match(raw[pm_.end() :])
        pkg_text = fm.group("pkg") if fm else ""
        if pkg_text.endswith("| (*)"):  # a package cargo has already printed; the node is the same, its children are not repeated
            pkg_text = pkg_text[:-5]
        elif pkg_text.endswith("|"):
            pkg_text = pkg_text[:-1]
        else:
            fm = None
        m = _PKG_RE.match(pkg_text) if fm else None
        if fm is None or m is None:
            raise RuntimeError(f"unparseable cargo tree line: {raw!r}")
        proc_macro, source = _split_source(m.group("rest"))
        src = None
        if source is not None:
            src = ("path:" + source) if _ABS_PATH_RE.match(source) else source
        feats = [f for f in fm.group("feat").split(",") if f]
        if depth > len(stack):
            # cargo prints a package one level below the previous line at most. A line that jumps further (or starts a block
            # indented) would otherwise become a root of its own with a runtime scope: refuse it, as every other odd line.
            raise RuntimeError(f"cargo tree line is {depth - len(stack)} level(s) deeper than the line above it: {raw!r}")
        stack = stack[:depth]
        parent = stack[depth - 1] if depth > 0 else None
        edge = "root" if parent is None else parent.current_kind
        node = Node(m.group("name"), m.group("ver"), src, proc_macro, feats, depth, edge, parent)
        # scope of this occurrence
        if parent is None:
            node.scope = "runtime"
        else:
            ps = parent.scope
            if parent.proc_macro or edge == "build" or ps in ("build", "proc-macro"):
                inherited = "build"
            elif edge == "dev" or ps == "dev":
                inherited = "dev"
            else:
                inherited = "runtime"
            node.scope = inherited
        if proc_macro:
            node.scope = "proc-macro"
        stack.append(node)
        nodes.append(node)
    return nodes


def verify_path_nodes(nodes: list[Node]) -> None:
    """Every path package the tree names must be, on disk, the package the line says it is.

    The parse above is exact for what cargo prints; this closes the one case it cannot see, a directory name that contains a
    newline (cargo prints it raw, so one package becomes two lines, either of which can look like a package). A source that
    is not a directory holding a manifest for that name and version raises CargoError, a ``cargo-tree-failed`` finding."""
    seen: dict[str, tuple[str, str | None]] = {}
    for n in nodes:
        if not n.is_path:
            continue
        d = n.path or ""
        if d not in seen:
            try:
                with open(os.path.join(d, "Cargo.toml"), "rb") as fh:
                    pkg = tomllib.load(fh).get("package", {})
            except _TOML_ERRORS as exc:
                raise CargoError(f"path package {n.name} v{n.version}: no readable manifest in {d!r} ({type(exc).__name__}); refusing (fail closed)") from None
            name = pkg.get("name") if isinstance(pkg, dict) else None
            ver = pkg.get("version") if isinstance(pkg, dict) else None
            seen[d] = (name if isinstance(name, str) else "", ver if isinstance(ver, str) else None)  # inherited versions are tables
        name, ver = seen[d]
        if name != n.name or (ver is not None and ver != n.version):
            raise CargoError(
                f"path package {n.name} v{n.version} at {d!r}: the manifest there is {name or '?'} v{ver or '?'}; refusing (fail closed)"
            )


class CargoError(Exception):
    pass


def run_cargo_tree(
    manifest: Path,
    *,
    package: str | None = None,
    workspace: bool = False,
    edges: str = "normal,build,dev",
    targets: list[str],
    features: list[str] | None = None,
    no_default_features: bool = False,
    vendor_dir: Path | None = None,
) -> list[Node]:
    for t in targets:
        # Belt and braces: roots are validated when loaded, and nothing option-shaped may ever reach cargo.
        if not _is_target(t):
            raise PolicyError(f"target {t[:80]!r} is not a plain target triple; refusing to pass it to cargo")
    cmd = ["cargo", "tree", "--manifest-path", str(manifest), "--locked", "--offline"]
    if workspace:
        cmd.append("--workspace")
    if package:
        cmd += ["-p", package]
    if no_default_features:
        cmd.append("--no-default-features")
    if features:
        cmd += ["-F", ",".join(features)]
    cmd += ["-e", edges, "--no-dedupe", "--prefix", "indent", "--format", _TREE_FORMAT, "--charset", "utf8"]
    for t in targets:
        cmd.append(f"--target={t}")
    if vendor_dir is not None:
        cmd += [
            "--config", 'source.crates-io.replace-with="deps-check-vendored"',
            "--config", f'source.deps-check-vendored.directory="{Path(vendor_dir).as_posix()}"',
        ]
    env = dict(os.environ)
    env["CARGO_TERM_COLOR"] = "never"
    env["CARGO_NET_OFFLINE"] = "true"
    # A neutral cwd: the repository's own .cargo/config.toml and rust-toolchain.toml are never loaded.
    with tempfile.TemporaryDirectory(prefix="deps-check-cwd-") as cwd:
        proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8")
    if proc.returncode != 0:
        raise CargoError(f"{' '.join(cmd[:6])} ... failed ({proc.returncode}): {proc.stderr.strip()[-800:]}")
    nodes = parse_tree(proc.stdout)
    verify_path_nodes(nodes)
    return nodes


# --------------------------------------------------------------------------- lock and sources


@dataclass
class LockPkg:
    name: str
    version: str
    source: str | None
    checksum: str | None


class LockError(Exception):
    """A Cargo.lock is unreadable or malformed. Reported as a finding (fail closed), never a traceback."""


def load_lock(path: Path) -> list[LockPkg]:
    try:
        with path.open("rb") as fh:
            doc = tomllib.load(fh)
    except _TOML_ERRORS as exc:
        raise LockError(f"unreadable: {type(exc).__name__}: {exc}") from None
    pkgs = doc.get("package", [])
    if not isinstance(pkgs, list):
        raise LockError("[[package]] must be an array of tables")
    out = []
    for i, p in enumerate(pkgs):
        if not isinstance(p, dict):
            raise LockError(f"package[{i}] is not a table")
        name, version = p.get("name"), p.get("version")
        source, checksum = p.get("source"), p.get("checksum")
        if not isinstance(name, str) or not isinstance(version, str):
            raise LockError(f"package[{i}] lacks a string name and version")
        if source is not None and not isinstance(source, str):
            raise LockError(f"package[{i}] ({name}@{version}) has a non-string source")
        if checksum is not None and not isinstance(checksum, str):
            raise LockError(f"package[{i}] ({name}@{version}) has a non-string checksum")
        out.append(LockPkg(name, version, source, checksum))
    return out


def cargo_home() -> Path:
    return Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")


@dataclass
class CrateSource:
    manifest: dict
    has_build_script: bool
    files: list[str]
    verified_checksum: bool


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def read_crate_source(name: str, version: str, checksum: str | None, vendor_dir: Path | None) -> CrateSource | None:
    """Read a registry crate's manifest and file list from the vendored mirror or the cargo cache.

    The .crate tarball (or the vendored ``.cargo-checksum.json``) is verified against the Cargo.lock checksum.
    """
    if vendor_dir is not None:
        for cand in (Path(vendor_dir) / f"{name}-{version}", Path(vendor_dir) / name):
            mf = cand / "Cargo.toml"
            if not mf.is_file():
                continue
            try:
                with mf.open("rb") as fh:
                    manifest = tomllib.load(fh)
            except (tomllib.TOMLDecodeError, UnicodeDecodeError, OSError):
                return CrateSource({}, False, [], False)  # unverifiable: reported as checksum-mismatch
            pkg = manifest.get("package")
            if not isinstance(pkg, dict) or pkg.get("version") != version:
                continue
            ok = False
            ck = cand / ".cargo-checksum.json"
            if ck.is_file() and checksum:
                try:
                    ck_doc = json.loads(ck.read_text(encoding="utf-8"))
                    ok = isinstance(ck_doc, dict) and ck_doc.get("package") == checksum
                except (ValueError, OSError):
                    ok = False
            files = sorted(
                str(p.relative_to(cand)).replace("\\", "/") for p in cand.rglob("*") if p.is_file()
            )
            return CrateSource(manifest, _has_build_script(manifest, files, ""), files, ok)
        return None
    cache = cargo_home() / "registry" / "cache"
    if not cache.is_dir():
        return None
    for index_dir in sorted(cache.iterdir()):
        crate = index_dir / f"{name}-{version}.crate"
        if not crate.is_file():
            continue
        ok = checksum is not None and _sha256_file(crate) == checksum
        prefix = f"{name}-{version}/"
        try:
            with tarfile.open(crate, "r:gz") as tf:
                members = [m for m in tf.getmembers() if m.isfile()]
                files = sorted(m.name[len(prefix):] for m in members if m.name.startswith(prefix))
                mf = tf.extractfile(prefix + "Cargo.toml")
                manifest = tomllib.loads(mf.read().decode("utf-8")) if mf else {}
        except (tarfile.TarError, KeyError, UnicodeDecodeError, tomllib.TOMLDecodeError, OSError):
            return CrateSource({}, False, [], False)
        if not isinstance(manifest.get("package", {}), dict):
            return CrateSource({}, False, [], False)
        return CrateSource(manifest, _has_build_script(manifest, files, ""), files, ok)
    return None


def _has_build_script(manifest: dict, files: list[str], _prefix: str) -> bool:
    build = manifest.get("package", {}).get("build")
    if build is False:
        return False
    if isinstance(build, str):
        return True
    return "build.rs" in files


def _manifest_build_deps(manifest: dict) -> set[str]:
    """Non-optional build-dependencies declared by a crate (optional ones show up as resolved build edges if enabled)."""
    names: set[str] = set()

    def collect(tbl: dict) -> None:
        for key in ("build-dependencies", "build_dependencies"):
            deps = tbl.get(key)
            if not isinstance(deps, dict):
                continue
            for dep, spec in deps.items():
                if isinstance(spec, dict):
                    if spec.get("optional", False):
                        continue
                    names.add(spec.get("package", dep))
                else:
                    names.add(dep)

    collect(manifest)
    targets = manifest.get("target")
    for tgt in (targets.values() if isinstance(targets, dict) else ()):
        if isinstance(tgt, dict):
            collect(tgt)
    return names


# --------------------------------------------------------------------------- semver


_SEMVER_RE = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def _semver_key(version: str) -> tuple | None:
    """SemVer 2.0.0 precedence key (build metadata ignored). Returns None on malformed versions (fail closed)."""
    m = _SEMVER_RE.fullmatch(version)
    if m is None:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre = m.group(4)
    if pre is None:
        return (major, minor, patch, 1, ())
    ids = tuple((0, int(p)) if p.isdigit() else (1, p) for p in pre.split("."))
    return (major, minor, patch, 0, ids)


def compat_class(version: str) -> str:
    core = version.split("+", 1)[0]
    parts = core.split("-", 1)[0].split(".")
    try:
        major, minor = int(parts[0]), int(parts[1])
        patch = int(parts[2]) if len(parts) > 2 else 0
    except (ValueError, IndexError):
        return version
    if major > 0:
        return f"{major}"
    if minor > 0:
        return f"0.{minor}"
    return f"0.0.{patch}"


# --------------------------------------------------------------------------- CODEOWNERS


def load_codeowners(repo: Path) -> list[tuple[str, list[str]]] | None:
    for loc in CODEOWNERS_LOCATIONS:
        p = repo / loc
        if p.is_file():
            rules = []
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = line.split()
                rules.append((parts[0], parts[1:]))
            return rules
    return None


def _co_segment(seg: str) -> str:
    """One path segment of a CODEOWNERS pattern: `*` and `?` never cross `/`. `[...]` is not supported by GitHub
    and is matched literally."""
    out = []
    for ch in seg:
        if ch == "*":
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(ch))
    return "".join(out)


def _codeowners_regex(pattern: str, *, strict: bool) -> re.Pattern | None:
    """Compile a GitHub CODEOWNERS pattern to a regex over repository-relative FILE paths.

    Semantics (GitHub docs, gitignore-derived): a leading `/` or any inner `/` anchors the pattern to the repository
    root; otherwise it matches at any depth. `*` and `?` match within one segment only; only `**` crosses `/`
    (`**/x` any leading dirs, `a/**/b` zero or more dirs, `a/**` everything inside a). A trailing `/` matches only a
    directory, and with it everything inside. A pattern naming a directory literally (`/crates/app`) owns the files
    beneath it.

    GitHub documents one departure from gitignore: `docs/*` owns `docs/a.md` but NOT `docs/sub/b.md`. With
    ``strict=True`` a wildcard final segment therefore never extends to descendants (the narrow, definite reading).
    With ``strict=False`` it does (the broad, gitignore reading). The checker uses the strict reading to grant
    ownership and the broad one to honour an un-owning rule, so any ambiguity fails closed.
    Returns None for syntax GitHub rejects (`!` negation, an empty pattern), which GitHub skips.
    """
    if pattern.startswith("!") or pattern.startswith("\\#"):
        return None
    dir_only = pattern.endswith("/")
    anchored = pattern.startswith("/")
    body = pattern.strip("/")
    if not body:
        return None
    if "/" in body:
        anchored = True
    segs = body.split("/")
    parts = ["^"] if anchored else ["^(?:[^/]+/)*"]
    last_wild = False
    for i, seg in enumerate(segs):
        last = i == len(segs) - 1
        if seg == "**":
            if last:
                parts.append("[^/].*")  # everything inside (a/** never matches a itself)
                return re.compile("".join(parts) + "$")
            parts.append("(?:[^/]+/)*")  # zero or more whole directories, separator included
            continue
        if seg == "":
            return None  # `a//b`
        parts.append(_co_segment(seg))
        if not last:
            parts.append("/")
        else:
            last_wild = "*" in seg or "?" in seg
    if last_wild and strict:
        tail = "/[^/]+" if dir_only else ""  # a dir-only wildcard: direct files of the matched dirs, nothing deeper
    else:
        tail = "/.+" if dir_only else "(?:/.+)?"
    return re.compile("".join(parts) + tail + "$")


def _codeowners_match(pattern: str, path: str, *, strict: bool = True) -> bool:
    rx = _codeowners_regex(pattern, strict=strict)
    return rx is not None and rx.match(path.strip("/")) is not None


def codeowners_owns(rules: list[tuple[str, list[str]]], path: str) -> bool:
    """Is the file at ``path`` owned? The last matching rule wins; an ambiguous match fails closed."""
    for pattern, owners in reversed(rules):
        if _codeowners_match(pattern, path, strict=True):
            return bool(owners)
        if _codeowners_match(pattern, path, strict=False) and not owners:
            return False  # might un-own this file under the broad reading
    return False


def _codeowners_probes(rel: str) -> list[str]:
    base = "" if rel in (".", "") else rel.strip("/") + "/"
    # A direct file and a nested file: a member is covered only if new files at any depth would be owned.
    return [base + "Cargo.toml", base + "src/deps-check-probe/nested.rs"]


def codeowners_covers(rules: list[tuple[str, list[str]]], rel: str, files: list[str] | None = None) -> bool:
    """A first-party member directory is covered when every file in it (and a direct and a nested probe) is owned."""
    return all(codeowners_owns(rules, p) for p in [*_codeowners_probes(rel), *(files or [])])


# --------------------------------------------------------------------------- findings


@dataclass
class Finding:
    code: str
    root: str
    message: str
    crate: str = ""

    def as_dict(self) -> dict:
        return {"code": self.code, "root": self.root, "crate": self.crate, "message": self.message}


@dataclass
class CrateInfo:
    name: str
    version: str
    source: str | None
    checksum: str | None
    scopes: set[str] = field(default_factory=set)
    features: set[str] = field(default_factory=set)
    priv_features: dict[str, set[str]] = field(default_factory=dict)
    proc_macro: bool = False
    direct: bool = False
    build_dep_names: set[str] = field(default_factory=set)
    artifacts: set[str] = field(default_factory=set)
    native_reasons: list[str] = field(default_factory=list)
    has_build_script: bool | None = None
    tier: str = ""
    # A listed first-party crate that resolved from crates.io with a lock checksum (see published_first_party).
    first_party: bool = False
    # Reachability across all absorbed edges (used by the DJ-1 direct-duplicate escape): an older version may be
    # escaped only when reached solely through third-party crates.io crates, never a path or first-party crate.
    reached_from_registry: bool = False
    reached_from_non_registry: bool = False


@dataclass
class RootResult:
    root: Root
    repo: Path
    crates: dict[tuple[str, str], CrateInfo]
    paths: dict[str, str]  # abs path -> name
    artifact_counts: dict[str, dict[str, int]]
    artifact_closures: dict[str, set[tuple[str, str]]]
    edges: dict[str, set[str]]
    findings: list[Finding]


def _key(n: Node) -> tuple[str, str]:
    return (n.name, n.version)


def _purl(name: str, version: str) -> str:
    return f"pkg:cargo/{name}@{version}"


# --------------------------------------------------------------------------- static scans


def _walk_files(repo: Path, names: set[str]) -> list[Path]:
    out = []
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for f in sorted(filenames):
            # Symlinked files are not read through; _scan_symlinks reports the guarded ones.
            if f in names and not (Path(dirpath) / f).is_symlink():
                out.append(Path(dirpath) / f)
    return out


def _scan_symlinks(repo: Path, rid: str) -> list[Finding]:
    """os.walk does not descend into a symlinked directory, and a symlinked file points outside what is reviewed.

    A symlinked `.cargo` directory, `Cargo.toml`, `Cargo.lock` or `.cargo/config(.toml)` is therefore never scanned
    through: each is its own fail-closed finding, whatever it points at (or if it dangles)."""
    out: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(repo):
        d = Path(dirpath)
        for name in sorted(dirnames):
            if name in SYMLINK_GUARDED and (d / name).is_symlink():
                rel = (d / name).relative_to(repo).as_posix()
                out.append(
                    Finding("symlink", rid, f"{rel}: symlinked {name} directory is never scanned through; refusing (fail closed)", rel)
                )
        dirnames[:] = sorted(x for x in dirnames if x not in SKIP_DIRS and not (d / x).is_symlink())
        for name in sorted(filenames):
            guarded = name in SYMLINK_GUARDED or (d.name == ".cargo" and name in ("config", "config.toml"))
            if guarded and (d / name).is_symlink():
                rel = (d / name).relative_to(repo).as_posix()
                out.append(Finding("symlink", rid, f"{rel}: symlinked {name} is not scanned; refusing (fail closed)", rel))
    return out


class GitError(Exception):
    pass


def tracked_files(repo: Path) -> list[str] | None:
    """The paths git records for ``repo``, exactly as spelled in the index (``git ls-files -z``), relative to ``repo``.

    A working tree cannot say what is tracked: on a case-insensitive filesystem (APFS, NTFS) two tracked paths that differ
    only by case land in one file, and a walk then reports whichever spelling the owned directory has. The index is the
    only record of both.

    Returns None when ``repo`` is not in a git work tree and has no `.git` of its own (a ``git archive`` export or a
    tarball): there are no tracked names to read and the working tree is all there is. A checkout whose index cannot be read
    raises GitError, so that it is reported and never read as an export."""
    env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR")}
    env["LC_ALL"] = "C"
    is_checkout = os.path.lexists(repo / ".git")
    try:
        proc = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "-C", str(repo), "ls-files", "-z", "--cached"],
            capture_output=True,
            env=env,
            check=False,
        )
    except OSError as exc:
        if is_checkout:
            raise GitError(f"git is not runnable ({type(exc).__name__}: {exc})") from None
        return None
    if proc.returncode != 0:
        if is_checkout:
            raise GitError(f"git ls-files failed ({proc.returncode}): {proc.stderr.decode('utf-8', 'replace').strip()[-300:]}")
        return None
    return [os.fsdecode(b) for b in proc.stdout.split(b"\0") if b]


def _caseless_key(path: str) -> str:
    """How a case- and normalization-insensitive filesystem compares names (Unicode caseless match: NFD of the NFD casefold)."""
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", path).casefold())


def case_variants(tracked: Iterable[str], owned_dir: str) -> list[str]:
    """Tracked paths that are inside ``owned_dir`` on a case-insensitive filesystem but not on GitHub or on Linux.

    CODEOWNERS patterns and ``first_party`` paths are compared exactly, so ``crates/Foo/build.rs`` is not owned by a rule for
    ``/crates/foo/``; yet checked out on APFS it is written into ``crates/foo/`` and the working tree shows it there. The
    comparison here is exact on one side and caseless on the other: a path that matches only the caseless one is returned.
    The directory ``.`` has no variant: no tracked path starts with ``./``."""
    d = owned_dir.strip("/")
    kd = _caseless_key(d)
    out = []
    for p in tracked:
        if p == d or p.startswith(d + "/"):
            continue
        kp = _caseless_key(p)
        if kp == kd or kp.startswith(kd + "/"):
            out.append(p)
    return sorted(out)


def _under(tracked: Iterable[str], rel_dir: str) -> list[str]:
    """Tracked paths inside ``rel_dir``, compared exactly (case-sensitively)."""
    d = rel_dir.strip("/")
    return [p for p in tracked if d in ("", ".") or p.startswith(d + "/")]


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _scan_control_names(repo: Path, rid: str, tracked: list[str] | None) -> list[Finding]:
    """A file or directory name with a control character (a newline above all) is a finding, wherever it is.

    `cargo tree` prints a directory name raw, so a newline in one turns a single package line into two, and either can
    be made to look like a package the checker trusts. The parse and ``verify_path_nodes`` refuse what they can see; this
    refuses the name itself, from the working tree and from the names git tracks, so that nothing depends on a forged
    line being caught later. Symlinked directories are listed (os.walk does not enter them). Unlike the other scans this one also
    walks ``target/`` and ``node_modules/`` (never ``.git``): an export has no index to fall back on, and a build directory
    is the easiest place to plant a name. A directory that cannot be listed is the finding `unreadable-dir`, never silence."""
    bad: set[str] = set()
    unreadable: dict[str, str] = {}

    def cannot_list(exc: OSError) -> None:  # os.walk drops a directory it cannot list unless told: its names are unseen
        where = Path(os.fsdecode(exc.filename or repo))
        try:
            where = where.relative_to(repo)
        except ValueError:
            pass
        unreadable[where.as_posix()] = exc.strerror or type(exc).__name__

    for dirpath, dirnames, filenames in os.walk(repo, onerror=cannot_list):
        d = Path(dirpath)
        for name in [*dirnames, *filenames]:
            if _CONTROL_RE.search(name):
                bad.add((d / name).relative_to(repo).as_posix())
        dirnames[:] = sorted(x for x in dirnames if x not in NAME_SCAN_SKIP_DIRS)
    for p in tracked or []:
        if _CONTROL_RE.search(p):
            bad.add(p)
    return [
        Finding(
            "unreadable-dir",
            rid,
            f"{p!r}: a directory that cannot be listed ({why}) may hide a name with a control character; refusing (fail closed)",
            p,
        )
        for p, why in sorted(unreadable.items())
    ] + [
        Finding(
            "unsafe-path-name",
            rid,
            f"{p!r}: a name with a control character (a newline, for one) can split a `cargo tree` line into two forged ones; refusing (fail closed)",
            p,
        )
        for p in sorted(bad)
    ]


def _member_files(repo: Path, rel_dir: str, tracked: list[str] | None = None) -> list[str]:
    """Every file of a member: what is on disk under it, plus every tracked path under it spelled exactly as git has it."""
    out = list(_under(tracked, rel_dir)) if tracked else []
    base = repo if rel_dir in (".", "") else repo / rel_dir
    if not base.is_dir() or base.is_symlink():
        return sorted(set(out))
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(x for x in dirnames if x not in SKIP_DIRS)
        for name in sorted(filenames):
            out.append((Path(dirpath) / name).relative_to(repo).as_posix())
    return sorted(set(out))


def scan_static(policy: Policy, root: Root, repo: Path, today: _dt.date) -> list[Finding]:
    f: list[Finding] = []
    rid = root.id
    f.extend(_scan_symlinks(repo, rid))
    # Cargo.lock sources (every lock in the repo; a symlinked lock is reported above and not read).
    for lock in _walk_files(repo, {"Cargo.lock"}):
        rel = lock.relative_to(repo).as_posix()
        try:
            pkgs = load_lock(lock)
        except LockError as exc:
            f.append(Finding("lock-unreadable", rid, f"{rel}: {exc}; refusing (fail closed)"))
            continue
        for p in pkgs:
            if p.source is None or p.source in CRATES_IO_SOURCES:
                continue
            crate = f"{p.name}@{p.version}"
            if p.source.startswith("git+"):
                f.append(Finding("source-git", rid, f"{rel}: {crate} comes from git ({p.source}); crates.io and path only (DEP-5)", crate))
            else:
                f.append(Finding("source-registry", rid, f"{rel}: {crate} comes from a non-crates.io registry ({p.source}) (DEP-5)", crate))
    # Manifests: git/registry dependency specs, path deps outside the first-party list, [patch]/[replace].
    for mf in _walk_files(repo, {"Cargo.toml"}):
        rel = mf.relative_to(repo).as_posix()
        try:
            with mf.open("rb") as fh:
                doc = tomllib.load(fh)
        except _TOML_ERRORS as exc:
            f.append(Finding("manifest-unreadable", rid, f"{rel}: {type(exc).__name__}: {exc}; refusing (fail closed)"))
            continue
        for tbl_name, tbl in _dep_tables(doc):
            for dep, spec in tbl.items():
                if not isinstance(spec, dict):
                    continue
                if "git" in spec:
                    f.append(Finding("source-git", rid, f"{rel} [{tbl_name}] {dep}: git dependency {spec['git']} (DEP-5)", dep))
                if "registry" in spec or "registry-index" in spec:
                    reg = spec.get("registry") or spec.get("registry-index")
                    f.append(Finding("source-registry", rid, f"{rel} [{tbl_name}] {dep}: registry {reg!r} (DEP-5)", dep))
                if "path" in spec:
                    target = (mf.parent / spec["path"]).resolve()
                    f.extend(_check_path_member(root, repo, target, f"{rel} [{tbl_name}] {dep}"))
        for key in ("patch", "replace"):
            if key not in doc:
                continue
            entries = doc[key]
            pkgs = []
            if key == "patch":
                for _src, tbl in entries.items():
                    pkgs.extend(tbl.keys() if isinstance(tbl, dict) else [])
            else:
                pkgs = list(entries.keys())
            for pkg in pkgs or ["<empty>"]:
                exc = _patch_exception(policy, rid, rel, pkg)
                if exc is None:
                    f.append(Finding("patch", rid, f"{rel}: [{key}] overrides {pkg}; not allowed without a T2 patch exception (DEP-1)", pkg))
                elif exc.expires < today:
                    f.append(Finding("exception-expired", rid, f"{rel}: [{key}] {pkg} exception expired {exc.expires.isoformat()}", pkg))
    # .cargo/config(.toml) anywhere in the repo.
    for cfg in _walk_files(repo, {"config.toml", "config"}):
        if cfg.parent.name != ".cargo":
            continue
        rel = cfg.relative_to(repo).as_posix()
        try:
            doc = tomllib.loads(cfg.read_text(encoding="utf-8"))
        except _TOML_ERRORS as exc:
            f.append(Finding("cargo-config", rid, f"{rel}: unreadable ({type(exc).__name__}: {exc}); refusing (fail closed)"))
            continue
        for k in FORBIDDEN_CONFIG_KEYS:
            if k in doc:
                what = "source replacement" if k == "source" else f"[{k}]"
                f.append(Finding("cargo-config", rid, f"{rel}: {what} is not allowed in a repository (DEP-1, DEP-5)"))
    # CODEOWNERS must cover every first-party member.
    rules = load_codeowners(repo)
    try:
        tracked = tracked_files(repo)
    except GitError as exc:
        tracked = None
        f.append(Finding("git-unreadable", rid, f"{exc}; the tracked file names cannot be compared with the owned directories (fail closed)"))
    f.extend(_scan_control_names(repo, rid, tracked))
    if rules is None:
        f.append(Finding("codeowners", rid, "no CODEOWNERS file; first-party members must be CODEOWNERS-protected (DEP-1)"))
    else:
        for rel_dir, name in sorted(root.first_party.items()):
            if not codeowners_covers(rules, rel_dir, _member_files(repo, rel_dir, tracked)):
                f.append(Finding("codeowners", rid, f"first-party member {name} ({rel_dir}) is not covered by CODEOWNERS", name))
        if root.overlay_dir is not None:
            rel = root.overlay_dir.relative_to(repo.resolve()).as_posix() if root.overlay_dir.is_relative_to(repo.resolve()) else OVERLAY_DIRNAME
            if not codeowners_covers(rules, rel, _member_files(repo, rel, tracked)):
                f.append(
                    Finding(
                        "codeowners",
                        rid,
                        f"the overlay {rel}/ is not covered by CODEOWNERS; a repository that anyone can edit would set its own policy (DEP-1, DEP-9)",
                        rel,
                    )
                )
    # A tracked path that is inside an owned directory only when case is ignored is never owned by a rule for that directory
    # (CODEOWNERS and the first-party list are exact), yet a case-insensitive checkout writes it there. This does not need the
    # CODEOWNERS file, and it holds on any filesystem because it reads the index, not the working tree.
    if tracked:
        owned = [(rel_dir, f"first-party member {name}") for rel_dir, name in sorted(root.first_party.items())]
        if root.overlay_dir is not None:
            rel = root.overlay_dir.relative_to(repo.resolve()).as_posix() if root.overlay_dir.is_relative_to(repo.resolve()) else OVERLAY_DIRNAME
            owned.append((rel, f"the overlay {rel}/"))
        for rel_dir, what in owned:
            for p in case_variants(tracked, rel_dir):
                f.append(
                    Finding(
                        "case-collision",
                        rid,
                        f"tracked path {p!r} differs only by case from {what} ({rel_dir}/): a case-insensitive checkout writes it "
                        "into that directory, where this check would count it as covered by CODEOWNERS (DEP-1)",
                        p,
                    )
                )
    return f


def _dep_tables(doc: dict):
    for t in DEP_TABLES:
        if isinstance(doc.get(t), dict):
            yield t, doc[t]
    ws = doc.get("workspace")
    if isinstance(ws, dict) and isinstance(ws.get("dependencies"), dict):
        yield "workspace.dependencies", ws["dependencies"]
    for tname, tgt in (doc.get("target") or {}).items():
        if isinstance(tgt, dict):
            for t in DEP_TABLES:
                if isinstance(tgt.get(t), dict):
                    yield f"target.{tname}.{t}", tgt[t]


def _check_path_member(root: Root, repo: Path, target: Path, where: str) -> list[Finding]:
    # The path comes from the file system, so it is compared exactly as it is: a directory called `crates/foo ` (a trailing
    # blank or tab) is not the member `crates/foo`, and CODEOWNERS does not cover it as that member either. Only the paths in the
    # policy files are normalised (see `_norm_rel`).
    try:
        rel = target.relative_to(repo.resolve()).as_posix() or "."
    except ValueError:
        return [Finding("path-outside-repo", root.id, f"{where}: path dependency {target} is outside the repository")]
    if rel not in root.first_party:
        return [
            Finding(
                "path-not-first-party",
                root.id,
                f"{where}: path crate at {rel} is not on the CODEOWNERS-protected first-party list; vendored code is third party (DEP-1)",
                rel,
            )
        ]
    return []


def _patch_exception(policy: Policy, rid: str, manifest: str, pkg: str) -> PatchException | None:
    for p in policy.patches:
        if p.root == rid and p.manifest == manifest and p.package == pkg:
            return p
    return None


# --------------------------------------------------------------------------- analysis


def published_first_party(policy: Policy, name: str, node_source: str | None, lock_pkgs: list[LockPkg]) -> bool:
    """Is this resolved crate one of the studio's own published crates?

    Only when its exact name is in first_party.toml, ``cargo tree`` shows no source for it (a git, path or other-registry
    package always shows one), and the lock records it from crates.io with a checksum (the index's record of a published
    release). Anything else, including a listed name from git or another registry, is third-party and is reported by
    ``_check_crate``. Offline this proves where the crate came from, not who owns the name: ``check-first-party --online`` does."""
    if name not in policy.first_party_crates or node_source is not None:
        return False
    lp = _pick_lock(lock_pkgs)
    return (
        lp is not None
        and lp.source in CRATES_IO_SOURCES
        and lp.checksum is not None
        and _LOCK_CHECKSUM_RE.fullmatch(lp.checksum) is not None
    )


def analyse_root(
    policy: Policy,
    root: Root,
    repo: Path,
    *,
    today: _dt.date,
    vendor_dir: Path | None = None,
    scan_native_sources: bool = False,
) -> RootResult:
    repo = Path(repo).resolve()
    findings: list[Finding] = scan_static(policy, root, repo, today)
    manifest = repo / root.manifest
    lock_path = repo / root.lock
    crates: dict[tuple[str, str], CrateInfo] = {}
    paths: dict[str, str] = {}
    edges: dict[str, set[str]] = {}
    counts: dict[str, dict[str, int]] = {}
    closures: dict[str, set[tuple[str, str]]] = {}

    if not lock_path.is_file():
        findings.append(Finding("lock-missing", root.id, f"{root.lock} is not committed; every root needs a Cargo.lock (DEP-9)"))
        return RootResult(root, repo, crates, paths, counts, closures, edges, findings)
    try:
        lock = load_lock(lock_path)
    except LockError as exc:
        findings.append(Finding("lock-unreadable", root.id, f"{root.lock}: {exc}; refusing (fail closed)"))
        return RootResult(root, repo, crates, paths, counts, closures, edges, _dedupe(findings))
    lock_index: dict[tuple[str, str], list[LockPkg]] = {}
    for p in lock:
        lock_index.setdefault((p.name, p.version), []).append(p)

    def absorb(nodes: list[Node], artifact: Artifact | None) -> None:
        for n in nodes:
            if n.parent is not None:
                edges.setdefault(_ref(n.parent), set()).add(_ref(n))
            if n.is_path:
                paths[n.path] = n.name
                continue
            k = _key(n)
            is_fp = published_first_party(policy, n.name, n.source, lock_index.get(k, []))
            info = crates.get(k)
            if info is None:
                lp = _pick_lock(lock_index.get(k, []))
                info = CrateInfo(n.name, n.version, lp.source if lp else n.source, lp.checksum if lp else None)
                info.first_party = is_fp
                crates[k] = info
            else:
                # One name and version reached from two sources is first-party only if every occurrence is.
                info.first_party = info.first_party and is_fp
            info.scopes.add(n.scope)
            info.features.update(n.features)
            info.proc_macro = info.proc_macro or n.proc_macro
            if n.parent is not None and n.parent.is_path:
                info.direct = True
            if n.parent is None or n.parent.is_path or n.parent.source is not None or n.parent.name in policy.first_party_crates:
                info.reached_from_non_registry = True
            else:
                p_lp = _pick_lock(lock_index.get(_key(n.parent), []))
                if p_lp is not None and p_lp.source in CRATES_IO_SOURCES:
                    info.reached_from_registry = True
                else:
                    info.reached_from_non_registry = True
            if n.parent is not None and n.edge == "build" and not n.parent.is_path:
                crates.setdefault(_key(n.parent), CrateInfo(n.parent.name, n.parent.version, None, None)).build_dep_names.add(n.name)
            if artifact is not None:
                info.artifacts.add(artifact.id)
                if artifact.privileged:
                    info.priv_features.setdefault(artifact.id, set()).update(n.features)

    # Workspace coverage: every member, every scope, every counted target.
    try:
        absorb(run_cargo_tree(manifest, workspace=True, targets=root.targets, vendor_dir=vendor_dir), None)
    except (CargoError, RuntimeError) as exc:
        findings.append(Finding("cargo-tree-failed", root.id, f"workspace closure unresolvable offline/locked: {exc}"))
    # Per-artifact budgets: the release closure (normal + build edges, proc-macros included), per target.
    for art in [a for a in policy.artifacts if a.root == root.id]:
        per_target: dict[str, int] = {}
        union: set[tuple[str, str]] = set()
        for tgt in root.targets:
            try:
                nodes = run_cargo_tree(
                    manifest,
                    package=art.package,
                    edges="normal,build",
                    targets=[tgt],
                    features=art.features,
                    no_default_features=art.no_default_features,
                    vendor_dir=vendor_dir,
                )
            except (CargoError, RuntimeError) as exc:
                findings.append(Finding("cargo-tree-failed", root.id, f"artifact {art.id} ({tgt}): {exc}"))
                continue
            absorb(nodes, art)
            # The budget counts third-party crates. A path member and a published first-party crate are not counted, but the
            # third-party crates beneath a first-party crate are: they are part of this artifact's closure.
            closure = {_key(n) for n in nodes if not n.is_path}
            third = {
                _key(n)
                for n in nodes
                if not n.is_path and not published_first_party(policy, n.name, n.source, lock_index.get(_key(n), []))
            }
            per_target[tgt] = len(third)
            union |= closure
        counts[art.id] = per_target
        closures[art.id] = union
        worst = max(per_target.values(), default=0)
        if per_target and worst > art.ceiling:
            tgt = max(per_target, key=per_target.get)
            findings.append(
                Finding(
                    "budget-exceeded",
                    root.id,
                    f"artifact {art.id}: {worst} third-party crates on {tgt} exceeds ceiling {art.ceiling} (DEP-8)",
                    art.id,
                )
            )

    # Path packages in the resolved graph must be first-party members.
    for abs_path, name in sorted(paths.items()):
        bad = _check_path_member(root, repo, Path(abs_path).resolve(), f"resolved package {name}")
        findings.extend(bad)
        if bad and name in policy.first_party_crates:
            findings.append(
                Finding(
                    "first-party-source",
                    root.id,
                    f"{name}: on the first-party list but resolved from a path that is not a member of this repository; "
                    "only the crates.io release counts as first-party",
                    name,
                )
            )

    # Per-crate policy.
    for k in sorted(crates):
        info = crates[k]
        crate = f"{info.name}@{info.version}"
        if info.checksum is None and info.source in (None, *CRATES_IO_SOURCES):
            if not lock_index.get(k):
                findings.append(Finding("lock-mismatch", root.id, f"{crate} resolved by cargo tree but absent from {root.lock}", crate))
        src = read_crate_source(info.name, info.version, info.checksum, vendor_dir) if info.source in CRATES_IO_SOURCES else None
        if info.source in CRATES_IO_SOURCES:
            if src is None:
                findings.append(Finding("source-unavailable", root.id, f"{crate}: crate source not in the offline cache or vendored mirror; cannot verify (fail closed)", crate))
            elif not src.verified_checksum:
                findings.append(Finding("checksum-mismatch", root.id, f"{crate}: cached/vendored source does not match the Cargo.lock checksum", crate))
        if src is not None:
            info.has_build_script = src.has_build_script
            info.build_dep_names |= _manifest_build_deps(src.manifest)
        _detect_native(policy, info, src, scan_native_sources)
        _check_crate(policy, root, info, findings, today)

    _check_duplicates(policy, root, crates, findings, today)
    versions_of: dict[str, int] = {}
    for name, _ver in crates:
        versions_of[name] = versions_of.get(name, 0) + 1
    for s in policy.skips:
        if (s.overlay or s.allow_direct_duplicate) and s.root == root.id:
            max_days = DIRECT_SKIP_MAX_DAYS if s.allow_direct_duplicate else OVERLAY_SKIP_MAX_DAYS
            label = "overlay skip.toml" if s.overlay else "skip.toml"
            # A skip only means something for a crate that occurs here at a second version.
            if (s.name, s.version) not in crates or versions_of.get(s.name, 0) < 2:
                findings.append(
                    Finding(
                        "skip-unused",
                        root.id,
                        f"{label} {s.name}@{s.version}: the crate does not occur under this root at two versions; remove it (DEP-4)",
                        f"{s.name}@{s.version}",
                    )
                )
            if s.expires > today + _dt.timedelta(days=max_days):
                findings.append(
                    Finding(
                        "skip-too-long",
                        root.id,
                        f"{label} {s.name}@{s.version} expires {s.expires.isoformat()}, more than {max_days} days after {today.isoformat()}; re-date it (DEP-4)",
                        f"{s.name}@{s.version}",
                    )
                )
        if s.root == root.id and s.expires < today:
            findings.append(Finding("skip-expired", root.id, f"skip.toml {s.name}@{s.version} expired {s.expires.isoformat()} (DEP-4)", f"{s.name}@{s.version}"))
    for x in policy.exceptions:
        if x.root == root.id and x.expires < today:
            findings.append(Finding("exception-expired", root.id, f"exceptions.toml {x.name}@{x.version} expired {x.expires.isoformat()} (DEP-2)", f"{x.name}@{x.version}"))
    for p in policy.patches:
        if p.root == root.id and p.expires < today:
            findings.append(Finding("exception-expired", root.id, f"exceptions.toml patch {p.package} in {p.manifest} expired {p.expires.isoformat()}", p.package))
    findings = _dedupe(findings)
    return RootResult(root, repo, crates, paths, counts, closures, edges, findings)


def _ref(n: Node) -> str:
    return f"path:{n.name}@{n.version}" if n.is_path else _purl(n.name, n.version)


def _pick_lock(cands: list[LockPkg]) -> LockPkg | None:
    if not cands:
        return None
    for c in cands:
        if c.source in CRATES_IO_SOURCES:
            return c
    return cands[0]


def _native_match(rules: list[NativeRule], name: str, version: str) -> NativeRule | None:
    for r in rules:
        if fnmatch.fnmatchcase(name, r.name) and (r.versions is None or version in r.versions):
            return r
    return None


def _detect_native(policy: Policy, info: CrateInfo, src: CrateSource | None, scan_sources: bool) -> None:
    reasons = []
    if info.name.endswith("-sys") or info.name.endswith("_sys"):
        reasons.append("*-sys name")
    if src is not None and src.manifest.get("package", {}).get("links"):
        reasons.append(f"links = {src.manifest['package']['links']!r}")
    hits = sorted(set(policy.native_detect_build_deps) & info.build_dep_names)
    if hits:
        reasons.append("build-dependency on " + ", ".join(hits))
    if scan_sources and src is not None and policy.native_source_extensions:
        exts = tuple(policy.native_source_extensions)
        native_files = [f for f in src.files if f.endswith(exts)]
        if native_files:
            reasons.append(f"{len(native_files)} C/asm/prebuilt file(s), e.g. {native_files[0]}")
    info.native_reasons = reasons


def _check_crate(policy: Policy, root: Root, info: CrateInfo, findings: list[Finding], today: _dt.date) -> None:
    crate = f"{info.name}@{info.version}"
    rid = root.id
    if info.source is not None and info.source not in CRATES_IO_SOURCES:
        code = "source-git" if info.source.startswith("git+") else "source-registry"
        findings.append(Finding(code, rid, f"{crate}: resolved from {info.source} (DEP-5)", crate))
    denied = _native_match(policy.native_deny, info.name, info.version)
    if denied is not None:
        findings.append(Finding("native-denied", rid, f"{crate}: denied by native.toml ({denied.reason})", crate))
    allowed = _native_match(policy.native_allow, info.name, info.version)
    if info.native_reasons and denied is None and allowed is None:
        findings.append(
            Finding("native-unruled", rid, f"{crate}: native code ({'; '.join(info.native_reasons)}) with no native.toml ruling (DEP-2 T3)", crate)
        )
    if denied is None and allowed is not None:
        bad_bdeps = sorted(set(allowed.forbid_build_dependencies) & info.build_dep_names)
        if bad_bdeps:
            findings.append(
                Finding(
                    "native-forbidden-build-dep",
                    rid,
                    f"{crate}: allowed in native.toml only without build-dependency on {', '.join(bad_bdeps)} (DEP-2 T3)",
                    crate,
                )
            )
        bad_feats = sorted(set(allowed.forbid_features) & info.features)
        if bad_feats:
            findings.append(
                Finding(
                    "native-forbidden-feature",
                    rid,
                    f"{crate}: allowed in native.toml only without feature(s) {', '.join(bad_feats)} (DEP-2 T3)",
                    crate,
                )
            )

    fpc = policy.first_party_crates.get(info.name)
    if fpc is not None:
        if info.first_party:
            # The studio's own published crate: not a Foundation entry, and not counted. Source and native code were
            # checked above; what it depends on is checked as part of the closure.
            info.tier = "T3" if info.native_reasons else "T0"
            return
        findings.append(
            Finding(
                "first-party-source",
                rid,
                f"{crate} is on the first-party list but resolved from {info.source or 'an unknown source'}"
                f"{'' if info.checksum else ' with no Cargo.lock checksum'}; only a crates.io release with a lock checksum "
                "is first-party, so it is counted and checked as third-party code (DEP-1, DEP-5)",
                crate,
            )
        )

    entry = policy.foundation.get((info.name, info.version))
    exc = next(
        (x for x in policy.exceptions if x.root == rid and x.name == info.name and x.version == info.version), None
    )
    scopes = sorted(info.scopes)
    if entry is None and exc is None:
        findings.append(
            Finding(
                "unlisted",
                rid,
                f"{crate} ({', '.join(scopes)} scope) is not on the Foundation list and has no exception (DEP-1 default deny)",
                crate,
            )
        )
        info.tier = "unlisted"
        return
    listed_checksum = entry.checksum if entry is not None else exc.checksum
    if info.checksum != listed_checksum:
        findings.append(
            Finding("checksum-mismatch", rid, f"{crate}: Cargo.lock checksum {info.checksum} != listed {listed_checksum} (DEP-1 key is name + version + checksum)", crate)
        )
    allowed_scopes = set(entry.scopes if entry is not None else exc.scopes)
    if entry is not None and exc is not None:
        allowed_scopes |= set(exc.scopes)
    extra = sorted(info.scopes - allowed_scopes)
    if extra:
        findings.append(
            Finding("scope-unlisted", rid, f"{crate} is used in {', '.join(extra)} scope but listed only for {sorted(allowed_scopes)} (DEP-1, DEP-6)", crate)
        )
    declared_bs = (entry.build_script if entry is not None else False) or (exc.build_script if exc is not None else False)
    if info.has_build_script and not declared_bs:
        findings.append(Finding("build-script-unlisted", rid, f"{crate} has a build script that is not listed (build_script = true) (DEP-6)", crate))
    if entry is None and exc is not None:
        if exc.expires < today:
            pass  # reported once per root
        stray = sorted(info.artifacts - set(exc.artifacts))
        if stray:
            findings.append(
                Finding("exception-scope", rid, f"{crate}: T2 exception covers {exc.artifacts} but the crate is also in {stray}", crate)
            )
    # Features for privileged roles.
    if info.priv_features:
        allowed = entry.allowed_features if entry is not None else exc.allowed_features
        for art_id, feats in sorted(info.priv_features.items()):
            if allowed is None:
                findings.append(
                    Finding("features-unruled", rid, f"{crate} is in privileged artifact {art_id} but its entry has no allowed_features (DEP-1)", crate)
                )
                continue
            extra_f = sorted(feats - set(allowed))
            if extra_f:
                findings.append(
                    Finding("features-unlisted", rid, f"{crate} in privileged artifact {art_id} enables unlisted feature(s) {extra_f} (DEP-7)", crate)
                )
    info.tier = "T3" if info.native_reasons else ("T1" if entry is not None else "T2")


def _direct_duplicate_escaped(
    name: str,
    infos: list[CrateInfo],
    skips: dict[tuple[str, str], SkipEntry],
    today: _dt.date,
    root_id: str,
    allowed_pairs: "frozenset[tuple[str, str]]",
) -> bool:
    """DJ-1 narrow direct-duplicate escape: True only for an allowed (root, crate) pair and when all four guardrails hold."""
    if (root_id, name) not in allowed_pairs:
        return False
    if _is_direct_skip_denied(name):
        return False
    direct_infos = [i for i in infos if i.direct]
    if len(direct_infos) != 1:
        return False
    direct_info = direct_infos[0]
    direct_key = _semver_key(direct_info.version)
    if direct_key is None:
        return False
    others = [i for i in infos if i is not direct_info]
    max_expires = today + _dt.timedelta(days=DIRECT_SKIP_MAX_DAYS)
    for old in others:
        old_key = _semver_key(old.version)
        if old_key is None or not (direct_key > old_key):
            return False
        if not old.reached_from_registry or old.reached_from_non_registry:
            return False
        s = skips.get((old.name, old.version))
        if s is None or s.overlay or not s.allow_direct_duplicate:
            return False
        if not s.upstream_blocker.strip():
            return False
        if s.expires < today or s.expires > max_expires:
            return False
    return True


def _check_duplicates(policy: Policy, root: Root, crates: dict, findings: list[Finding], today: _dt.date) -> None:
    by_name: dict[str, list[CrateInfo]] = {}
    for info in crates.values():
        by_name.setdefault(info.name, []).append(info)
    skips = {(s.name, s.version): s for s in policy.skips if s.root == root.id}
    for name, infos in sorted(by_name.items()):
        if len(infos) < 2:
            continue
        classes: dict[str, list[str]] = {}
        for i in infos:
            classes.setdefault(compat_class(i.version), []).append(i.version)
        for cls, vers in sorted(classes.items()):
            if len(vers) > 1:
                findings.append(
                    Finding("patch-skew", root.id, f"{name}: semver-compatible versions {sorted(vers)} in one lock; run cargo update (DEP-4)", name)
                )
        if len({compat_class(i.version) for i in infos}) < 2:
            continue
        direct = sorted(i.version for i in infos if i.direct)
        if direct:
            # DEP-4: a direct crate has exactly one semver-incompatible version per shipping lock,
            # except under the narrow DJ-1 direct-duplicate escape when all four guardrails hold.
            if _direct_duplicate_escaped(name, infos, skips, today, root.id, policy.direct_duplicate_pairs):
                continue
            findings.append(
                Finding(
                    "duplicate-direct",
                    root.id,
                    f"{name}: direct dependency at {direct} but the lock also carries {sorted(i.version for i in infos if not i.direct)}; "
                    "direct crates are single-version per shipping lock (DEP-4)",
                    name,
                )
            )
            continue
        remaining = [i for i in infos if (i.name, i.version) not in skips]
        rem_classes = {compat_class(i.version) for i in remaining}
        if len(rem_classes) > 1:
            vers = sorted(i.version for i in infos)
            findings.append(
                Finding("duplicate-version", root.id, f"{name}: semver-incompatible versions {vers} and no dated skip.toml entry (DEP-4)", name)
            )


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in findings:
        k = (f.code, f.root, f.message)
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out


# --------------------------------------------------------------------------- generate-deny


def render_deny(policy: Policy) -> str:
    targets = sorted({t for r in policy.roots.values() for t in r.targets})
    first_party = sorted({n for r in policy.roots.values() for n in r.first_party.values()})
    # A published first-party crate is allowed by name at any release (it is not a Foundation entry); the checker
    # still requires crates.io and a lock checksum for it.
    published = sorted(policy.first_party_crates)
    allow = {}
    for e in policy.foundation.values():
        if e.name not in policy.first_party_crates:
            allow[(e.name, e.version)] = "T1 Foundation"
    for x in policy.exceptions:
        if x.name not in policy.first_party_crates:
            allow.setdefault((x.name, x.version), f"T2 exception, expires {x.expires.isoformat()}")
    build_scripts = sorted(
        {(e.name, e.version) for e in policy.foundation.values() if e.build_script}
        | {(x.name, x.version) for x in policy.exceptions if x.build_script}
    )
    lines = [
        "# GENERATED by `python3 checker/deps_check.py generate-deny`. Do not edit by hand:",
        "# edit policy/*.toml and regenerate. CI fails if this file drifts (--check).",
        "# Target: cargo-deny 0.20.2. Run: cargo deny --config <this file> check bans sources",
        "# A T2 exception is allowed below by name@version for every repository that runs this file: cargo-deny cannot scope it by",
        "# root or artifact, so the checker's own findings on the tagging host are the only scoped gate (README).",
        "",
        "[graph]",
        "targets = [",
        *[f'    "{t}",' for t in targets],
        "]",
        "all-features = false",
        "no-default-features = false",
        "",
        "[bans]",
        'multiple-versions = "deny"',
        'wildcards = "deny"',
        "allow-wildcard-paths = true",
        'highlight = "all"',
        "# DEP-1 default deny: only these crates (name@exact-version) may appear.",
        "# Checksums and per-artifact scoping are enforced by the checker, not by cargo-deny.",
        "allow = [",
    ]
    for name in first_party:
        lines.append(f'    {{ crate = "{name}", reason = "T0 first-party (CODEOWNERS)" }},')
    for name in published:
        if name not in first_party:
            lines.append(f'    {{ crate = "{name}", reason = "first-party published crate (policy/{FIRST_PARTY_FILE})" }},')
    # cargo-deny refuses a crate spec in both `allow` and `skip`, so a name on the skip list is allowed by name here;
    # its exact versions and checksums are still enforced by the checker.
    skipped_names = {s.name for s in policy.skips}
    by_name: dict[str, list[str]] = {}
    for (name, ver) in allow:
        by_name.setdefault(name, []).append(ver)
    for name in sorted(by_name):
        vers = sorted(by_name[name])
        if name in skipped_names:
            lines.append(f'    {{ crate = "{name}", reason = "listed versions {", ".join(vers)} (skip-listed name; exact versions enforced by the checker)" }},')
            continue
        for ver in vers:
            lines.append(f'    {{ crate = "{name}@{ver}", reason = "{allow[(name, ver)]}" }},')
    lines.append("]")
    lines.append("deny = [")
    for r in sorted(policy.native_deny, key=lambda r: r.name):
        if any(ch in r.name for ch in "*?["):
            lines.append(f"    # native.toml denies the pattern {r.name!r} ({_esc(r.reason)}); enforced by the checker")
            continue
        lines.append(f'    {{ crate = "{r.name}", reason = "{_esc(r.reason)}" }},')
    lines.append("]")
    lines.append("# DEP-4: dated skip list for semver duplicates (expiry enforced by the checker).")
    lines.append("skip = [")
    grouped: dict[tuple[str, str], list[SkipEntry]] = {}
    for s in policy.skips:
        grouped.setdefault((s.name, s.version), []).append(s)
    for (name, ver), entries in sorted(grouped.items()):
        where = "; ".join(f"{s.root} until {s.expires.isoformat()}" for s in sorted(entries, key=lambda s: s.root))
        lines.append(f'    {{ crate = "{name}@{ver}", reason = "{_esc(entries[0].reason)} ({where})" }},')
    lines.append("]")
    lines += [
        "",
        "[bans.build]",
        "# DEP-6: build-time code is third party; only listed build scripts may run.",
        "allow-build-scripts = [",
        *[f'    {{ crate = "{n}@{v}" }},' for n, v in build_scripts],
        "]",
        'executables = "deny"',
        "include-workspace = false",
        "# include-dependencies = true overflows cargo-deny 0.20.2's stack on the benixos graph (2026-12-17); the",
        "# checker enforces the build scope of every build-script dependency instead (scopes = [\"build\"]).",
        "include-dependencies = false",
        "",
        "[sources]",
        "# DEP-5: crates.io and path only. No git, no private registry.",
        'unknown-registry = "deny"',
        'unknown-git = "deny"',
        f'allow-registry = ["{CRATES_IO_INDEX}"]',
        "allow-git = []",
        "",
    ]
    return "\n".join(lines)


def _esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


# --------------------------------------------------------------------------- BOM


def render_bom(result: RootResult, artifact: str | None) -> dict:
    root = result.root
    if artifact is not None:
        keys = result.artifact_closures.get(artifact)
        if keys is None:
            raise PolicyError(f"unknown artifact {artifact!r} for root {root.id!r}")
        subject = artifact
    else:
        keys = set(result.crates)
        subject = root.id
    components = []
    for abs_path, name in sorted(result.paths.items(), key=lambda kv: kv[1]):
        try:
            rel = Path(abs_path).resolve().relative_to(result.repo).as_posix() or "."
        except ValueError:
            rel = "<outside repository>"
        components.append(
            {
                "type": "library",
                "bom-ref": f"path:{name}",
                "name": name,
                "scope": "required",
                "properties": [
                    {"name": "benixos:tier", "value": "T0"},
                    {"name": "benixos:source", "value": f"path:{rel}"},
                ],
            }
        )
    for k in sorted(keys):
        info = result.crates[k]
        comp = {
            "type": "library",
            "bom-ref": _purl(info.name, info.version),
            "name": info.name,
            "version": info.version,
            "purl": _purl(info.name, info.version),
            "scope": "required" if "runtime" in info.scopes else "optional",
            "properties": [
                {"name": "benixos:tier", "value": info.tier or "unlisted"},
                {"name": "benixos:scopes", "value": ",".join(sorted(info.scopes))},
                {"name": "benixos:source", "value": info.source or "unknown"},
            ],
        }
        if info.checksum:
            comp["hashes"] = [{"alg": "SHA-256", "content": info.checksum}]
            comp["properties"].append({"name": "benixos:cargo-lock-checksum", "value": info.checksum})
        if info.native_reasons:
            comp["properties"].append({"name": "benixos:native", "value": "; ".join(info.native_reasons)})
        if info.first_party:
            comp["properties"].append({"name": "benixos:first-party", "value": "published"})
        components.append(comp)
    refs = {c["bom-ref"] for c in components}
    deps = []
    for src in sorted(result.edges):
        s = src if not src.startswith("path:") else "path:" + src[5:].rsplit("@", 1)[0]
        targets = sorted(
            {(t if not t.startswith("path:") else "path:" + t[5:].rsplit("@", 1)[0]) for t in result.edges[src]} & refs
        )
        if s in refs:
            deps.append({"ref": s, "dependsOn": targets})
    body = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": TOOL_VERSION}]},
            "component": {"type": "application", "bom-ref": f"benixos:{subject}", "name": subject},
            "properties": [
                {"name": "benixos:root", "value": root.id},
                {"name": "benixos:repo", "value": root.repo},
                {"name": "benixos:targets", "value": ",".join(root.targets)},
            ],
        },
        "components": components,
        "dependencies": deps,
    }
    sde = os.environ.get("SOURCE_DATE_EPOCH")
    if sde and sde.isdigit():
        body["metadata"]["timestamp"] = _dt.datetime.fromtimestamp(int(sde), _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    body = {"bomFormat": body.pop("bomFormat"), "specVersion": body.pop("specVersion"),
            "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'deps-check:' + digest)}", **body}
    return body


# --------------------------------------------------------------------------- CLI helpers


def _today(arg: str | None) -> _dt.date:
    if arg:
        return _dt.date.fromisoformat(arg)
    env = os.environ.get("DEPS_CHECK_TODAY")
    if env:
        return _dt.date.fromisoformat(env)
    return _dt.datetime.now(_dt.timezone.utc).date()


def _resolve_targets(policy: Policy, args) -> list[tuple[Root, Path]]:
    """Which (root, checkout) pairs to analyse. An overlay root is always checked in the repository that carries its
    deps/ directory, never from --src-root or a different --repo: a repository's own policy applies to that repository."""
    if getattr(args, "all", False):
        base = Path(os.path.expanduser(args.src_root))
        return [(r, r.overlay_repo if r.overlay_repo is not None else base / r.repo) for r in policy.roots.values()]
    if not args.repo:
        raise PolicyError("give --repo PATH (with --root ID) or --all")
    repo = Path(args.repo).resolve()
    if args.root:
        if args.root not in policy.roots:
            raise PolicyError(f"unknown root {args.root!r}; known: {sorted(policy.roots)}")
        r = policy.roots[args.root]
        if r.overlay_repo is not None and r.overlay_repo.resolve() != repo:
            raise PolicyError(
                f"root {r.id!r} comes from the overlay in {r.overlay_repo}; it cannot be checked against {repo}"
            )
        return [(r, repo)]
    # Infer from the overlay that lives in this repository, then the git remote, then the directory name.
    mine = [r for r in policy.roots.values() if r.overlay_repo is not None and r.overlay_repo.resolve() == repo]
    if mine:
        return [(r, repo) for r in mine]
    remote = ""
    try:
        remote = subprocess.run(
            ["git", "-C", str(repo), "remote", "get-url", "origin"], capture_output=True, text=True, check=False
        ).stdout.strip()
    except OSError:
        pass
    for r in policy.roots.values():
        if r.overlay_repo is None and remote.rstrip("/").removesuffix(".git").endswith(r.repo):
            return [(r, repo)]
    for r in policy.roots.values():
        if r.overlay_repo is None and repo.name == r.repo.rsplit("/", 1)[-1]:
            return [(r, repo)]
    raise PolicyError(f"cannot infer the root for {repo}; pass --root (known: {sorted(policy.roots)})")


def _vendor(args) -> Path | None:
    return Path(args.vendor_dir).resolve() if getattr(args, "vendor_dir", None) else None


def cmd_check(policy: Policy, args) -> int:
    today = _today(args.today)
    all_findings: list[Finding] = []
    report = []
    for root, repo in _resolve_targets(policy, args):
        if not repo.is_dir():
            f = Finding("repo-missing", root.id, f"{repo} does not exist")
            all_findings.append(f)
            report.append({"root": root.id, "repo": str(repo), "findings": [f.as_dict()]})
            if not args.json:
                print(f"== root {root.id} ({repo})")
                print(f"   {'VIOLATION' if args.mode == 'strict' else 'advisory'} [{f.code}] {f.message}")
            continue
        res = analyse_root(policy, root, repo, today=today, vendor_dir=_vendor(args), scan_native_sources=args.scan_native_sources)
        all_findings.extend(res.findings)
        report.append(
            {
                "root": root.id,
                "repo": str(repo),
                "third_party_crates": sum(1 for c in res.crates.values() if not c.first_party),
                "first_party_crates": sum(1 for c in res.crates.values() if c.first_party),
                "artifacts": {a: {"per_target": c, "max": max(c.values(), default=0)} for a, c in res.artifact_counts.items()},
                "findings": [f.as_dict() for f in res.findings],
            }
        )
        if not args.json:
            print(f"== root {root.id} ({repo})")
            print(f"   third-party crates (all scopes, counted targets): {sum(1 for c in res.crates.values() if not c.first_party)}")
            n_fp = sum(1 for c in res.crates.values() if c.first_party)
            if n_fp:
                print(f"   first-party published crates (not counted): {n_fp}")
            for a, c in res.artifact_counts.items():
                ceiling = next(x.ceiling for x in policy.artifacts if x.id == a)
                print(f"   artifact {a}: max {max(c.values(), default=0)} / ceiling {ceiling}  {c}")
            for f in res.findings:
                print(f"   {'VIOLATION' if args.mode == 'strict' else 'advisory'} [{f.code}] {f.message}")
    if args.json:
        print(json.dumps({"mode": args.mode, "today": today.isoformat(), "roots": report}, indent=2, sort_keys=True))
    else:
        print(f"{len(all_findings)} finding(s); mode {args.mode}")
    if all_findings and args.mode == "strict":
        return EXIT_VIOLATIONS
    return EXIT_OK


def cmd_census(policy: Policy, args) -> int:
    today = _today(args.today)
    out = []
    for root, repo in _resolve_targets(policy, args):
        res = analyse_root(policy, root, repo, today=today, vendor_dir=_vendor(args), scan_native_sources=True)
        third = [c for c in res.crates.values() if not c.first_party]
        by_scope = {s: sum(1 for c in third if s in c.scopes) for s in SCOPES}
        dups = {}
        for c in third:
            dups.setdefault(c.name, set()).add(c.version)
        entry = {
            "root": root.id,
            "repo": str(repo),
            "third_party_crates_all_scopes": len(third),
            "first_party_published_crates": sorted(f"{c.name}@{c.version}" for c in res.crates.values() if c.first_party),
            "by_scope": by_scope,
            "artifacts": {a: {"per_target": c, "max": max(c.values(), default=0)} for a, c in res.artifact_counts.items()},
            "duplicates": {n: sorted(v) for n, v in sorted(dups.items()) if len(v) > 1},
            "native": {f"{c.name}@{c.version}": c.native_reasons for c in sorted(res.crates.values(), key=lambda c: (c.name, c.version)) if c.native_reasons},
            "build_scripts": sorted(f"{c.name}@{c.version}" for c in res.crates.values() if c.has_build_script),
            "proc_macros": sorted(f"{c.name}@{c.version}" for c in res.crates.values() if c.proc_macro),
            "first_party_paths": sorted(res.paths.values()),
        }
        if args.emit_foundation:
            entry["foundation_seed"] = [
                {
                    "name": c.name,
                    "version": c.version,
                    "checksum": c.checksum,
                    "scopes": sorted(c.scopes),
                    "build_script": bool(c.has_build_script),
                    "privileged_features": sorted(set().union(*c.priv_features.values())) if c.priv_features else None,
                    "artifacts": sorted(c.artifacts),
                    "direct": c.direct,
                }
                for c in sorted(third, key=lambda c: (c.name, c.version))
            ]
        out.append(entry)
    if args.json:
        print(json.dumps(out, indent=2, sort_keys=True))
    else:
        for e in out:
            print(f"== {e['root']}: {e['third_party_crates_all_scopes']} third-party crates, all scopes; by scope {e['by_scope']}")
            for a, c in e["artifacts"].items():
                print(f"   {a}: {c['per_target']}")
            print(f"   duplicates: {e['duplicates']}")
            print(f"   native: {e['native']}")
            print(f"   build scripts: {len(e['build_scripts'])}; proc-macros: {len(e['proc_macros'])}")
    return EXIT_OK


def cmd_generate_deny(policy: Policy, args) -> int:
    out = Path(args.output)
    if policy.overlays and out.resolve() == DEFAULT_DENY_PATH.resolve():
        # The committed deny/deny.toml is public: it is generated from the public registry alone, never with an overlay.
        raise PolicyError(
            "generate-deny with --overlay must write elsewhere (--output PATH): deny/deny.toml is public and would "
            "otherwise carry a private repository's first-party names"
        )
    text = render_deny(policy)
    if args.check:
        current = out.read_text(encoding="utf-8") if out.is_file() else ""
        if current != text:
            sys.stdout.writelines(
                difflib.unified_diff(current.splitlines(True), text.splitlines(True), str(out), "generated")
            )
            print(f"\n{out} has drifted from policy/; run generate-deny and commit", file=sys.stderr)
            return EXIT_VIOLATIONS
        print(f"{out} is up to date")
        return EXIT_OK
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(f"wrote {out}")
    return EXIT_OK


def cmd_bom(policy: Policy, args) -> int:
    today = _today(args.today)
    targets = _resolve_targets(policy, args)
    if len(targets) != 1:
        raise PolicyError("bom takes exactly one root")
    root, repo = targets[0]
    res = analyse_root(policy, root, repo, today=today, vendor_dir=_vendor(args))
    bom = render_bom(res, args.artifact)
    text = json.dumps(bom, indent=2, sort_keys=False) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    blocking = [f for f in res.findings if f.code in ("cargo-tree-failed", "lock-missing")]
    return EXIT_VIOLATIONS if blocking else EXIT_OK


# --------------------------------------------------------------------------- check-first-party (the only network use)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # an API answer that redirects is not an answer
        return None


def _api_base(value: str) -> str:
    """https only, except a loopback address (so the command can be tested against a local server)."""
    u = urllib.parse.urlsplit(value)
    loopback = u.hostname in ("127.0.0.1", "localhost", "::1")
    if u.scheme != "https" and not (u.scheme == "http" and loopback):
        raise PolicyError(f"--api-base {value[:80]!r} must be an https URL (http only for a loopback address)")
    if not u.hostname or u.username or u.password or u.query or u.fragment:
        raise PolicyError(f"--api-base {value[:80]!r} must be a plain URL with a host and no credentials, query or fragment")
    return value.rstrip("/")


def _owner_list_request(base: str, name: str, endpoint: str, key: str, timeout: float, retries: int, delay: float) -> list[dict]:
    """GET <base>/crates/<name>/<endpoint> and return the ``key`` list of its answer. Raises RuntimeError with the reason."""
    url = f"{base}/crates/{urllib.parse.quote(name, safe='')}/{endpoint}"
    opener = urllib.request.build_opener(_NoRedirect)
    last = "no attempt"
    for attempt in range(retries + 1):
        if attempt:
            time.sleep(delay)
        req = urllib.request.Request(url, headers={"User-Agent": FIRST_PARTY_USER_AGENT, "Accept": "application/json"})
        try:
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read(1_000_001)
        except urllib.error.HTTPError as exc:
            exc.close()
            if exc.code == 404:
                raise RuntimeError("not published on crates.io (HTTP 404)") from None
            last = f"HTTP {exc.code}"
            if exc.code == 429 or exc.code >= 500:
                continue  # a busy or failing registry is retried, then fails closed
            raise RuntimeError(last) from None
        except http.client.HTTPException as exc:
            # Not an HTTP answer at all (BadStatusLine, IncompleteRead, ...): urllib lets these through unwrapped.
            last = f"malformed HTTP answer ({type(exc).__name__})"
            continue
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last = f"unreachable ({type(exc).__name__})"
            continue
        if len(body) > 1_000_000:
            raise RuntimeError("answer larger than 1 MB")
        try:
            doc = json.loads(body)
        except (ValueError, RecursionError):
            raise RuntimeError("answer is not JSON") from None
        owners = doc.get(key) if isinstance(doc, dict) else None
        if not isinstance(owners, list) or not all(isinstance(t, dict) for t in owners):
            raise RuntimeError(f"answer has no {key!r} list")
        return owners
    raise RuntimeError(last)


def _owner_teams(base: str, name: str, timeout: float, retries: int, delay: float) -> list[dict]:
    """The crate's owner teams: GET <base>/crates/<name>/owner_team, its ``teams`` list."""
    return _owner_list_request(base, name, "owner_team", "teams", timeout, retries, delay)


def _owner_users(base: str, name: str, timeout: float, retries: int, delay: float) -> list[dict]:
    """The crate's owner users: GET <base>/crates/<name>/owner_user, its ``users`` list."""
    return _owner_list_request(base, name, "owner_user", "users", timeout, retries, delay)


def _owner_problems(owners: list[dict], kind: str, allowed: tuple[str, ...]) -> tuple[list[str], list[str]]:
    """Split an owner list into (logins seen, problems). Anything not exactly an allowlisted login of ``kind`` is a problem."""
    seen: list[str] = []
    problems: list[str] = []
    for o in owners:
        login = o.get("login")
        shown = login if isinstance(login, str) else "<no login>"
        seen.append(shown)
        if o.get("kind") != kind:
            problems.append(f"{shown!r} has kind {str(o.get('kind'))[:20]!r}, expected {kind!r}")
        elif not isinstance(login, str) or login not in allowed:
            problems.append(f"{shown!r} is not an allowed owner {kind}")
    return seen, problems


def cmd_check_first_party(policy: Policy, args) -> int:
    """Confirm on crates.io that every listed crate exists and has exactly the allowed owners. Any failure is exit 1.

    Each crate costs two requests (owner_team, then owner_user), at least ``--delay`` seconds apart. The crate needs its
    own owner team, and every owner it has, team or user, must be on the allowlist in first_party.toml.

    The checker is offline everywhere else. This is the one command that needs the network, and it is explicit: it
    only runs with --online, so the owner check cannot be mistaken for something the offline gate already proved."""
    if not args.online:
        raise PolicyError(
            "check-first-party asks crates.io who owns each listed crate; pass --online. Every other command is offline"
        )
    base = _api_base(args.api_base)
    if not (math.isfinite(args.timeout) and math.isfinite(args.delay) and args.timeout > 0 and args.retries >= 0 and args.delay >= 0):
        raise PolicyError("--timeout must be positive, --retries and --delay must not be negative, and neither may be inf or nan")
    crates = sorted(policy.first_party_crates.values(), key=lambda c: c.name)
    if not crates:
        raise PolicyError(f"{FIRST_PARTY_FILE} lists no crates; nothing to verify")
    allow = policy.first_party_owners
    if allow is None:  # unreachable while the file is required to carry the keys, but never run without the allowlist
        raise PolicyError(f"{FIRST_PARTY_FILE} carries no owner allowlist")
    failed = 0
    first_request = True
    for c in crates:
        # Pace every request, the first of the run excepted: crates.io asks for at most one a second.
        if not first_request:
            time.sleep(args.delay)
        first_request = False
        try:
            teams = _owner_teams(base, c.name, args.timeout, args.retries, args.delay)
            time.sleep(args.delay)
            users = _owner_users(base, c.name, args.timeout, args.retries, args.delay)
        except RuntimeError as exc:
            print(f"FAIL {c.name}: {exc}")
            failed += 1
            continue
        team_logins, problems = _owner_problems(teams, "team", allow.teams)
        user_logins, user_problems = _owner_problems(users, "user", allow.users)
        problems += user_problems
        if not any(t.get("login") == c.owner_team and t.get("kind") == "team" for t in teams):
            problems.insert(0, f"not owned by {c.owner_team}")
        if problems:
            print(f"FAIL {c.name}: {'; '.join(problems)} (teams: {', '.join(sorted(team_logins)) or 'none'}; users: {', '.join(sorted(user_logins)) or 'none'})")
            failed += 1
        else:
            print(f"ok   {c.name}: owned by {c.owner_team}; every owner is on the allowlist (users: {', '.join(sorted(user_logins)) or 'none'})")
    print(f"{len(crates)} crate(s) checked, {failed} failed")
    return EXIT_VIOLATIONS if failed else EXIT_OK


def _git(top: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(top), *args], capture_output=True, text=True)


def _old_budgets(text: str, where: str) -> dict[str, dict]:
    """Parse the base ref's budgets.toml. Anything malformed is a policy error: the ratchet never guesses."""
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError(f"{where}: unparseable ({exc}); cannot ratchet (fail closed)") from None
    arts = doc.get("artifact", [])
    if not isinstance(arts, list):
        raise PolicyError(f"{where}: [[artifact]] must be an array of tables")
    old: dict[str, dict] = {}
    for i, a in enumerate(arts):
        w = f"{where} artifact[{i}]"
        if not isinstance(a, dict):
            raise PolicyError(f"{w}: not a table")
        aid = _req(a, "id", str, w)
        if aid in old:
            raise PolicyError(f"{w}: duplicate artifact id {aid!r}")
        old[aid] = {
            "ceiling": _req(a, "ceiling", int, w),
            "privileged": _bool(a, "privileged", w),
            "root": _req(a, "root", str, w),
            "package": _req(a, "package", str, w),
        }
    return old


def _ratchet_budgets(budgets_file: Path, artifacts: list[Artifact], base: str, label: str) -> int:
    """Compare one budgets.toml against ``base`` in the git work tree that holds it. Returns the number of problems."""
    budgets = budgets_file.resolve()
    proc = _git(budgets.parent, "rev-parse", "--show-toplevel")
    if proc.returncode != 0:
        raise PolicyError(f"{budgets} is not inside a git work tree; cannot ratchet (fail closed)")
    top = Path(proc.stdout.strip()).resolve()
    rel = budgets.relative_to(top).as_posix()
    if not base.strip() or base.startswith("-"):
        raise PolicyError(f"--base {base!r} is not a git ref; cannot ratchet (fail closed)")
    proc = _git(top, "rev-parse", "--verify", "--quiet", "--end-of-options", f"{base}^{{commit}}")
    if proc.returncode != 0 or not proc.stdout.strip():
        raise PolicyError(f"--base {base!r} does not resolve to a commit in {top}; cannot ratchet (fail closed)")
    sha = proc.stdout.strip()
    # Only a budgets.toml that is genuinely absent at a valid commit passes without a comparison.
    proc = _git(top, "ls-tree", "-z", "--name-only", sha, "--", rel)
    if proc.returncode != 0:
        raise PolicyError(f"git ls-tree {sha} -- {rel} failed: {proc.stderr.strip()}; cannot ratchet (fail closed)")
    if not proc.stdout.strip("\0"):
        print(f"ratchet{label} vs {base} ({sha[:12]}): {rel} does not exist there; nothing to ratchet against")
        return 0
    proc = _git(top, "show", f"{sha}:{rel}")
    if proc.returncode != 0:
        raise PolicyError(f"git show {sha}:{rel} failed: {proc.stderr.strip()}; cannot ratchet (fail closed)")
    old = _old_budgets(proc.stdout, f"{rel}@{sha[:12]}")

    problems: list[str] = []
    new_ids = {a.id for a in artifacts}
    for oid in sorted(set(old) - new_ids):
        problems.append(f"{oid} was removed or renamed; an artifact id may never leave budgets.toml (DEP-8)")
    for a in artifacts:
        o = old.get(a.id)
        if o is None:
            if not a.ruled_by:
                problems.append(f"{a.id} is new against {base} and carries no ruled_by; a new budget needs an explicit ruling (DEP-8)")
            continue
        if a.ceiling > o["ceiling"]:
            problems.append(f"{a.id} ceiling raised {o['ceiling']} -> {a.ceiling} (DEP-8: only ever lowered)")
        if o["privileged"] and not a.privileged:
            problems.append(f"{a.id} privileged changed true -> false; privilege is never dropped by a budget edit (DEP-7, DEP-8)")
        if (a.root, a.package) != (o["root"], o["package"]):
            problems.append(
                f"{a.id} now measures {a.root}/{a.package} instead of {o['root']}/{o['package']}; that is a rename (DEP-8)"
            )
    for prob in problems:
        print(f"ratchet{label}: {prob}")
    print(f"ratchet{label} vs {base} ({sha[:12]}): {'FAIL' if problems else 'ok'}")
    return len(problems)


def cmd_ratchet(policy: Policy, args) -> int:
    """DEP-8: budgets only ratchet down against ``--base``. Fails closed on anything it cannot prove.

    The public budgets.toml is compared in the public repository; each overlay's budgets.toml is compared in the private
    repository that holds it (``--base`` is resolved there), so a private repo cannot raise its own ceiling either."""
    base = args.base or ""
    overlay_roots = {rid for ov in policy.overlays for rid in ov.roots}
    problems = _ratchet_budgets(
        policy.policy_dir / "budgets.toml", [a for a in policy.artifacts if a.root not in overlay_roots], base, ""
    )
    for ov in policy.overlays:
        mine = [a for a in policy.artifacts if a.root in set(ov.roots)]
        problems += _ratchet_budgets(ov.dir / "budgets.toml", mine, base, f" (overlay {ov.repo.name}/{OVERLAY_DIRNAME})")
    return EXIT_VIOLATIONS if problems else EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="deps_check.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--policy-dir", default=str(DEFAULT_POLICY_DIR), help="directory holding the policy TOML files")
    sub = p.add_subparsers(dest="cmd", required=True)

    def overlay_arg(sp):
        sp.add_argument(
            "--overlay",
            action="append",
            default=[],
            metavar="REPO/deps",
            help="a private repository's own roots, budgets and optional skip.toml (<repo>/deps holding roots.toml and "
            "budgets.toml); repeatable. It adds roots for that repository only and never edits the public registry",
        )

    def repo_args(sp, allow_all=True):
        sp.add_argument("--repo", help="path to a checkout of a root repository")
        sp.add_argument("--root", help="root id from roots.toml (inferred from the origin remote if omitted)")
        if allow_all:
            sp.add_argument("--all", action="store_true", help="every root in roots.toml under --src-root")
            sp.add_argument("--src-root", default="~/src/github.com", help="parent of <org>/<repo> checkouts for --all")
        sp.add_argument("--vendor-dir", help="resolve crates.io from this vendored mirror (cargo vendor layout)")
        sp.add_argument("--today", help="override today's date (YYYY-MM-DD) for expiry checks")
        overlay_arg(sp)

    c = sub.add_parser("check", help="enforce the policy")
    repo_args(c)
    c.add_argument("--mode", choices=("advisory", "strict"), default="advisory")
    c.add_argument("--json", action="store_true")
    c.add_argument("--scan-native-sources", action="store_true", help="also flag crates shipping C/asm/prebuilt files")

    ce = sub.add_parser("census", help="measure closures")
    repo_args(ce)
    ce.add_argument("--json", action="store_true")
    ce.add_argument("--emit-foundation", action="store_true", help="include a per-crate seed for the Foundation list")

    g = sub.add_parser("generate-deny", help="write deny/deny.toml")
    g.add_argument("--output", default=str(DEFAULT_DENY_PATH))
    g.add_argument("--check", action="store_true", help="fail if the file differs from what the policy generates")
    overlay_arg(g)

    b = sub.add_parser("bom", help="CycloneDX 1.5 JSON BOM")
    repo_args(b, allow_all=False)
    b.add_argument("--artifact", help="artifact id from budgets.toml (default: whole root)")
    b.add_argument("--output", "-o")

    fp = sub.add_parser(
        "check-first-party",
        help="verify on crates.io that every crate in first_party.toml exists and is owned by github:slash-builder:crates "
        "(needs --online; the only command that uses the network)",
    )
    fp.add_argument("--online", action="store_true", help="required: acknowledge that this command contacts crates.io")
    fp.add_argument("--api-base", default=CRATES_IO_API, help="crates.io API root (https; http only on loopback, for tests)")
    fp.add_argument("--timeout", type=float, default=20.0, help="seconds per request")
    fp.add_argument("--retries", type=int, default=2, help="retries after a timeout, HTTP 429 or a 5xx answer")
    fp.add_argument("--delay", type=float, default=1.1, help="seconds between requests (crates.io asks for at most one per second)")

    r = sub.add_parser(
        "ratchet",
        help="fail if, against a git ref, a ceiling rose, an artifact id was removed or added without ruled_by, "
        "or privileged went true -> false (an unresolvable ref fails closed)",
    )
    r.add_argument("--base", default="origin/main")
    overlay_arg(r)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        policy = load_policy(Path(args.policy_dir), [Path(o) for o in (getattr(args, "overlay", None) or [])])
        return {
            "check": cmd_check,
            "census": cmd_census,
            "generate-deny": cmd_generate_deny,
            "bom": cmd_bom,
            "ratchet": cmd_ratchet,
            "check-first-party": cmd_check_first_party,
        }[args.cmd](policy, args)
    except PolicyError as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        # Last line of defence: an unreadable or malformed input is a clean refusal, never a traceback.
        print(f"error: {type(exc).__name__}: {exc}; refusing (fail closed)", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
