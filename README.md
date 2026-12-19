# deps-policy

Allowlists, generated `cargo-deny` configuration and a checker for the third-party crates that ship in the BenixOS line.

## Status

**v0, advisory.** The lists are seeded from a real measurement (below) and the checker enforces them. In the 0.2 line the
check runs in `--mode advisory`, which reports findings and exits 0. From 0.3 it runs in `--mode strict` on the tagging
host, where any finding blocks the tag. CI here is a mirror of that gate.

Nothing in `policy/foundation.toml` has been audited yet. Every entry is the measured baseline (`reason = "baseline v0 (...)"`).
Admission review and the audit of the `benix` root and `venue-node` closures come later (0.3 row 22).

## Layout

| Path | Purpose |
|---|---|
| `policy/roots.toml` | Every root (workspace plus committed `Cargo.lock`), its counted targets, and its first-party (T0) path members |
| `policy/budgets.toml` | Per-binary and per-role crate-count ceilings. Ratchet only, so a ceiling can only go down |
| `policy/foundation.toml` | T1 Foundation list. Each entry is keyed by name, exact version and `Cargo.lock` checksum, with its scopes, whether it has a build script, and the features it may enable in privileged artifacts |
| `policy/exceptions.toml` | T2 per-artifact exceptions and `[patch]` exceptions. Each needs a reason, who ruled it, and an expiry date |
| `policy/native.toml` | T3 native-code detection rules, rulings (`allow`) and bans (`deny`) |
| `policy/skip.toml` | Dated skip list for transitive semver duplicates, per shipping lock |
| `deny/deny.toml` | Generated `cargo-deny` 0.20.2 configuration (`[graph]`, `[bans]`, `[bans.build]`, `[sources]`). Do not edit it by hand |
| `checker/deps_check.py` | The checker. Python 3.11+ standard library only (`tomllib`); needs nothing but `cargo` |
| `checker/test_gate_proof.py` | Gate-proof suite. Uses synthetic, hermetic fixture repos and runs fully offline |

## The rules the checker enforces

| Rule | What `check` does |
|---|---|
| DEP-1 default deny | Every third-party crate in every scope (runtime, build script, proc-macro, dev) must be in `foundation.toml` or `exceptions.toml`. A match needs **name, exact version and the `Cargo.lock` checksum** to agree. The `.crate` tarball in the offline cache, or the vendored `.cargo-checksum.json`, is also verified against that checksum. In a privileged artifact, the features a crate enables must be a subset of its `allowed_features`. A path crate must be on the root's `first_party` list **and** covered by CODEOWNERS (every file in the member, matched with GitHub semantics: `*` never crosses `/`, only `**` does, so `/crates/*` does not cover `crates/benix/src/lib.rs`); otherwise it counts as vendored third-party code. A symlinked `.cargo` directory, `Cargo.toml`, `Cargo.lock` or `.cargo/config(.toml)` anywhere in the repository is its own finding, since the scan never reads through a symlink |
| DEP-2 tiers | T0 is first-party path members. T1 is the Foundation list. T2 is an exception, scoped to its listed artifacts and refused after it expires. T3 is native code, caught by any of: a `-sys`/`_sys` name, a `links` key, a non-optional build-dependency on `cc`, `cmake`, `bindgen`, `pkg-config`, `vcpkg`, `cxx-build` or `nasm-rs` (this rule catches `blake3`), or, with `--scan-native-sources`, shipped C, assembly or prebuilt objects. A T3 crate also needs a `native.toml` ruling, and anything in `[[deny]]` always fails |
| DEP-4 versions | Semver-incompatible duplicates in one lock must be on the dated skip list. A direct dependency can never be skipped. Two versions in the same semver range (patch skew) always fail. Expired skip entries fail |
| DEP-5 sources | Only crates.io and path sources are allowed. Every `Cargo.lock` and `Cargo.toml` in the repository is scanned for `git` and for non-crates.io registries |
| DEP-1/5 overrides | A `[patch]` or `[replace]` table in any `Cargo.toml` fails unless `exceptions.toml` has a matching unexpired `[[patch]]` entry. A `.cargo/config.toml` (or `.cargo/config`) anywhere in the repository fails if it has `[source]` (source replacement), `[registries]`, `[registry]`, `[patch]` or `paths` |
| DEP-6 build-time code | Build-script and proc-macro crates must be listed in the `build` or `proc-macro` scope. A crate that has a build script needs `build_script = true` |
| DEP-8 budgets | Each artifact is measured with `cargo tree -p <package> [--no-default-features] [-F ...] -e normal,build --locked --offline --target <t>` for every counted target, and the largest result must be at or under `ceiling`. `ceiling > baseline` is refused as a policy error. `ratchet --base <ref>` verifies the ref resolves to a commit (an unresolvable ref fails closed; only a `budgets.toml` absent at a valid commit passes) and refuses a raised ceiling, a removed or renamed artifact id, an artifact repointed at another root or package, a `privileged` flag dropped from true to false, and a new artifact id without a `ruled_by` ruling. `privileged`, `baseline` and `ceiling` are never type-coerced |
| DEP-9 | A root whose `Cargo.lock` is missing, or whose graph does not resolve `--locked --offline`, fails closed |

Hermeticity: closures come from `cargo tree --locked --offline --no-dedupe` and never from `cargo metadata`. Cargo runs from an empty
temporary directory, so the checked repository's own `.cargo/config.toml`, `rust-toolchain.toml` or build wrappers are never loaded.
They are scanned as files instead. `--vendor-dir` resolves crates.io from a vendored mirror (DEP-9).

## Usage

```sh
python3 checker/deps_check.py census --repo ../benixos --root benixos            # measure
python3 checker/deps_check.py check  --repo ../benixos --mode advisory           # 0.2
python3 checker/deps_check.py check  --all --src-root ~/src/github.com --mode strict --scan-native-sources   # 0.3, on the tagging host
python3 checker/deps_check.py generate-deny            # rewrite deny/deny.toml from policy/
python3 checker/deps_check.py generate-deny --check    # CI: fail on drift
python3 checker/deps_check.py bom --repo ../benixos --root benixos --artifact venue-node -o venue-node.cdx.json
python3 checker/deps_check.py ratchet --base origin/main
python3 -m unittest discover -s checker -p 'test_*.py' -v
```

`check --json` and `census --json` print machine-readable output, and `census --emit-foundation` emits a per-crate seed.
`--root` is inferred from the `origin` remote if you leave it out. Exit codes: 0 means clean (or advisory mode), 1 means
violations in strict mode (or drift, or a raised ceiling), 2 means a policy file or the invocation is malformed. A
malformed file always fails closed: an unknown key, a missing reason or expiry, a bad checksum, or a ceiling above its
baseline all count.

The BOM is CycloneDX 1.5 JSON. Each component carries a `pkg:cargo` purl and a SHA-256 hash taken from the `Cargo.lock`
checksum. Its properties are `benixos:tier` (T0/T1/T2/T3), `benixos:scopes`, `benixos:source`, and `benixos:native`
where detected. The full dependency graph is included. Output is deterministic: the serial number is derived from the
content, and a timestamp is added only when `SOURCE_DATE_EPOCH` is set.

To use the generated `cargo-deny` configuration in a line repository, run
`cargo deny --offline --locked --config <deps-policy>/deny/deny.toml check bans sources`.
cargo-deny cannot express checksums, per-artifact exceptions, scopes or budgets, so those stay with the checker.

## Re-baseline update, 2026-12-18

Measured offline (`--locked`) on `benixos/benixos` at `3e81c1f` (post `#61` Gate B4 `benix-lock`, `#62` `bollard → ureq`, `#67`, `#68`, `#69` `sha2 0.11` unification) and `slash-builder/identity-kit` at `ae29589` (post `#28` additive feature split). DJ approved re-baselining `benix` (`29 → 38` for Gate B4 `ed25519-dalek 3`, after `#69` removed 5 duplicate `sha2` crates), ratcheting `venue-node` (`107 → 50`), and adding guarded feature budgets for `identity-kit-authz` (`7`) and `identity-kit-cap` (`27`).

| Artifact | x86_64 Linux | aarch64 Linux | aarch64 macOS | x86_64 macOS | Ceiling | Delta vs 12-17 |
|---|---|---|---|---|---|---|
| `benix` | 38 | 36 | 36 | 38 | **38** | +9 (Gate B4 `ed25519-dalek 3`, minus 5 dupes in `#69`) |
| `venue-ctl` | 45 | 44 | 44 | 45 | **45** | 0 |
| `venue-keepalive` | 45 | 44 | 44 | 45 | **45** | 0 |
| `venue-node` (privileged) | 50 | 50 | 50 | 50 | **50** | **-57** (`#62` `bollard → ureq`, `#69` `sha2 0.11`) |
| `identity-kit` (default) | 145 | 144 | 145 | 146 | **146** | 0 (0.2 backwards-compat until 0.3.0) |
| `identity-kit-authz` | 7 | 7 | 7 | 7 | **7** | new (`--no-default-features -F authz`) |
| `identity-kit-cap` | 27 | 26 | 26 | 27 | **27** | new (`--no-default-features -F cap`) |

`benixos` workspace total dropped from **134 → 87** third-party crates; `base64` and `sha2`-family duplicates are gone (only `syn` `2`/`3` remains as a proc-macro duplicate). `benix-lock` is registered in `roots.toml` (`first_party`), `cpufeatures@0.3.2` and `zeroize@1.9.2` are added to `foundation.toml`, and `venue-node`'s `sha2 0.11` `allowed_features` are recorded. Root workspace `benixos` has **0** findings; only the 13 known `hearth/` findings (0.2 row 25) remain.

## Baseline measurement, 2026-12-17

Measured read-only with `cargo 1.100.1` on `benixos/benixos` at `6bdc36d` (`origin/main`) and on
`slash-builder/identity-kit` at `351ecd2` (`origin/main`, before the 0.2 row 26 feature split). Third-party means
any non-path package; one crate at two versions counts twice. Targets are the counted host profiles: Linux
x86_64 and aarch64, macOS aarch64 and x86_64.

### Per artifact (release closure: normal and build edges, proc-macros included, no dev-dependencies)

| Artifact | x86_64 Linux | aarch64 Linux | aarch64 macOS | x86_64 macOS | Ceiling | Plan v2 figure |
|---|---|---|---|---|---|---|
| `benix` | 29 | 29 | 29 | 29 | **29** | 11 (the 0.2 skeleton; `benix serve`, `toml` and `sha2` came later) |
| `venue-ctl` | 45 | 44 | 44 | 45 | **45** | 43 |
| `venue-keepalive` | 45 | 44 | 44 | 45 | **45** | 43 |
| `venue-node` (privileged) | 107 | 107 | 107 | 107 | **107** | 106 (`bollard` 0.21.1 is still in it) |
| `slashbuilder-identity-kit` (whole crate, default features) | 145 | 144 | 145 | 146 | **146** | 127 to 139 |

Release command for `venue-node`: `cargo build --release --locked -p venue-node` (default features, from
`docker/venue-node.Dockerfile`). Per-target figures differ by at most 2, in line with the 2026-12-16 clarification.

### Per root (workspace coverage: every member, every scope, the four targets)

| Root | Third-party crates | runtime | build | proc-macro | dev | Build scripts | Semver duplicates |
|---|---|---|---|---|---|---|---|
| `benixos` | 134 | 109 | 8 | 11 | 45 | 18 | `base64` 0.22/0.23, `syn` 2/3 |
| `identity-kit` | 195 | 137 | 16 | 12 | 109 | 21 | 11 names: `base64` (3 versions), `block-buffer`, `cpufeatures`, `crypto-common`, `digest`, `getrandom`, `http`, `sha2`, `syn`, `thiserror`, `thiserror-impl` |

A crate used in more than one scope is counted in each scope column. The Foundation list v0 is the union of both
roots: **231 crate versions**. Of those, 26 have build scripts and 108 carry `allowed_features`, because they sit in the
privileged `venue-node` closure.

Native code found: `ring` 0.17.14 (`links`, a `cc` build-dependency and 152 C/asm files; this is the ruled TLS backend),
`linux-raw-sys` 0.12.1 and `core-foundation-sys` 0.8.7 (caught by the `-sys` name rule), and `cc` 1.11.2 (caught only
by the source scan). The last three have **seeded, unruled** entries in `native.toml` for security-engineer to confirm
under 0.2 row 28. `blake3` is in neither root today. Nothing on the deny list (`zstd-sys`, sqlite, oniguruma, libdbus)
is present.

### What `check --mode strict` reports against that baseline

- **`benixos` (13 findings), all in `hearth/`**. This is the nested workspace that 0.2 row 25 folds into the root:
  - 4 `source-git`: `fabric-kit` and `hearth-provider` come from git, reported in both `hearth/Cargo.toml` and
    `hearth/Cargo.lock`.
  - 2 `source-registry`: `message-kit` 0.1.16 comes from a private registry, reported in the same two files.
  - 6 `path-outside-repo`: `path` dependencies in `hearth/crates/hearth-host` point outside the repository, at sibling
    checkouts of `casement` and `interfacekit`.
  - 1 `cargo-config`: `hearth/.cargo/config.toml` declares `[registries]`.

  The root workspace itself is clean. `hearth/` is not measured as a root because it does not resolve offline. Its
  in-repo crates are listed as first-party in `roots.toml`.
- **`identity-kit` (2 findings).** Two direct dependencies also sit in the lock at a second version, which DEP-4 does
  not allow:
  - `sha2` is direct at 0.10.9, and 0.11.3 arrives through `ed25519-dalek` 3.
  - `thiserror` is direct at 2.0.21, and 1.0.69 arrives through `oauth2` 4.

  Both should go with the 0.2 row 26 split and the 0.3.0 release (row 20).

The generated `deny/deny.toml` was run through `cargo-deny 0.20.2 check bans sources` against both checkouts, and it
agreed with the checker:

| Root | `bans` | `sources` | Details |
|---|---|---|---|
| `benixos` | ok | ok | cargo-deny sees only the root workspace, not `hearth/` |
| `identity-kit` | FAILED | ok | Only the `sha2` and `thiserror` duplicates |

## Choices made while seeding that need a ruling

- **Skip-list dates** in `policy/skip.toml` are review dates the seeding pass proposed (2027-03-31, and 2027-06-30 for
  `syn` and `getrandom`), not rulings.
- **`exceptions.toml` is empty.** No T2 ruling exists. The 2026-12-16 rulings fold `hearth/` instead of waiving it, and
  the `bollard` waiver is an unruled fallback.
- **Privileged artifacts**: only `venue-node` is marked `privileged`. There is no separate `root` artifact yet; its
  ceiling of about 20 lands when it exists (0.2 row 11).
- **`cargo-deny` `[bans.build] include-dependencies`** is `false`. With `true`, cargo-deny 0.20.2 overflows its stack on
  the benixos graph. The checker's `build` scope covers the dependencies of build scripts instead.
- **Windows** is not a counted target (win32 is client-only), so Windows-only crates are neither counted nor checked.
- The task spec gave the `cargo tree` format as `"{p} {s}"`. `cargo` 1.100 rejects `{s}`, so the checker uses
  `--format '{p}|{f}'` with `--prefix indent`. `{p}` already carries the source for path, git and non-crates.io
  packages, and `{f}` gives the features.

## Scope

The policy covers crates that ship in BenixOS binaries and packages, including build-time code. It does not yet cover
Dart packages, GitHub Actions (beyond this repository's own SHA-pin gate) or container images (DEP-11, line 0.4).

## AI assistance

AI tools help write the code and documents in this repository. A person reviews what is merged.

## License

Apache-2.0. See `LICENSE`.
