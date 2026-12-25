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
| `<repo>/deps/` (in a private repository) | An overlay: that repository's own `roots.toml` and `budgets.toml`, and optionally a `skip.toml`, read with `--overlay <repo>/deps`. Nothing else may live there (see "Overlays") |
| `policy/first_party.toml` | The studio's own published crates, named one by one (no prefix, no glob), each with its source repository and the crates.io owner team it must have. They are first-party, not third-party (see "First-party published crates") |
| `policy/exceptions.toml` | T2 per-artifact exceptions and `[patch]` exceptions. Each needs a reason, who ruled it, and an expiry date |
| `policy/native.toml` | T3 native-code detection rules, rulings (`allow`) and bans (`deny`) |
| `policy/skip.toml` | Dated skip list for transitive semver duplicates, per shipping lock, plus the narrow direct-duplicate escape (`allow_direct_duplicate = true`) |
| `deny/deny.toml` | Generated `cargo-deny` 0.20.2 configuration (`[graph]`, `[bans]`, `[bans.build]`, `[sources]`). Do not edit it by hand |
| `checker/deps_check.py` | The checker. Python 3.11+ standard library only (`tomllib`); needs nothing but `cargo` |
| `checker/test_gate_proof.py` | Gate-proof suite. Uses synthetic, hermetic fixture repos and runs fully offline |
| `checker/mutation_sweep.py` | The mutation sweep: deletes or bends each rule of the checker in a scratch copy and requires the suite to fail (see "Proving the gate") |
| `checker/mutation_rules.toml`, `checker/mutants.toml`, `checker/equivalent_mutants.toml` | The sweep's rule registry, its hand-written mutants, and the reviewed list of mutants no test can tell from the original |
| `scripts/tagging-host-check.sh` | The one command the tagging host runs, and CI runs the same steps |

## The rules the checker enforces

| Rule | What `check` does |
|---|---|
| DEP-1 default deny | Every third-party crate in every scope (runtime, build script, proc-macro, dev) must be in `foundation.toml` or `exceptions.toml`. A match needs **name, exact version and the `Cargo.lock` checksum** to agree. The `.crate` tarball in the offline cache, or the vendored `.cargo-checksum.json`, is also verified against that checksum. In a privileged artifact, the features a crate enables must be a subset of its `allowed_features`. A path crate must be on the root's `first_party` list **and** covered by CODEOWNERS (every file in the member, matched with GitHub semantics: `*` never crosses `/`, only `**` does, so `/crates/*` does not cover `crates/benix/src/lib.rs`); otherwise it counts as vendored third-party code. The member's files are the ones on disk plus every path git tracks under it, spelled as the index has it (`git ls-files -z`, compared exactly), and a tracked path that matches a first-party directory (or the overlay directory) only when case is ignored is the finding `case-collision`: GitHub does not own it, but a case-insensitive checkout writes it into the owned directory. A file or directory name with a control character (a newline above all, which splits one `cargo tree` line into two forged ones) is the finding `unsafe-path-name`, from the working tree and from the tracked names. A directory the checking user cannot list (the mode for that user decides, not the owner) is the finding `unreadable-dir`, since the names inside cannot be read: there is no waiver, so `chmod`, `chown` or delete it. A checkout whose index git cannot read is the finding `git-unreadable`; a directory with no `.git` (an export) has no tracked names. A symlinked `.cargo` directory, `Cargo.toml`, `Cargo.lock` or `.cargo/config(.toml)` anywhere in the repository is its own finding, since the scan never reads through a symlink |
| DEP-2 tiers | T0 is first-party path members. T1 is the Foundation list. T2 is an exception, scoped to its listed artifacts and refused after it expires. T3 is native code, caught by any of: a `-sys`/`_sys` name, a `links` key, a non-optional build-dependency on `cc`, `cmake`, `bindgen`, `pkg-config`, `vcpkg`, `cxx-build` or `nasm-rs` (this rule catches `blake3`), or, with `--scan-native-sources`, shipped C, assembly or prebuilt objects. A T3 crate also needs a `native.toml` ruling, and anything in `[[deny]]` always fails |
| DEP-4 versions | Semver-incompatible duplicates in one lock must be on the dated skip list (the public `skip.toml`, or for a private repository's own roots the `skip.toml` of its overlay). A direct dependency cannot be skipped (`duplicate-direct`), except through one narrow, dated escape in the public `policy/skip.toml` (`allow_direct_duplicate = true`, refused in overlays) that is hard-coded to one pair, `thiserror` in the `inference-kit` root (DJ-1, the constant `DIRECT_DUPLICATE_ALLOWED_PAIRS`; an `allow_direct_duplicate` entry for any other root or crate is a policy error, exit 2, and the checker re-checks the pair when it decides), and that enforces all four guardrails fail-closed: (1) the single direct requirement is strictly higher (SemVer) than every other version in the lock, (2) every older version is reached solely through third-party crates.io crates, never directly from a workspace/path member or from a `first_party.toml` crate, (3) the entry names an `upstream_blocker` written as `<crate> <semver>`, the crates.io crate and version that pull in the older release (for example `oauth2 4.4.2`; at most 300 characters, ASCII, no control, line-separator or bidirectional/format character, and a policy error on an entry without `allow_direct_duplicate = true`; the checker validates the form, it does not look the pair up in the lock graph) and expires within 90 days of the check date (`skip-too-long`, `skip-expired`, `skip-unused`), and (4) the crate is not on the hard crypto, TLS and secret-handling denylist (listed under "The DJ-1 denylist" below the table; matched case- and `-`/`_`-insensitively). Two versions in the same semver range (patch skew) always fail. Expired skip entries fail |
| DEP-5 sources | Only crates.io and path sources are allowed. Every `Cargo.lock` and `Cargo.toml` in the repository is scanned for `git` and for non-crates.io registries |
| DEP-1/5 overrides | A `[patch]` or `[replace]` table in any `Cargo.toml` fails unless `exceptions.toml` has a matching unexpired `[[patch]]` entry. A `.cargo/config.toml` (or `.cargo/config`) anywhere in the repository fails if it has `[source]` (source replacement), `[registries]`, `[registry]`, `[patch]` or `paths` |
| DEP-6 build-time code | Build-script and proc-macro crates must be listed in the `build` or `proc-macro` scope. A crate that has a build script needs `build_script = true` |
| DEP-8 budgets | Each artifact is measured with `cargo tree -p <package> [--no-default-features] [-F ...] -e normal,build --locked --offline --target <t>` for every counted target, and the largest result must be at or under `ceiling`. `ceiling > baseline` is refused as a policy error. `ratchet --base <ref>` verifies the ref resolves to a commit (an unresolvable ref fails closed; only a `budgets.toml` absent at a valid commit passes) and refuses a raised ceiling, a removed or renamed artifact id, an artifact repointed at another root or package, a `privileged` flag dropped from true to false, and a new artifact id without a `ruled_by` ruling. `privileged`, `baseline` and `ceiling` are never type-coerced |
| DEP-9 | A root whose `Cargo.lock` is missing, or whose graph does not resolve `--locked --offline`, fails closed. Every root's `targets` must be plain target triples (two to four dash-separated words of `[a-z0-9_]` with a dot only inside a word, at most 64 characters, never a `.json` file; every entry of `rustc --print target-list` qualifies: they are handed to `cargo --target`, so nothing option-shaped is accepted) and must contain the four counted triples, so a narrowed or empty list cannot switch a budget off |

Hermeticity: closures come from `cargo tree --locked --offline --no-dedupe` and never from `cargo metadata`. Each line is read exactly (`--format '{f}|{p}|'`: the features first, the package and its source last, so a directory name containing `|`, `(`, `)` or ` (proc-macro)` cannot be mistaken for anything else), and a path package must be the package its manifest on disk says it is. A line that does not fit, or a path that does not check out, is a `cargo-tree-failed` finding, never skipped. Cargo runs from an empty
temporary directory, so the checked repository's own `.cargo/config.toml`, `rust-toolchain.toml` or build wrappers are never loaded.
They are scanned as files instead. `--vendor-dir` resolves crates.io from a vendored mirror (DEP-9).

### The DJ-1 denylist

A crate on this list may never use the direct-duplicate escape of DEP-4, whatever root it is in. The checker matches the
canonical crates.io spelling (lower case, `_` read as `-`) against the exact names, and against the four prefixes, which are
anchored at the start and end with a dash (so `rand-core` and `rand_chacha` are refused and `randomx` is not). The list is
`DIRECT_SKIP_DENYLIST` and `DIRECT_SKIP_DENY_PREFIXES` in `checker/deps_check.py`, and a test fails when this text and the code disagree.

<!-- dj1-denylist:begin -->
Exact names: `aead`, `aes`, `aes-gcm`, `aes-gcm-siv`, `argon2`, `bcrypt`, `blake2`, `blake3`, `chacha20`, `chacha20poly1305`, `cipher`, `constant-time-eq`, `crypto-bigint`, `crypto-box`, `crypto-common`, `curve25519-dalek`, `curve25519-dalek-derive`, `der`, `digest`, `ecdsa`, `ed25519`, `ed25519-dalek`, `ed25519-zebra`, `elliptic-curve`, `getrandom`, `hkdf`, `hmac`, `hpke`, `hyper-rustls`, `hyper-tls`, `k256`, `md-5`, `md5`, `native-tls`, `openssl`, `p256`, `p384`, `p521`, `pbkdf2`, `pem`, `pkcs8`, `poly1305`, `rand`, `rcgen`, `ring`, `ripemd`, `rsa`, `rustls`, `salsa20`, `schannel`, `scrypt`, `security-framework`, `security-framework-sys`, `sha-1`, `sha1`, `sha1-smol`, `sha2`, `sha3`, `signature`, `spki`, `subtle`, `tokio-native-tls`, `tokio-rustls`, `universal-hash`, `untrusted`, `webpki`, `webpki-roots`, `x25519-dalek`, `xsalsa20poly1305`, `zeroize`.

Prefixes: `aws-lc-*`, `openssl-*`, `rand-*`, `rustls-*`.
<!-- dj1-denylist:end -->

## Usage

```sh
python3 checker/deps_check.py census --repo ../benixos --root benixos            # measure
python3 checker/deps_check.py check  --repo ../benixos --mode advisory           # 0.2
python3 checker/deps_check.py check  --all --src-root ~/src/github.com --mode strict --scan-native-sources   # 0.3, on the tagging host
python3 checker/deps_check.py generate-deny            # rewrite deny/deny.toml from policy/
python3 checker/deps_check.py generate-deny --check    # CI: fail on drift
python3 checker/deps_check.py bom --repo ../benixos --root benixos --artifact venue-node -o venue-node.cdx.json
python3 checker/deps_check.py ratchet --base origin/main
python3 checker/deps_check.py check-first-party --online     # asks crates.io who owns each listed crate (the only network use)
python3 checker/deps_check.py check --repo ../private-kit --overlay ../private-kit/deps --mode strict   # a private repository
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

A T2 exception is therefore wider in `deny/deny.toml` than in the checker. The generated file allows an exception's exact
`name@version` for every repository that runs it, because cargo-deny cannot scope an allowance by root or artifact: `zstd-sys`
`2.2.0+zstd.1.6.0` is no longer banned there, although the exception admits it for the `storage-kit` root and its `storage-kit`
artifact only. The checker's per-root, per-artifact findings (`unlisted`, `exception-scope`, `exception-expired`) on the tagging host
are the only scoped gate. Two consequences: a repository that runs only `cargo deny --config deny/deny.toml` and not the checker
has lost the ban on that one version, and an entry that has expired stays allowed in `deny.toml` until it is removed from
`exceptions.toml` and the file is regenerated (the checker's `exception-expired` is the reminder). Any other `zstd-sys` version
is not allowed anywhere and reports `native-unruled`, not `native-denied`, because its `[[deny]]` entry was replaced by the
version-pinned `[[allow]]`.

Native rulings (`native.toml`) cannot be expressed in cargo-deny at all, so they are checker-only: adding or changing one does not
change `deny/deny.toml`. The Foundation list is what the generated file allows, so a version that is listed there but has no native
ruling passes cargo-deny and fails the checker (`native-unruled`) until it is ruled. A ruling is for exact versions, each ruled version
is listed, and a neighbouring version (the next patch, a pre-release, a longer version that starts with the ruled one) is not covered.

Native rulings by crate (exact versions only; each forbid applies in every artifact and scope). Ruled by DJ on 2026-12-24 unless the
last column says otherwise:

| Crate | Ruled versions | Forbidden | Why it is native | Ruled |
|---|---|---|---|---|
| `blake3` | 1.8.7, 1.8.9 | none | build script compiles the upstream C and assembly with `cc` | 2026-12-24 |
| `cc` | 1.11.2 only | none | its two compiler-detection probe files (one `.c`, one `.cpp`), read by the source scan | earlier (0.2 row 28) |
| `crc-fast` | 1.9.0 | none | ships the header of its exported C API (`build = false`) | 2026-12-24 |
| `esaxx-rs` | 0.1.10 | features `cc`, `cpp` and `default`; a build dependency on `cc` | ships `src/esaxx.cpp` (the scan reads `.cpp`, not the `.hxx` headers); it is compiled only under `cpp`, which is forbidden | 2026-12-24 |
| `fancy-regex` | 0.17.0, 0.19.2; 0.20.2 (dev scope only, by its Foundation entry) | a build dependency on `cc` | two C files in `tests/oniguruma/` that its tests read as text | 2026-12-24 |
| `nix` | 0.32.0 | feature `kmod`; build dependencies `cc`, `cmake`, `bindgen` | a kernel-module test fixture, `hello.c` | 2026-12-24 |
| `rayon-core` | 1.13.0 | a build dependency on `cc` | `links = "rayon-core"` on a four-line build script, used only as a one-copy guard | 2026-12-24 |

`cc` 1.14.0 is on the Foundation list (so `deny/deny.toml` allows it) and `cc` 1.13.0 is not, and neither is ruled: a lock that carries
either fails the checker (`native-unruled`, and `unlisted` for 1.13.0). The consumer locks were unified to the one ruled version, 1.11.2, with
a lock-only update, instead of ruling more versions.

## Proving the gate

A gate that is never seen to fail proves nothing. Three things are proven here, all offline.

1. **Injected cases fail.** `checker/test_gate_proof.py` builds synthetic repositories and injects one fault each: an unlisted
   crate, a second version, a git source, a build-script crate, a feature that adds crates, a native crate, a vendored path
   crate, a proc-macro only, a `[patch]`, and many more. Each must fail closed with its own finding code.
2. **The control is green.** The same fixtures, unmutated, pass `--mode strict` (`test_01`, `test_ov_01`), so a failure above is
   the injected fault and nothing else.
3. **Deleting a rule turns the suite red.** `checker/mutation_sweep.py` removes or bends each rule of `deps_check.py`, one change
   at a time, in a scratch copy, and runs the gate-proof suite against it. The suite has to fail. A change it lets through
   is a *survivor*: a rule that can disappear without any test noticing.

### What the sweep does

- **Never in place.** `checker/`, `policy/` and `deny/` are copied to a temporary directory, the mutant is written into that copy,
  and the copy is discarded. The work tree is not touched and no bytecode is left behind. `scripts/tagging-host-check.sh` and CI check
  that.
- **Where the mutants come from.** Automatically, from the AST: every `raise PolicyError` and every statement that adds a finding
  (or a ratchet problem) is deleted, one at a time (`drop-raise:...`, `drop-finding:<code>:...`). That is "delete a rule" taken
  literally, and it covers a rule the day it is written. By hand, in `checker/mutants.toml`: a comparison inverted or moved by one,
  a threshold, an operand dropped from a condition, a scan branch skipped, a constant narrowed. Each entry is one exact textual
  replacement whose `old` text must match once, so the table follows the code.
- **Per rule.** Every mutant belongs to a rule in `checker/mutation_rules.toml` (DEP-1, DEP-2, DEP-4, DEP-5, DEP-6, DEP-8, DEP-9,
  NATIVE, CODEOWNERS, FIRST-PARTY, OVERLAY, POLICY, GENERATE-DENY, and CLI, which is reporting and not a gate). The report
  gives mutants, killed, survived and equivalent per rule. A survivor of a rule marked `required = true` makes the sweep exit 1,
  and is listed with its exact diff.
- **Equivalent mutants.** Some changes cannot be seen from outside (a second guard that rejects the same inputs). They are listed
  in `checker/equivalent_mutants.toml`, one entry per mutant, by its exact id (no wildcards), with a `reason` of at least a
  sentence and the `fingerprint` of the change `--list` prints. If the code under an entry changes, the fingerprint no longer
  matches and the sweep stops until the equivalence is judged again. An entry for a line that no test executes is a harness error
  (exit 2) in the default run too: that is a missing test, not an equivalent mutant. Allow-listed mutants are not run by default;
  `--audit-equivalents` runs them and fails if a test now kills one (the entry then has to go).
- **Bounded, and split for CI.** One traced run of the suite (which is also the unmutated control, and must be green)
  records which test executes which line. A mutant is run only against the tests that execute its line, fastest first, and the
  run stops at the first failure. A hang (a run cut off twice, the second time after four times as long) counts as a kill. Mutants run in
  parallel (`--jobs`), and `--shard K/N` runs every N-th mutant, so CI runs six shards side by side: about 6 to 12 minutes each on a
  hosted runner, plus a few minutes for the traced control run. The whole sweep in one process takes about an hour on a laptop.
- **Deterministic on a host.** The same checker and tests give the same report on the same host: it holds no paths, times or random
  values, and `--sample N --seed S` picks the same subset every time (a quick local look; it is not the gate). It is not promised
  to be identical on every host, because a mutant's verdict can depend on the file system: a mutant that only a temporary directory
  behind a symlink (macOS `/var`) would kill must not be the only thing killing it. The cases that need a link therefore build their
  own, and CI, on Linux, is the reference run.

```sh
python3 checker/mutation_sweep.py                  # the full sweep; exit 0 only if every required rule is fully killed
python3 checker/mutation_sweep.py --list           # every mutant with its rule, line and fingerprint (runs nothing)
python3 checker/mutation_sweep.py --rule DEP-4     # one rule (repeatable)
python3 checker/mutation_sweep.py --mutant 'DEP-8/ceiling-boundary'    # one mutant, e.g. after adding a test for it
python3 checker/mutation_sweep.py --sample 40 --seed 1                  # 40 mutants, the same 40 every time
python3 checker/mutation_sweep.py --audit-equivalents   # also run the allow-listed mutants, to find an entry a test now kills
python3 checker/mutation_sweep.py --only-equivalents    # run only those (CI's audit job: a few minutes)
```

Exit codes: 0 every required rule is fully killed; 1 a required mutant survived, or an allow-listed mutant no longer survives;
2 the harness is wrong (the control is red, a pattern no longer matches, a finding code or a raising function that no rule claims).

### Adding a rule

A rule without a case that fails when the rule is removed fails the sweep. So when you add a rule to `deps_check.py`:

1. Write the gate-proof case first, in `checker/test_gate_proof.py`: the fixture that breaks the rule, and the finding code or exit
   code it must produce.
2. Register what you added in `checker/mutation_rules.toml`: a new finding code under its rule (or a new rule), and a new function that
   raises `PolicyError` under its rule. Without that, the sweep stops with exit 2 and names the code or the function.
3. Run `python3 checker/mutation_sweep.py --rule <RULE>`. Its `drop-finding` and `drop-raise` mutants are made for you; add a
   curated entry to `checker/mutants.toml` for each comparison, threshold or branch that matters.
4. Every survivor is a case you have not written. Write it. Put a mutant on `equivalent_mutants.toml` only if you can say, in a
   sentence, why no input can tell it from the original.

### On the tagging host

```sh
scripts/tagging-host-check.sh                              # self-check, suite, sweep, audit of the equivalents, deny drift, ratchet
scripts/tagging-host-check.sh --src-root ~/src/github.com  # ... and the strict check of every registered root
```

The default steps, in the order they run, are `self`, `suite`, `sweep`, `audit` (the mutants listed as equivalent, each of which must
still survive), `deny` and `ratchet`, plus `strict` with `--src-root`. `--steps` picks some of them (and `audit` and `strict` can be asked for by
name), `--shard K/N` runs a part of the sweep, and either makes the run a partial one (below).

It refuses to start (exit 2) unless Python is 3.11 or newer and `cargo` and `git` exist, and unless the host holds nothing that could
reach a registry with credentials: no `CARGO_REGISTRY_TOKEN` or `CARGO_REGISTRIES_<NAME>_TOKEN`, no credential-provider variable, no non-empty
`credentials(.toml)` under `CARGO_HOME`, and no `token`, `credential-provider`, `credential-providers` or `global-credential-providers`
key at any depth of `CARGO_HOME/config.toml` or `config` (the file is parsed, so `registry.token = ...`, `registries.x.token = ...`
and `registry = { token = ... }` are all found; a file that cannot be parsed is refused). It also runs a probe: with an empty `CARGO_HOME`
and a proxy that refuses every connection, `cargo` must fail to resolve a registry dependency with an offline error and without
printing "Updating crates.io index". That shows `cargo`, started the way the steps start it, stays offline. Every step also passes
`--offline`/`--locked` itself, and the script exports `CARGO_NET_OFFLINE=true`. What it does not look at: cargo configuration anywhere
but `CARGO_HOME` (a project or parent-directory `.cargo/config.toml`, `--config` arguments), and the operating system's keychain.
The tests for these refusals are in `checker/test_tagging_host_script.py`. With `--src-root`, a read-only pre-flight before the strict
step prints a `WARNING` (never a refusal; at most 20 lines) for directories under the source root that the checking user cannot list or that
another user owns, since the checker fails closed on a directory it cannot read.

Every value it is given is checked first and exits 2 if it is wrong: `--src-root` must be an existing directory and may not start with a dash (so `find` can never read
it as an expression such as `-delete`); it is made absolute from where the script was started, a symlinked root is followed, `--base` may not start with a dash,
`--jobs` is a positive number and `--shard` is `K/N`.

Its last line says what exit status 0 means. With no `--steps` and no `--shard` it is `GATE PASSED, every step`. For any other run (an
explicit `--steps` list, even one that names every step, or a `--shard`) it is `PARTIAL RUN, NOT THE GATE`, and the exit status is 0 all
the same, because CI runs the steps in parts and needs it. The tagging host runs the script with neither option. It does not
run `check-first-party --online`: that is the one command that needs the network, and the tagging host is offline. CI runs it, on a
pull request that changes `policy/first_party.toml`. It runs
every step even after a failure and exits non-zero if any failed. CI runs the same script: the `test` and `mutation-sweep` jobs
run its steps in parallel on a pull request, `mutation-sweep-complete` checks that all six shards ran and passed, `audit-equivalents` runs
only the allow-listed mutants, and the `tagging-host-check` job runs the whole command on every merge to `main`.

Not covered: the policy data itself (a row removed from `foundation.toml`, `native.toml` or `roots.toml` is a reviewed change, not a
checker mutation); `cargo`, `git` and the crates.io API behaving as they do today; the strict run on the real line repositories,
which needs their checkouts (`--src-root`); and the Windows targets, which are not counted. Mutation testing shows that the tests notice
each change it tries, not that no other change would slip through.

## First-party published crates

A crate the studio publishes on crates.io is first-party, not third-party. `policy/first_party.toml` lists each one by its
exact name (`slashbuilder-presenter-core`, never `slashbuilder-*`), with `repo` (its public source repository as `owner/name`, or
`private` when that repository is not public, because this registry never names a private repository) and
`owner_team = "github:slash-builder:crates"`, the team every listed crate must have as a crates.io owner. Two required top-level
keys, `allowed_owner_teams` and `allowed_owner_users`, are the owner allowlist: every owner a listed crate may have, and
nobody else (exact lowercase logins, no duplicates, no glob or whitespace; an empty list allows none of that kind). A file that
lists crates without them is a policy error (exit 2), not a pass. The file as a whole is optional: without it nothing is
first-party, which only ever counts more.

For a root that depends on a listed crate:

- **The crate is not counted.** It is left out of every artifact's `max` and ceiling, of `check`'s and `census`'s third-party
  totals and of the Foundation seed, and it need not be on the Foundation list (no `unlisted`, `scope-unlisted`,
  `checksum-mismatch` or `features-unruled` for it, as for a path member). A crate is counted once, under the budget of its own
  repository.
- **Its dependencies are.** Only the first-party crate's own node is left out. Everything beneath it is part of the consumer's
  closure and is counted and checked as before, whether or not the crate is itself a root or an artifact of its own repository
  (the budget there is a different measurement and the two are never added, nor does one hide the other).
- **Native code is still ruled.** A listed crate that ships native code needs a `native.toml` ruling, as before.
- **Only a crates.io release counts.** A crate is first-party only if its exact name is listed, `cargo tree` shows no source for
  it, and `Cargo.lock` records it from crates.io with a checksum (the index's record that the release is published; the
  cached `.crate` is verified against it as for every crate). A listed name from git, another registry, a path that is not a
  member of the repository, or a lock entry without a checksum is the finding `first-party-source`, and is then counted and
  checked as third-party. A name that is not listed is third-party and `unlisted`, however close it looks
  (`slashbuilder-evil`, `slashbuilder-presenter-core-x`, `slashbuilder_presenter_core`).
- **The public registry alone decides.** An overlay cannot carry `first_party.toml` (the checker refuses it, exit 2), and the
  overlay's `roots.toml` and `budgets.toml` have no key for it, so a private repository cannot name a crate first-party for
  itself. An overlay root benefits from the public list like any other root.
- **`generate-deny`** allows a listed name at any release instead of the exact `name@version` lines a Foundation crate gets.

The checker is offline, so it cannot see who owns a name on crates.io. `check-first-party --online` does: for each listed crate it
asks `https://crates.io/api/v1/crates/<name>/owner_team` and then `.../owner_user` (two requests, each at least `--delay` seconds
apart, 1.1 by default, with a plain user agent) and fails that crate, exit 1, if it is not published, if an answer is not the
expected shape, if the owner team is missing (an exact `login` of `kind` `team`), if it has any owner team or owner user that
is not on the allowlist (or whose `kind` is not the one asked for), or if it cannot be reached. The other crates are still
checked and every failure is reported. Without `--online` the command refuses to run, so the offline gate is never mistaken for
the owner check. CI runs it when `policy/first_party.toml` changes in a pull request, and every Monday (and on demand) as a
separate scheduled workflow, so an owner added on crates.io is noticed within a week. To add a crate: publish it, add the
team as an owner on crates.io, then add its entry here. The list is a reviewed change, and a crate that is missing the team
cannot be added. A new owner that is legitimate is a reviewed change to the allowlist.

The weekly workflow has no alert of its own: a failed run only appears in the Actions tab and emails whoever last edited the
schedule line, and GitHub switches scheduled workflows off on a public repository after 60 days without repository activity. So
look at the last scheduled run when you review this registry, and re-enable it if it was switched off. (The workflow keeps a
read-only token on purpose, so it does not open an issue on failure.)

Not covered: the contents of a release, and an owner added and removed between two runs.
A first-party crate with a build script or a proc macro is not held to the `build` or `proc-macro` scope rules, as a path
member is not.

## Overlays: private repositories carry their own roots

This registry is public, so it names only public repositories. A private repository keeps its own roots and budgets in
its own `deps/` directory (DEP-9) and the checker reads them with `--overlay <repo>/deps`. The Foundation list, native
rulings, skip list and exceptions stay here, because they are facts about crates.io and not about a private repository.

```text
<repo>/deps/roots.toml     same schema as policy/roots.toml: [[root]] id, repo, manifest, lock, targets, first_party
<repo>/deps/budgets.toml   same schema as policy/budgets.toml: [[artifact]] per binary or role, ratchet only
<repo>/deps/skip.toml      optional, same schema as policy/skip.toml: dated skips of transitive duplicates under this overlay's roots
```

One overlay may own several roots of its one repository (a library workspace and an app-server workspace, each with its own
`Cargo.lock`, for example). Name the other workspace's members in each root's `first_party` list, because the static scan covers
the whole repository for every root.

`--overlay` is accepted by `check`, `census`, `bom`, `ratchet` and `generate-deny`, and may be repeated. An overlay root
is always analysed in the repository that holds its `deps/` directory (also with `--all`, where it is not looked up under
`--src-root`). The checker refuses, and exits 2, when an overlay:

- redefines or extends a public-registry root, repeats a root id, claims a repository that the public registry or another
  overlay already owns (compared without case or a `.git` suffix; the slug must be a plain `owner/name`), or lists the same
  workspace (repository and manifest path) under two root ids;
- has no roots, or names `targets` that are not plain triples or leave out a counted triple;
- attaches a budget to a public root or to a root that is not its own, or repeats an artifact id (ids are unique across
  the registry and every overlay);
- names a manifest, lock or first-party path that is absolute or contains `..` (an overlay can name only its own repository);
- carries `foundation.toml`, `exceptions.toml`, `native.toml` or `first_party.toml`, so a repository cannot allow a crate or name a
  first-party crate for itself;
- carries a `skip.toml` entry for a public root or for a root that is not its own, without a reason or an expiry date, or
  (as a finding, not an error) for a crate that does not occur under its root at two versions (`skip-unused`), that has expired
  (`skip-expired`) or whose `expires` is more than 90 days after the check date, which is today in UTC (`skip-too-long`: an
  overlay skip is the one relaxation a repository grants itself, so it is re-dated and re-reviewed every quarter). An overlay
  skip clears only a transitive `duplicate-version` of its own root: a direct crate is never skippable from an overlay
  (`allow_direct_duplicate` and `upstream_blocker` are refused as policy errors in overlay `skip.toml`),
  and a skip never changes what the public registry allows;
- is a symlink, is not a directory named `deps`, or is checked against a different repository.

The public files are validated against the public roots alone and are never written. A skip or exception entry that names an
overlay root is therefore a policy error: the public registry never has to name a private repository. `generate-deny` with an
overlay refuses to write `deny/deny.toml` (use `--output`). The committed `deny/deny.toml` is generated from the public registry
alone, so it does not allow an overlay root's first-party crate names and `cargo deny --config deny/deny.toml check bans` fails
in a private repository on its own crate: a private repository generates its own file with
`generate-deny --overlay <repo>/deps --output <path>`. CODEOWNERS must cover the overlay directory, as it must cover every
first-party member, so a repository that anyone can edit cannot set its own policy. `ratchet --overlay` compares the overlay's
`budgets.toml` against `--base` in the private repository that holds it, so a ceiling cannot be raised there either.

Without `--root`, `check --repo <repo> --overlay <repo>/deps` analyses every root that overlay defines for that repository
(`--root <id>` selects one). Malformed policy input (a `root` that is not an array of tables, a control character in a path, package or feature, a deeply
nested file) is a policy error with exit 2, never a traceback. Residual risk: an overlay's `targets` (once validated),
`manifest`, `lock`, `first_party` and the entries of an overlay `skip.toml` are still chosen by the repository that is checked;
the controls are CODEOWNERS on `deps/` and review of changes there. `ratchet` compares budgets, not roots or skips.

## Registry state, 2026-12-23

The public line roots are measured on clean exports of `origin/main` (`storage-kit` `8b791e4`, `identity-kit` `b4ce827`, and the
other four at their `measured_at` commits). `storage-kit` is **229** and `storage-kit-core` **74**; `identity-kit`'s
default-feature artifact is **0** on all four targets (`default = []`), `identity-kit-authz` is 7 and `identity-kit-cap` 27. The
client stack (`--no-default-features -F client`) is 116 crates and has no budget.

The Foundation list does not carry a yanked version, or a version that an open RUSTSEC vulnerability or unsound advisory with a
fix names: a repository that locks one is `unlisted` until it bumps to a listed version. Unmaintained notices have no fix, so
those versions (`chrono`, `paste`, `pin-utils`) stay listed and need a security ruling. A scope is per crate version, so an entry
lists every scope any root uses it in.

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
under 0.2 row 28. `blake3` was in neither root then; storage-kit has since added it, with `crc-fast`, and both are ruled (`native.toml`, 2026-12-24, each pinned to one version). Nothing on the deny list (`zstd-sys`, sqlite, oniguruma, libdbus)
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
