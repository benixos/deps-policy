#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The one command that proves the dependency gate before a tag is cut. The tagging host and CI both run exactly this, so
# they cannot drift apart. It is hermetic and offline: no step uses the network, and the script refuses to start if cargo
# could.
#
#   scripts/tagging-host-check.sh                       the gate itself: self, suite, sweep, audit, deny, ratchet
#   scripts/tagging-host-check.sh --src-root ~/src/github.com   ... and the strict check of every registered root
#
# Steps, in this order:
#   self    self-check: Python 3.11+, cargo and git present, no registry token, credential file or credential provider, and a
#           probe in which cargo stays offline
#   suite   the gate-proof suite (every injected case must fail, the unmutated control must pass)
#   sweep   the mutation sweep (delete or bend each rule of the checker; the suite must go red every time)
#   audit   run only the mutants listed as equivalent, to find an entry that a test now kills (about 9 minutes)
#   deny    deny/deny.toml has not drifted from policy/
#   ratchet budgets only go down against --base (default origin/main)
#   strict  `check --all --mode strict --scan-native-sources` on the checkouts under --src-root (only with --src-root); first a
#           read-only WARNING (never a refusal) for directories under it that this user cannot list or that another user owns
#
# Options:
#   --src-root DIR   enable the strict step on the checkouts under DIR (as <DIR>/<owner>/<repo>)
#   --base REF       the git ref `ratchet` compares against (default: $RATCHET_BASE, else origin/main)
#   --steps LIST     comma-separated subset of the steps above, in any order (default: self,suite,sweep,audit,deny,ratchet and, with
#                    --src-root, strict). `self` always runs. Used to split the same command across CI jobs.
#   --jobs N         parallel workers for the sweep (default: its own default)
#   --shard K/N      run only shard K of N of the sweep's mutants (CI runs the N shards side by side; the whole sweep is all N)
#   -h, --help       this text
#
# Exit status: 0 only if every selected step passed; 1 if one failed (every step runs even after a failure, so one run shows
# everything that is wrong); 2 if the self-check refused or the arguments are wrong. The last line says what 0 means:
# `GATE PASSED, every step` for a run with no --steps and no --shard, and `PARTIAL RUN, NOT THE GATE` for any other run (an
# explicit --steps list, even one naming every step, or a --shard). The tagging host runs it with neither.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)

src_root=""
base="${RATCHET_BASE:-origin/main}"
steps=""
jobs=""
shard=""
partial=""

usage() { sed -n '3,36p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --src-root) [ $# -ge 2 ] || { echo "error: --src-root needs a directory" >&2; exit 2; }; src_root=$2; shift 2 ;;
    --base)     [ $# -ge 2 ] || { echo "error: --base needs a ref" >&2; exit 2; }; base=$2; shift 2 ;;
    --steps)    [ $# -ge 2 ] || { echo "error: --steps needs a list" >&2; exit 2; }; steps=$2; shift 2 ;;
    --shard)    [ $# -ge 2 ] || { echo "error: --shard needs K/N" >&2; exit 2; }; shard=$2; shift 2 ;;
    --jobs)     [ $# -ge 2 ] || { echo "error: --jobs needs a number" >&2; exit 2; }; jobs=$2; shift 2 ;;
    -h|--help)  usage; exit 0 ;;
    *) echo "error: unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done

# Every value a person gives is checked before it is used, and none can be read as an option by a command it is passed to:
# a value that starts with a dash is refused (`find "$src_root"` would read `-delete` as an expression and delete files), and
# the source root becomes an absolute path (so it starts with `/`), which also means it is relative to where the script was
# run, not to the checkout it then moves into.
case "$base" in -*|"") echo "error: --base must be a git ref that does not start with '-' (got '$base')" >&2; exit 2 ;; esac
case "$jobs" in "") ;; *[!0-9]*|0*) echo "error: --jobs must be a positive number (got '$jobs')" >&2; exit 2 ;; esac
shard_ok=""
case "$shard" in [0-9]*/[0-9]*) case "$shard" in *[!0-9/]*|*/*/*) ;; *) shard_ok=1 ;; esac ;; esac
if [ -n "$shard" ] && [ -z "$shard_ok" ]; then echo "error: --shard must look like K/N (got '$shard')" >&2; exit 2; fi
if [ -n "$src_root" ]; then
  case "$src_root" in
    -*) echo "error: --src-root must be a directory and cannot start with '-' (got '$src_root')" >&2; exit 2 ;;
  esac
  if [ ! -d "$src_root" ]; then
    echo "error: --src-root is not an existing directory: $src_root" >&2
    exit 2
  fi
  case "$src_root" in /*) ;; *) src_root="./$src_root" ;; esac
  src_root=$(cd "$src_root" && pwd) || { echo "error: cannot enter --src-root" >&2; exit 2; }  # logical path: a symlinked root stays a symlink
fi

if [ -z "$steps" ]; then
  steps="self,suite,sweep,audit,deny,ratchet"
  [ -z "$src_root" ] || steps="$steps,strict"
else
  partial=1  # an explicit list of steps is never the whole gate, even if it names every step
fi
[ -z "$shard" ] || partial=1
for s in $(printf '%s' "$steps" | tr ',' ' '); do
  case "$s" in
    self|suite|sweep|audit|deny|ratchet|strict) ;;
    *) echo "error: unknown step '$s' (self, suite, sweep, audit, deny, ratchet, strict)" >&2; exit 2 ;;
  esac
done
want() { case ",$steps," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }
if want strict && [ -z "$src_root" ]; then
  echo "error: the strict step needs --src-root DIR" >&2
  exit 2
fi

# Hermetic, offline, and nothing written next to the sources.
export PYTHONDONTWRITEBYTECODE=1
export CARGO_NET_OFFLINE=true
export CARGO_TERM_COLOR=never
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER CARGO_BUILD_RUSTC_WRAPPER || true

failed=""
say() { printf '\n== %s\n' "$1"; }
fail() { failed="$failed $1"; printf 'FAILED: %s\n' "$1" >&2; }

# ---- self: refuse to run on a host where this would not be hermetic -------------------------------------------------------
self_check() {
  say "self-check"
  command -v python3 >/dev/null 2>&1 || { echo "refusing: python3 is not on PATH" >&2; return 1; }
  python3 --version
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' ||
    { echo "refusing: Python 3.11 or newer is required (tomllib)" >&2; return 1; }
  command -v cargo >/dev/null 2>&1 || { echo "refusing: cargo is not on PATH (the suite and the checker need cargo tree)" >&2; return 1; }
  cargo --version
  command -v git >/dev/null 2>&1 || { echo "refusing: git is not on PATH" >&2; return 1; }

  # A registry token on the host means a cargo command could reach out and publish or fetch with credentials. `grep -E` and
  # `cut` behave the same on BSD and GNU systems (sed alternation does not).
  tokens=$(env | grep -E '^(CARGO_REGISTRY_TOKEN|CARGO_REGISTRIES_[A-Za-z0-9_]+_TOKEN|CARGO_.*CREDENTIAL_PROVIDERS?)=' | cut -d= -f1 || true)
  if [ -n "$tokens" ]; then
    for v in $tokens; do
      echo "refusing: $v is set; the tagging host must hold no registry credentials or credential providers" >&2
    done
    return 1
  fi
  home=${CARGO_HOME:-${HOME:-/nonexistent}/.cargo}
  for f in "$home/credentials.toml" "$home/credentials"; do
    if [ -s "$f" ]; then
      echo "refusing: $f holds registry credentials; run on a host (or CARGO_HOME) without them" >&2
      return 1
    fi
  done
  # cargo's own configuration may hold a token or name a credential provider in any spelling (`registry.token`,
  # `registries.<name>.token`, `registry = { token = ... }`, `credential-provider`, `global-credential-providers`), so the file is
  # parsed and any such key at any depth refuses the host. A file that cannot be parsed is refused too.
  config_scan='
import sys, tomllib
KEYS = {"token", "credential-provider", "credential-providers", "global-credential-providers"}
def walk(o, path):
    if isinstance(o, dict):
        for k, v in o.items():
            if k in KEYS:
                print(".".join(path + [k]))
            walk(v, path + [k])
    elif isinstance(o, list):
        for i, v in enumerate(o):
            walk(v, path + [str(i)])
try:
    with open(sys.argv[1], "rb") as fh:
        doc = tomllib.load(fh)
except Exception as exc:
    print("unreadable: " + type(exc).__name__)
    sys.exit(3)
walk(doc, [])
'
  for f in "$home/config.toml" "$home/config"; do
    [ -f "$f" ] || continue
    found=$(python3 -I -c "$config_scan" "$f" 2>&1) && rc=0 || rc=$?
    if [ "$rc" -ne 0 ] || [ -n "$found" ]; then
      echo "refusing: $f sets or may set registry credentials ($(printf '%s' "$found" | tr '\n' ' ')); run on a host (or CARGO_HOME) without them" >&2
      return 1
    fi
  done

  # Prove it rather than assume it: with an empty CARGO_HOME and a proxy that would refuse every connection, a crates.io
  # dependency must fail to resolve as an OFFLINE failure (the message says so). Cargo printing "Updating crates.io index" or
  # "Downloading" would mean it tried the network. This shows that cargo, started the way the steps start it, stays offline; it
  # does not inspect configuration files other than for a token.
  probe=$(mktemp -d "${TMPDIR:-/tmp}/deps-policy-probe.XXXXXX")
  mkdir -p "$probe/src" "$probe/cargo-home"
  printf '[package]\nname = "probe"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\nnonexistent-offline-probe-crate = "1"\n' >"$probe/Cargo.toml"
  : >"$probe/src/lib.rs"
  out=$(CARGO_HOME="$probe/cargo-home" CARGO_HTTP_PROXY=http://127.0.0.1:9 CARGO_HTTP_TIMEOUT=3 CARGO_NET_RETRY=0 \
        cargo generate-lockfile --manifest-path "$probe/Cargo.toml" 2>&1) && rc=0 || rc=$?
  rm -rf "$probe"
  if [ "$rc" -eq 0 ] || printf '%s' "$out" | grep -qi 'Updating crates.io index\|Downloading' ||
     ! printf '%s' "$out" | grep -qi 'offline'; then
    echo "refusing: cargo did not behave as offline (CARGO_NET_OFFLINE=true). Its answer was:" >&2
    printf '%s\n' "$out" >&2
    return 1
  fi
  echo "cargo stayed offline in the probe; no registry token, credential file or credential provider found"
}

if ! self_check; then
  echo "tagging-host-check: refusing to run" >&2
  exit 2
fi

cd "$root"

# ---- suite --------------------------------------------------------------------------------------------------------------
if want suite; then
  say "gate-proof suite"
  python3 -m unittest discover -s checker -p 'test_*.py' -v || fail suite
fi

# ---- sweep --------------------------------------------------------------------------------------------------------------
if want sweep; then
  say "mutation sweep (every rule of the checker is deleted or bent; the suite must go red each time)"
  # Only the options that were given are passed on. POSIX sh has no arrays, so the positional parameters carry them.
  set --
  [ -z "$jobs" ] || set -- "$@" --jobs "$jobs"
  [ -z "$shard" ] || set -- "$@" --shard "$shard"
  python3 checker/mutation_sweep.py "$@" || fail sweep
fi

# ---- audit ---------------------------------------------------------------------------------------------------------------
if want audit; then
  say "audit of the mutants listed as equivalent (each must still survive)"
  set --
  [ -z "$jobs" ] || set -- "$@" --jobs "$jobs"
  python3 checker/mutation_sweep.py --only-equivalents "$@" || fail audit
fi

# ---- deny drift ---------------------------------------------------------------------------------------------------------
if want deny; then
  say "deny/deny.toml matches policy/"
  python3 checker/deps_check.py generate-deny --check || fail deny
fi

# ---- ratchet ------------------------------------------------------------------------------------------------------------
if want ratchet; then
  say "budgets only ratchet down (against $base)"
  python3 checker/deps_check.py ratchet --base="$base" || fail ratchet
fi

# ---- strict -------------------------------------------------------------------------------------------------------------
if want strict; then
  # A read-only look before the strict check, for the tagging-host checklist: a directory this user cannot list, or that
  # another user owns, under the source root is one the checker cannot read through (it fails closed on an unreadable
  # directory). This only warns, never refuses; at most 20 directories are shown.
  say "pre-flight: directories under $src_root this user cannot list or that another user owns"
  odd=$(find -H "$src_root" -type d \( ! -perm -u+rx -o ! -user "$(id -un)" \) 2>/dev/null | head -20 || true)
  if [ -n "$odd" ]; then
    echo "WARNING: the strict check may fail closed on these directories (first 20 shown; this is a warning, not a refusal):"
    printf '%s\n' "$odd" | sed 's/^/  /'
  else
    echo "none found"
  fi
  say "strict check of every registered root under $src_root"
  python3 checker/deps_check.py check --all --src-root="$src_root" --mode strict --scan-native-sources || fail strict
fi

say "summary"
if [ -n "$failed" ]; then
  printf 'tagging-host-check: FAILED:%s\n' "$failed" >&2
  exit 1
fi
if [ -n "$partial" ]; then
  # Exit status 0 means the selected steps passed; this line is what says they are not the gate. CI runs the steps in parts,
  # and the tagging host runs the script with no --steps and no --shard.
  printf 'tagging-host-check: PARTIAL RUN, NOT THE GATE: the selected steps passed (%s%s)\n' "$steps" "${shard:+; shard $shard}"
  exit 0
fi
printf 'tagging-host-check: GATE PASSED, every step: %s\n' "$steps"
