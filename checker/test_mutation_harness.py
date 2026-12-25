# SPDX-License-Identifier: Apache-2.0
"""Tests for the mutation sweep itself (checker/mutation_sweep.py).

The sweep is the proof that deleting a rule turns the gate-proof suite red, so it has to be proven too: these tests run it
against a tiny stand-in project (a toy checker and toy tests, no cargo fixtures) and check that it kills what it should
kill, reports what survives with the exact diff, honours the allow-list only when each entry is exact, is deterministic,
and never writes into the tree it sweeps. One test checks the real tables against the real checker, so a rule added
without being registered fails the ordinary suite, not only the sweep.

Run with the rest: python3 -m unittest discover -s checker -p 'test_*.py'
"""
from __future__ import annotations

import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
SWEEP = HERE / "mutation_sweep.py"

sys.path.insert(0, str(HERE))
import mutation_sweep as ms  # noqa: E402

TOY_CHECKER = '''\
class PolicyError(Exception):
    pass


class Finding:
    def __init__(self, code, root, message, crate=""):
        self.code = code


def load(x):
    if x < 0:
        raise PolicyError("negative")
    return x


def check(value):
    findings = []
    if value > 10:
        findings.append(Finding("too-big", "r", "m"))
    if value == 7:
        findings.append(Finding("seven", "r", "m"))
    return [f.code for f in findings]


def clamp(value):
    return min(value, 100)
'''

# Kills the `too-big` and `negative` rules and says nothing about `seven` or clamp().
TOY_TESTS = '''\
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import deps_check as d


class Toy(unittest.TestCase):
    def test_control(self):
        self.assertEqual(d.check(1), [])

    def test_too_big(self):
        self.assertEqual(d.check(11), ["too-big"])

    def test_negative_is_refused(self):
        with self.assertRaises(d.PolicyError):
            d.load(-1)
'''

TOY_RULES = '''\
schema = 1

[[rule]]
id = "R-REQ"
title = "the required rule"
required = true
codes = ["too-big"]
functions = ["load"]

[[rule]]
id = "R-OPT"
title = "a rule that is only reported"
required = false
codes = ["seven"]
functions = []
'''

TOY_MUTANTS = '''\
schema = 1

[[mutant]]
id = "R-REQ/limit-moved"
rule = "R-REQ"
old = "if value > 10:"
new = "if value > 11:"

[[mutant]]
id = "R-OPT/seven-never"
rule = "R-OPT"
code = "seven"
old = "if value == 7:"
new = "if value == 8:"
'''


def tree_state(root: Path) -> dict[str, str]:
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


class Toy:
    """A throwaway project laid out like the real repository (checker/, policy/, deny/)."""

    def __init__(self, base: Path):
        self.root = base / "proj"
        (self.root / "checker").mkdir(parents=True)
        (self.root / "policy").mkdir()
        (self.root / "deny").mkdir()
        self.write("checker/deps_check.py", TOY_CHECKER)
        self.write("checker/test_gate_proof.py", TOY_TESTS)
        self.write("checker/mutation_rules.toml", TOY_RULES)
        self.write("checker/mutants.toml", TOY_MUTANTS)

    def write(self, rel: str, text: str) -> None:
        (self.root / rel).write_text(text, encoding="utf-8")

    def sweep(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", str(SWEEP), "--root", str(self.root), "--jobs", "2", "--quiet", *args],
            capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )


@unittest.skipIf(shutil.which("cargo") is None, "the sweep refuses to run without cargo (a skipped control proves nothing)")
class SweepBehaviour(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="sweep-harness-")
        self.toy = Toy(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_a_killed_mutant_passes_and_a_survivor_in_a_required_rule_fails_with_its_diff(self) -> None:
        proc = self.toy.sweep()
        # `limit-moved` (11 is still too-big) is killed, the `raise` deletion is killed, but nothing tests clamp()...
        # and `too-big` dropped is killed; the required rule is fully killed, so the only survivor is the optional one.
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("R-REQ", proc.stdout)
        self.assertIn("SURVIVORS", proc.stdout)
        self.assertIn("[R-OPT (not required)] R-OPT/seven-never", proc.stdout)
        self.assertIn("-    if value == 7:", proc.stdout)
        self.assertIn("+    if value == 8:", proc.stdout)

    def test_a_survivor_in_a_required_rule_exits_1(self) -> None:
        # Untested branch: nothing asserts what check() returns for 5, so moving the threshold below it survives.
        self.toy.write("checker/mutants.toml", TOY_MUTANTS.replace("if value > 11:", "if value > 10 and value != 10:"))
        proc = self.toy.sweep()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("[R-REQ] R-REQ/limit-moved", proc.stdout)
        self.assertIn("survived", proc.stdout)

    def test_an_equivalent_mutant_needs_an_exact_id_a_reason_and_the_current_fingerprint(self) -> None:
        self.toy.write("checker/mutants.toml", TOY_MUTANTS.replace("if value > 11:", "if value > 10 and value != 10:"))
        _, _, mutants, _ = ms.collect(self.toy.root)
        fp = next(m for m in mutants if m.id == "R-REQ/limit-moved").fingerprint
        entry = textwrap.dedent(
            f'''\
            schema = 1
            [[equivalent]]
            id = "R-REQ/limit-moved"
            fingerprint = "{fp}"
            reason = "the extra condition can never be true when the first one is, so no input can tell them apart"
            '''
        )
        self.toy.write("checker/equivalent_mutants.toml", entry)
        proc = self.toy.sweep()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertRegex(proc.stdout, r"R-REQ\s+yes\s+\d+\s+\d+\s+0\s+1")
        # A wildcard id, a thin reason, a stale fingerprint and an unknown id are each refused (exit 2).
        for bad in (
            entry.replace('id = "R-REQ/limit-moved"', 'id = "R-REQ/*"'),
            entry.replace("the extra condition can never be true when the first one is, so no input can tell them apart", "same"),
            entry.replace(fp, "0" * 12),
            entry.replace('id = "R-REQ/limit-moved"', 'id = "R-REQ/gone"'),
        ):
            self.toy.write("checker/equivalent_mutants.toml", bad)
            proc = self.toy.sweep()
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("harness error", proc.stderr)

    def test_an_allow_listed_mutant_on_a_line_no_test_reaches_is_a_harness_error_not_an_equivalent(self) -> None:
        self.toy.write("checker/mutants.toml", TOY_MUTANTS + '\n[[mutant]]\nid = "R-REQ/clamp"\nrule = "R-REQ"\nold = "min(value, 100)"\nnew = "max(value, 100)"\n')
        _, _, mutants, _ = ms.collect(self.toy.root)
        fp = next(m for m in mutants if m.id == "R-REQ/clamp").fingerprint
        unlisted = self.toy.sweep()
        self.assertEqual(unlisted.returncode, 1, unlisted.stdout + unlisted.stderr)  # unreached: a survivor
        self.toy.write(
            "checker/equivalent_mutants.toml",
            f'schema = 1\n[[equivalent]]\nid = "R-REQ/clamp"\nfingerprint = "{fp}"\n'
            'reason = "listed as equivalent, but nothing in the tests ever runs clamp, so it is untested"\n',
        )
        for extra in ((), ("--audit-equivalents",)):
            proc = self.toy.sweep(*extra)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("no test executes the changed line", proc.stderr)
            self.assertIn("R-REQ/clamp", proc.stderr)

    def listed(self, mutant_toml: str, mid: str, checker_extra: str = "") -> subprocess.CompletedProcess:
        if checker_extra:
            self.toy.write("checker/deps_check.py", TOY_CHECKER + checker_extra)
        self.toy.write("checker/mutants.toml", TOY_MUTANTS + mutant_toml)
        _, _, mutants, _ = ms.collect(self.toy.root)
        fp = next(m for m in mutants if m.id == mid).fingerprint
        self.toy.write(
            "checker/equivalent_mutants.toml",
            f'schema = 1\n[[equivalent]]\nid = "{mid}"\nfingerprint = "{fp}"\n'
            'reason = "listed as equivalent, but nothing in the tests ever reaches it, so it is untested"\n',
        )
        return self.toy.sweep()

    def test_a_test_hint_does_not_make_a_dead_line_reached(self) -> None:
        # `tests = [...]` only orders the tests to try first: the line is still one that no test executes.
        proc = self.listed(
            '\n[[mutant]]\nid = "R-REQ/clamp"\nrule = "R-REQ"\ntests = ["test_control"]\nold = "min(value, 100)"\nnew = "max(value, 100)"\n',
            "R-REQ/clamp",
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("no test executes the changed line", proc.stderr)

    def test_a_module_level_constant_nothing_reads_is_unreached_not_a_whole_suite_fallback(self) -> None:
        proc = self.listed(
            '\n[[mutant]]\nid = "R-REQ/unused"\nrule = "R-REQ"\nold = "UNUSED = 5"\nnew = "UNUSED = 6"\n',
            "R-REQ/unused",
            checker_extra="\n\nUNUSED = 5\n",
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("no test executes the changed line", proc.stderr)
        # A constant that is read by code a test runs is reached.
        (self.toy.root / "checker" / "equivalent_mutants.toml").unlink()
        self.toy.write("checker/deps_check.py", TOY_CHECKER + "\n\nLIMIT = 10\n\n\ndef over(v):\n    return v > LIMIT\n")
        self.toy.write("checker/test_gate_proof.py", TOY_TESTS + "\n    def test_over(self):\n        self.assertTrue(d.over(11))\n")
        proc = self.listed(
            '\n[[mutant]]\nid = "R-REQ/limit"\nrule = "R-REQ"\nold = "LIMIT = 10"\nnew = "LIMIT = 11"\n', "R-REQ/limit"
        )
        self.assertNotEqual(proc.returncode, 2, proc.stdout + proc.stderr)

    def test_an_allow_listed_mutant_that_dies_is_reported_and_fails(self) -> None:
        _, _, mutants, _ = ms.collect(self.toy.root)
        fp = next(m for m in mutants if m.id == "R-REQ/limit-moved").fingerprint
        self.toy.write(
            "checker/equivalent_mutants.toml",
            f'schema = 1\n[[equivalent]]\nid = "R-REQ/limit-moved"\nfingerprint = "{fp}"\n'
            'reason = "claimed equivalent, but the suite does kill it, so the claim is stale"\n',
        )
        # Not run by default (the fingerprint already guards the code under it), so only the audit finds a stale claim.
        self.assertEqual(self.toy.sweep().returncode, 0)
        proc = self.toy.sweep("--audit-equivalents")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("ALLOW-LIST ENTRIES THAT NOW DIE", proc.stdout)

    def test_a_red_control_stops_the_sweep(self) -> None:
        self.toy.write("checker/test_gate_proof.py", TOY_TESTS + "\n    def test_red(self):\n        self.fail('control')\n")
        proc = self.toy.sweep()
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("the unmutated control is not green", proc.stderr)

    def test_a_test_that_skips_itself_on_this_host_is_reported_and_is_not_a_red_control(self) -> None:
        self.toy.write("checker/test_gate_proof.py", TOY_TESTS + "\n    @unittest.skip('needs a file system this host does not have')\n    def test_elsewhere(self):\n        self.fail('never runs')\n")
        proc = subprocess.run(
            [sys.executable, "-B", str(SWEEP), "--root", str(self.toy.root), "--jobs", "2"],
            capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("1 test(s) skip themselves on this host and kill nothing here", proc.stderr)
        self.assertIn("test_elsewhere", proc.stderr)

    def test_a_mutant_only_a_skipped_test_could_kill_survives_and_fails_the_sweep(self) -> None:
        # The one test that asserts `too-big` is skipped: before it touches the checker, or after it has run the line.
        control = "\n    def test_control(self):\n        self.assertEqual(d.check(1), [])\n"
        negative = "\n    def test_negative_is_refused(self):\n        with self.assertRaises(d.PolicyError):\n            d.load(-1)\n"
        head = TOY_TESTS[: TOY_TESTS.index("    def test_control")]
        for label, body in {
            "skipped before touching the checker": "\n    @unittest.skip('cannot run here')\n    def test_too_big(self):\n        self.assertEqual(d.check(11), ['too-big'])\n",
            "skipped after reaching the line": "\n    def test_too_big(self):\n        found = d.check(11)\n        self.skipTest('gave up after the call')\n        self.assertEqual(found, ['too-big'])\n",
        }.items():
            with self.subTest(label):
                self.toy.write("checker/test_gate_proof.py", head + control.lstrip("\n") + body + negative)
                proc = self.toy.sweep()
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertIn("[R-REQ] R-REQ/limit-moved", proc.stdout)
                self.assertRegex(proc.stdout, r"R-REQ\s+yes\s+\d+\s+\d+\s+[1-9]")  # survivors in the required rule
                self.assertNotIn("[R-REQ] drop-raise:load#1", proc.stdout)  # what a running test does kill is still killed

    def test_a_test_with_a_subtest_that_skips_is_not_run_and_the_sweep_refuses(self) -> None:
        # unittest does not report a test as having run when one of its subtests skipped itself, so what that test would have
        # killed is unknown. The control refuses ("not run") instead of letting the sweep call mutants survived or killed.
        for label, body in {
            "every subtest skips": "\n    def test_parts(self):\n        for i in range(2):\n            with self.subTest(i):\n                self.skipTest('cannot here')\n",
            "one subtest skips": "\n    def test_parts(self):\n        for i in range(2):\n            with self.subTest(i):\n                if i:\n                    self.skipTest('cannot here')\n                self.assertEqual(d.check(1), [])\n",
        }.items():
            with self.subTest(label):
                self.toy.write("checker/test_gate_proof.py", TOY_TESTS + body)
                proc = self.toy.sweep()
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn("the unmutated control is not green", proc.stderr)
                self.assertRegex(proc.stderr, r"not run \[.*test_parts")

    def test_a_finding_code_no_rule_claims_stops_the_sweep(self) -> None:
        self.toy.write("checker/deps_check.py", TOY_CHECKER.replace('"seven"', '"seven"').replace("return [f.code", 'findings.append(Finding("new-rule", "r", "m"))\n    return [f.code'))
        proc = self.toy.sweep()
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("new-rule", proc.stderr)
        self.assertIn("claim", proc.stderr)

    def test_a_raise_in_a_function_no_rule_claims_stops_the_sweep(self) -> None:
        self.toy.write("checker/deps_check.py", TOY_CHECKER + "\n\ndef other(x):\n    if x:\n        raise PolicyError('x')\n")
        proc = self.toy.sweep()
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("'other'", proc.stderr)

    def test_a_curated_pattern_must_match_exactly_once_and_compile(self) -> None:
        for old, new, expect in (
            ("value", "value + 0", "occurs"),  # many times
            ("no such text", "x", "occurs 0 times"),
            ("if value > 10:", "if value > 10", "does not compile"),
        ):
            self.toy.write("checker/mutants.toml", TOY_MUTANTS.replace('old = "if value > 10:"', f'old = "{old}"').replace('new = "if value > 11:"', f'new = "{new}"'))
            proc = self.toy.sweep("--list")
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn(expect, proc.stderr)

    def test_list_runs_nothing_and_names_every_mutant_with_its_rule(self) -> None:
        proc = self.toy.sweep("--list")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for needle in ("drop-raise:load#1", "drop-finding:too-big:check#1", "drop-finding:seven:check#1", "R-REQ/limit-moved"):
            self.assertIn(needle, proc.stdout)
        self.assertIn("5 mutants over 2 rules", proc.stdout)
        only = self.toy.sweep("--list", "--rule", "R-OPT")
        self.assertIn("2 mutants over 2 rules", only.stdout)
        self.assertNotIn("R-REQ/limit-moved", only.stdout)
        self.assertEqual(self.toy.sweep("--list", "--rule", "NOPE").returncode, 2)

    def test_the_same_run_twice_prints_the_same_report_and_leaves_the_tree_alone(self) -> None:
        before = tree_state(self.toy.root)
        a = self.toy.sweep()
        b = self.toy.sweep()
        self.assertEqual(a.stdout, b.stdout)
        self.assertEqual(a.returncode, b.returncode)
        self.assertEqual(tree_state(self.toy.root), before, "the sweep wrote into the tree it was sweeping")
        self.assertFalse(list(self.toy.root.rglob("__pycache__")), "the sweep left bytecode behind")

    def test_a_sample_is_chosen_by_seed_and_marked_partial(self) -> None:
        a = self.toy.sweep("--sample", "2", "--seed", "3")
        b = self.toy.sweep("--sample", "2", "--seed", "3")
        self.assertEqual(a.stdout, b.stdout)
        self.assertIn("PARTIAL RUN", a.stdout)
        self.assertIn("2", a.stdout.split("total")[1].split()[0])

    def test_shards_together_are_the_whole_sweep_and_a_bad_shard_is_refused(self) -> None:
        seen: list[str] = []
        for k in range(2):
            proc = self.toy.sweep("--shard", f"{k}/2", "--list")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            seen += [line.split()[-1] for line in proc.stdout.splitlines() if "  " in line and line[0] != " " and not line.startswith(("rule", "5", "2", "3"))]
        whole = [line.split()[-1] for line in self.toy.sweep("--list").stdout.splitlines()[1:6]]
        self.assertEqual(sorted(seen), sorted(whole))
        self.assertEqual(len(set(seen)), 5)
        self.assertIn("PARTIAL RUN", self.toy.sweep("--shard", "0/2").stdout)
        for bad in ("2/2", "0/0", "x", "1", "-1/2", "1/2/3"):
            proc = self.toy.sweep("--shard", bad)
            self.assertEqual(proc.returncode, 2, bad)
            self.assertIn("--shard", proc.stderr)

    def test_a_line_no_test_reaches_survives_without_a_run(self) -> None:
        self.toy.write("checker/mutants.toml", TOY_MUTANTS + '\n[[mutant]]\nid = "R-REQ/clamp"\nrule = "R-REQ"\nold = "min(value, 100)"\nnew = "max(value, 100)"\n')
        proc = self.toy.sweep()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("unreached: no test executes the changed line", proc.stdout)


class RealTables(unittest.TestCase):
    """The committed tables against the committed checker: cheap, no cargo, and the reason a new rule cannot slip in."""

    def test_every_finding_code_and_every_raising_function_is_claimed_and_every_pattern_matches_once(self) -> None:
        idx, rules, mutants, equiv = ms.collect(REPO_ROOT)
        self.assertGreaterEqual(len({m.rule for m in mutants}), 10)
        required = {r.id for r in rules if r.required}
        for rule in ("DEP-1", "DEP-2", "DEP-4", "DEP-5", "DEP-6", "DEP-8", "DEP-9", "NATIVE", "CODEOWNERS", "OVERLAY"):
            self.assertIn(rule, required, f"{rule} must be a required rule")
            self.assertGreaterEqual(sum(m.rule == rule for m in mutants), 5, f"{rule} has too few mutants")
        for m in mutants:
            self.assertNotEqual(m.source, idx.src, m.id)
            compile(m.source, m.id, "exec")

    def test_an_unregistered_finding_code_is_refused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sweep-real-") as tmp:
            root = Path(tmp) / "r"
            for d in ("checker", "policy", "deny"):
                shutil.copytree(REPO_ROOT / d, root / d, ignore=shutil.ignore_patterns("__pycache__"))
            src = root / "checker" / "deps_check.py"
            text = src.read_text(encoding="utf-8")
            marker = '    if info.checksum != listed_checksum:'
            self.assertIn(marker, text)
            src.write_text(
                text.replace(marker, '    findings.append(Finding("brand-new-rule", rid, "x", crate))\n' + marker, 1), encoding="utf-8"
            )
            with self.assertRaises(ms.HarnessError) as ctx:
                ms.collect(root)
            self.assertIn("brand-new-rule", str(ctx.exception))

    def test_the_list_is_deterministic(self) -> None:
        def listing() -> str:
            buf = io.StringIO()
            _, rules, mutants, equiv = ms.collect(REPO_ROOT)
            ms.list_mutants(rules, mutants, equiv, out=buf)
            return buf.getvalue()

        self.assertEqual(listing(), listing())

    def test_the_allow_list_never_names_a_wildcard(self) -> None:
        path = REPO_ROOT / "checker" / ms.EQUIV_FILE
        if path.exists():
            for mid in ms.load_equivalents(path):
                self.assertFalse(any(c in mid for c in "*?[]{}"), mid)


if __name__ == "__main__":
    unittest.main()
