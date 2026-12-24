#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""mutation_sweep: prove that deleting or bending any rule of deps_check.py turns the gate-proof suite red.

Python 3.11+ standard library only. Nothing is ever mutated in place: the sweep copies ``checker/``, ``policy/`` and
``deny/`` into a scratch directory, applies ONE textual change to the scratch copy of ``deps_check.py``, runs the
gate-proof tests against it, and expects the run to FAIL (the mutant is "killed"). A mutant the suite lets through
"survives", which means a rule can be removed or bent without any test noticing: a missing gate-proof case.

Where the mutants come from
  * automatic, from the AST of deps_check.py: every ``raise PolicyError`` statement and every statement that adds a
    ``Finding`` (or a ratchet problem) is deleted, one at a time. That is "delete a rule" taken literally, so a rule
    added later is covered the moment it is written.
  * curated, in ``mutants.toml``: invert a comparison, move a threshold, drop a ``scan`` branch, narrow a constant.
    Each entry is one exact textual replacement that must match once.
Both kinds belong to a rule (``mutation_rules.toml``). A finding code, or a function with a mutation site, that no rule
claims stops the sweep (exit 2): a new rule has to be registered, and registering it is what gives it a mutant.

Making it fast: one traced run of the whole suite (also the unmutated control, which must be green) records which test
executed which line of deps_check.py. A mutant is then run only against the tests that executed the mutated line.
A line no test executes cannot be killed and is reported as a survivor without a run.

Exit codes: 0 every mutant of every rule marked ``required`` was killed (or is on the allow-list);
1 a required mutant survived, or the allow-list is stale; 2 the harness itself is wrong (control red, bad table).
"""
from __future__ import annotations

import argparse
import ast
import concurrent.futures
import dataclasses
import difflib
import hashlib
import json
import os
import queue
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_ROOT = HERE.parent
SOURCE_REL = "checker/deps_check.py"
RULES_FILE = "mutation_rules.toml"
MUTANTS_FILE = "mutants.toml"
EQUIV_FILE = "equivalent_mutants.toml"
# The gate-proof suite: what a mutant has to fail. The harness's own tests (test_mutation_harness.py) are not part of it.
SUITE_PATTERN = "test_gate_proof*.py"
COPIED_DIRS = ("checker", "policy", "deny")
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/#:-]*")
_WILDCARD_CHARS = "*?[]{}"

EXIT_OK, EXIT_SURVIVED, EXIT_HARNESS = 0, 1, 2


class HarnessError(Exception):
    """The sweep itself cannot be trusted (a red control, a table that no longer matches the code). Exit 2."""


# --------------------------------------------------------------------------- files copied to the scratch side

# Records which test executed which line of the file under mutation. Installed through PYTHONPATH for the traced run only.
SITECUSTOMIZE_SRC = '''\
import atexit, json, os, sys, uuid
_target = os.environ.get("DEPS_SWEEP_TARGET")
_covdir = os.environ.get("DEPS_SWEEP_COVDIR")
if _target and _covdir:
    _cov, _known = {}, {}
    def _is_target(fn):
        r = _known.get(fn)
        if r is None:
            r = _known[fn] = os.path.realpath(fn) == _target
        return r
    def _trace(frame, event, arg):
        if event != "call" or not _is_target(frame.f_code.co_filename):
            return None
        lines = _cov.setdefault(os.environ.get("DEPS_SWEEP_TEST", ""), set())
        lines.add(frame.f_lineno)
        def _local(frame, event, arg):
            if event == "line":
                lines.add(frame.f_lineno)
            return _local
        return _local
    def _dump():
        sys.settrace(None)
        doc = {t: sorted(v) for t, v in _cov.items() if t}
        if doc:
            with open(os.path.join(_covdir, uuid.uuid4().hex + ".json"), "w") as fh:
                json.dump(doc, fh)
    sys.settrace(_trace)
    atexit.register(_dump)
'''

# Runs the named tests in this process, tells the tracer which test is running, and writes one result per test.
RUNNER_SRC = '''\
import json, os, sys, time, unittest
out, ids = sys.argv[1], sys.argv[2:]
sys.path.insert(0, os.getcwd())
res = {}
try:
    import sitecustomize as _sc
except ImportError:
    _sc = None
class R(unittest.TextTestResult):
    def startTest(self, test):
        os.environ["DEPS_SWEEP_TEST"] = test.id()
        if _sc is not None and hasattr(_sc, "_trace"):
            sys.settrace(_sc._trace)  # a test that ended in a RecursionError switched the tracer off: switch it back on
        self._t0 = time.perf_counter()
        super().startTest(test)
    def _done(self, test, status):
        res[test.id()] = [status, round(time.perf_counter() - self._t0, 3)]
    def addSuccess(self, test): super().addSuccess(test); self._done(test, "ok")
    def addFailure(self, test, err): super().addFailure(test, err); self._done(test, "fail")
    def addError(self, test, err): super().addError(test, err); self._done(test, "fail")
    def addSkip(self, test, reason): super().addSkip(test, reason); self._done(test, "skip")
suite = unittest.defaultTestLoader.loadTestsFromNames(ids)
r = unittest.TextTestRunner(resultclass=R, verbosity=0, stream=sys.stderr).run(suite)
with open(out, "w") as fh:
    json.dump(res, fh)
sys.exit(0 if r.wasSuccessful() else 1)
'''

LIST_SRC = '''\
import sys, unittest
sys.path.insert(0, ".")
def flat(s):
    for t in s:
        if isinstance(t, unittest.TestSuite):
            yield from flat(t)
        else:
            yield t.id()
for i in sorted(set(flat(unittest.defaultTestLoader.discover(".", pattern=sys.argv[1])))):
    print(i)
'''


# --------------------------------------------------------------------------- data


@dataclasses.dataclass
class Rule:
    id: str
    title: str
    required: bool
    codes: list[str]
    functions: list[str]


@dataclasses.dataclass
class Mutant:
    id: str
    rule: str
    kind: str  # drop-finding | drop-raise | drop-problem | curated
    where: str  # the function, or "module"
    start: int  # first and last source line the change touches (1-based)
    end: int
    old: str
    new: str
    source: bytes  # the whole mutated source
    names: tuple[str, ...] = ()  # module-level names the changed statement defines (selection by use)
    module_level: bool = False
    hints: tuple[str, ...] = ()
    code: str = ""  # the finding code a drop-finding or a curated entry covers

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(f"{self.old}\n->\n{self.new}".encode()).hexdigest()[:12]


@dataclasses.dataclass
class Outcome:
    mutant: Mutant
    status: str  # killed | survived | equivalent | unreached
    detail: str = ""
    killed_by: str = ""


def _load(path: Path, what: str) -> dict:
    try:
        with path.open("rb") as fh:
            doc = tomllib.load(fh)
    except FileNotFoundError:
        raise HarnessError(f"{path}: {what} is missing") from None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, OSError) as exc:
        raise HarnessError(f"{path}: {exc}") from None
    if doc.get("schema") != 1:
        raise HarnessError(f"{path}: expected 'schema = 1'")
    return doc


def _only(table: dict, allowed: set[str], where: str) -> None:
    extra = set(table) - allowed
    if extra:
        raise HarnessError(f"{where}: unknown key(s) {sorted(extra)}")


def _need(table: dict, key: str, typ, where: str):
    val = table.get(key)
    if not isinstance(val, typ) or (typ is str and not val.strip()):
        raise HarnessError(f"{where}: '{key}' must be a non-empty {typ.__name__}")
    return val


def load_rules(path: Path) -> list[Rule]:
    doc = _load(path, "the rule table")
    _only(doc, {"schema", "rule"}, str(path))
    rules: list[Rule] = []
    seen_codes: dict[str, str] = {}
    seen_funcs: dict[str, str] = {}
    for i, r in enumerate(doc.get("rule", [])):
        where = f"{path.name} rule[{i}]"
        _only(r, {"id", "title", "required", "codes", "functions"}, where)
        rule = Rule(
            _need(r, "id", str, where),
            _need(r, "title", str, where),
            _need(r, "required", bool, where),
            list(r.get("codes", [])),
            list(r.get("functions", [])),
        )
        if any(x.id == rule.id for x in rules):
            raise HarnessError(f"{where}: duplicate rule id {rule.id!r}")
        for c in rule.codes:
            if c in seen_codes:
                raise HarnessError(f"{where}: finding code {c!r} is already claimed by {seen_codes[c]}")
            seen_codes[c] = rule.id
        for f in rule.functions:
            if f in seen_funcs:
                raise HarnessError(f"{where}: function {f!r} is already claimed by {seen_funcs[f]}")
            seen_funcs[f] = rule.id
        rules.append(rule)
    if not rules:
        raise HarnessError(f"{path}: no rules")
    return rules


# --------------------------------------------------------------------------- mutant generation


def _offsets(src: bytes) -> list[int]:
    out, pos = [0], 0
    for line in src.splitlines(keepends=True):
        pos += len(line)
        out.append(pos)
    return out


def _splice(src: bytes, a: int, b: int, repl: bytes) -> bytes:
    return src[:a] + repl + src[b:]


class _Index:
    """What the sweep needs to know about the source: functions, their spans, and module-level statements."""

    def __init__(self, src: bytes):
        self.src = src
        self.tree = ast.parse(src)
        self.offsets = _offsets(src)
        self.func_spans: list[tuple[int, int]] = []
        self.top: list[ast.stmt] = list(self.tree.body)
        for n in ast.walk(self.tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.func_spans.append((n.lineno, n.end_lineno or n.lineno))

    def abs(self, line: int, col: int) -> int:
        """A (line, utf-8 column) position as a byte offset."""
        return self.offsets[line - 1] + col

    def node_span(self, node: ast.AST) -> tuple[int, int]:
        return self.abs(node.lineno, node.col_offset), self.abs(node.end_lineno, node.end_col_offset)

    def in_function(self, line: int) -> bool:
        return any(a <= line <= b for a, b in self.func_spans)

    def top_stmt(self, line: int) -> ast.stmt | None:
        for s in self.top:
            if s.lineno <= line <= (s.end_lineno or s.lineno):
                return s
        return None

    def module_names(self, line_a: int, line_b: int) -> tuple[str, ...]:
        """The names the module-level statement(s) at these lines define (for selection by use)."""
        names: list[str] = []
        for ln in range(line_a, line_b + 1):
            s = self.top_stmt(ln)
            if isinstance(s, ast.Assign):
                names += [t.id for t in s.targets if isinstance(t, ast.Name)]
            elif isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name):
                names.append(s.target.id)
            elif isinstance(s, (ast.ClassDef, ast.FunctionDef)):
                names.append(s.name)
        return tuple(dict.fromkeys(names))

    def use_lines(self, names: tuple[str, ...]) -> set[int]:
        """Lines that read these names, following module-level assignments that are built from them."""
        wanted, done, lines = set(names), set(), set()
        while wanted - done:
            name = sorted(wanted - done)[0]
            done.add(name)
            for n in ast.walk(self.tree):
                if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load):
                    lines.add(n.lineno)
                    s = self.top_stmt(n.lineno)
                    if s is not None and not self.in_function(n.lineno):
                        wanted.update(self.module_names(n.lineno, n.lineno))
        return lines


def _walk(node: ast.AST, visit, func: str | None = None, cls: str | None = None) -> None:
    """Call ``visit(node, owner)`` for every node. ``owner`` is the outermost function (``Class.method`` for a method)."""
    for child in ast.iter_child_nodes(node):
        f, c = func, cls
        if func is None and isinstance(child, ast.ClassDef):
            c = child.name
        elif func is None and isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            f = f"{cls}.{child.name}" if cls else child.name
        visit(child, f or "module")
        _walk(child, visit, f, c)


def _finding_code(call: ast.AST) -> str | None:
    if (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Name)
        and call.func.id == "Finding"
        and call.args
        and isinstance(call.args[0], ast.Constant)
        and isinstance(call.args[0].value, str)
    ):
        return call.args[0].value
    return None


def source_finding_codes(idx: _Index) -> dict[str, list[str]]:
    """Every finding code the checker can emit, with the functions that emit it."""
    out: dict[str, list[str]] = {}

    def visit(n: ast.AST, func: str) -> None:
        code = _finding_code(n)
        if code is not None:
            out.setdefault(code, []).append(func)

    _walk(idx.tree, visit)
    return out


def build_auto_mutants(idx: _Index, rules: list[Rule]) -> list[Mutant]:
    by_code = {c: r.id for r in rules for c in r.codes}
    by_func = {f: r.id for r in rules for f in r.functions}
    found: list[tuple[str, str, str, ast.stmt, str]] = []  # kind, func, code, stmt, replacement

    def visit(n: ast.AST, func: str) -> None:
        if isinstance(n, ast.Raise) and isinstance(n.exc, ast.Call) and getattr(n.exc.func, "id", "") == "PolicyError":
            found.append(("drop-raise", func, "", n, "pass"))
        elif isinstance(n, ast.Expr) and isinstance(n.value, ast.Call):
            call = n.value
            if isinstance(call.func, ast.Attribute) and call.func.attr == "append" and call.args:
                code = _finding_code(call.args[0])
                if code is not None:
                    found.append(("drop-finding", func, code, n, "pass"))
                elif isinstance(call.func.value, ast.Name) and call.func.value.id == "problems":
                    found.append(("drop-problem", func, "", n, "pass"))
        elif isinstance(n, ast.Return) and isinstance(n.value, ast.List):
            codes = [c for c in map(_finding_code, n.value.elts) if c]
            if codes:
                found.append(("drop-finding", func, codes[0], n, "return []"))

    _walk(idx.tree, visit)
    seen: dict[str, int] = {}
    out: list[Mutant] = []
    for kind, func, code, stmt, repl in found:
        key = f"{kind}:{code}:{func}" if code else f"{kind}:{func}"
        seen[key] = seen.get(key, 0) + 1
        mid = f"{key}#{seen[key]}"
        if kind == "drop-finding":
            rule = by_code.get(code) or ""
            if not rule:
                raise HarnessError(f"finding code {code!r} (in {func}) is not claimed by any rule in {RULES_FILE}; register it")
        else:
            rule = by_func.get(func) or ""
            if not rule:
                raise HarnessError(f"function {func!r} has a {kind} site but is not claimed by any rule in {RULES_FILE}; register it")
        a, b = idx.node_span(stmt)
        old = idx.src[a:b].decode()
        out.append(
            Mutant(
                id=mid, rule=rule, kind=kind, where=func, start=stmt.lineno, end=stmt.end_lineno or stmt.lineno,
                old=old, new=repl, source=_splice(idx.src, a, b, repl.encode()), code=code,
            )
        )
    return out


def load_curated(path: Path, idx: _Index, rules: list[Rule], rel_source: str) -> list[Mutant]:
    doc = _load(path, "the mutant table")
    _only(doc, {"schema", "mutant"}, str(path))
    rule_ids = {r.id for r in rules}
    out: list[Mutant] = []
    ids: set[str] = set()
    text = idx.src.decode()
    for i, m in enumerate(doc.get("mutant", [])):
        where = f"{path.name} mutant[{i}]"
        _only(m, {"id", "rule", "old", "new", "note", "code", "tests"}, where)
        mid = _need(m, "id", str, where)
        if not _ID_RE.fullmatch(mid):
            raise HarnessError(f"{where}: id {mid!r} has characters outside [A-Za-z0-9._/#:-]")
        if mid in ids:
            raise HarnessError(f"{where}: duplicate mutant id {mid!r}")
        ids.add(mid)
        rule = _need(m, "rule", str, where)
        if rule not in rule_ids:
            raise HarnessError(f"{where} ({mid}): unknown rule {rule!r}")
        old, new = m.get("old"), m.get("new")
        if not isinstance(old, str) or not old or not isinstance(new, str) or old == new:
            raise HarnessError(f"{where} ({mid}): 'old' must be non-empty text and 'new' a different string")
        n = text.count(old)
        if n != 1:
            raise HarnessError(
                f"{where} ({mid}): 'old' occurs {n} times in {rel_source}; it must match exactly once "
                "(add surrounding text), so the table follows the code"
            )
        a = len(text[: text.index(old)].encode())
        b = a + len(old.encode())
        src = _splice(idx.src, a, b, new.encode())
        try:
            compile(src, rel_source, "exec")
        except SyntaxError as exc:
            raise HarnessError(f"{where} ({mid}): the mutant does not compile ({exc.msg}, line {exc.lineno})") from None
        start = idx.src[:a].count(b"\n") + 1
        end = start + old.count("\n")
        module_level = not idx.in_function(start)
        names = idx.module_names(start, end) if module_level else ()
        out.append(
            Mutant(
                id=mid, rule=rule, kind="curated", where="module" if module_level else "", start=start, end=end,
                old=old, new=new, source=src, names=names, module_level=module_level,
                hints=tuple(m.get("tests", [])), code=str(m.get("code", "")),
            )
        )
    return out


def load_equivalents(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    doc = _load(path, "the allow-list")
    _only(doc, {"schema", "equivalent"}, str(path))
    out: dict[str, dict] = {}
    for i, e in enumerate(doc.get("equivalent", [])):
        where = f"{path.name} equivalent[{i}]"
        _only(e, {"id", "reason", "fingerprint"}, where)
        mid = _need(e, "id", str, where)
        if any(c in mid for c in _WILDCARD_CHARS):
            raise HarnessError(f"{where}: id {mid!r} contains a wildcard character; list each equivalent mutant by its exact id")
        reason = _need(e, "reason", str, where)
        if len(reason.split()) < 6:
            raise HarnessError(f"{where} ({mid}): 'reason' must explain why no test could tell the mutant from the original")
        fp = _need(e, "fingerprint", str, where)
        if not re.fullmatch(r"[0-9a-f]{12}", fp):
            raise HarnessError(f"{where} ({mid}): 'fingerprint' must be the 12 hex digits `--list` prints for the mutant")
        if mid in out:
            raise HarnessError(f"{where}: duplicate id {mid!r}")
        out[mid] = {"reason": reason, "fingerprint": fp}
    return out


def collect(root: Path) -> tuple[_Index, list[Rule], list[Mutant], dict[str, dict]]:
    """Everything the sweep can say without running a test. Raises HarnessError when the tables and the code disagree."""
    src_path = root / SOURCE_REL
    idx = _Index(src_path.read_bytes())
    rules = load_rules(root / "checker" / RULES_FILE)
    auto = build_auto_mutants(idx, rules)
    curated = load_curated(root / "checker" / MUTANTS_FILE, idx, rules, SOURCE_REL)
    mutants = sorted(auto + curated, key=lambda m: (m.rule, m.id))
    clash = [m.id for m in mutants if [x.id for x in mutants].count(m.id) > 1]
    if clash:
        raise HarnessError(f"duplicate mutant id(s): {sorted(set(clash))}")
    emitted = source_finding_codes(idx)
    covered = {m.code for m in mutants if m.code}
    unclaimed = sorted(set(emitted) - {c for r in rules for c in r.codes})
    if unclaimed:
        raise HarnessError(
            f"finding code(s) {unclaimed} are emitted by {SOURCE_REL} but no rule in {RULES_FILE} claims them: "
            "register the code under its rule, and give it a mutant"
        )
    stale = sorted({c for r in rules for c in r.codes} - set(emitted))
    if stale:
        raise HarnessError(f"{RULES_FILE} claims finding code(s) {stale} that {SOURCE_REL} never emits; remove them")
    uncovered = sorted(set(emitted) - covered)
    if uncovered:
        raise HarnessError(f"finding code(s) {uncovered} have no mutant that removes them (add a curated entry with code = ...)")
    for r in rules:
        if not any(m.rule == r.id for m in mutants):
            raise HarnessError(f"rule {r.id} has no mutant; a rule the sweep cannot break is not proven")
    equiv = load_equivalents(root / "checker" / EQUIV_FILE)
    by_id = {m.id: m for m in mutants}
    for mid, e in equiv.items():
        if mid not in by_id:
            raise HarnessError(f"{EQUIV_FILE}: {mid!r} is not a mutant any more (the code or the table changed); remove or re-review it")
        if by_id[mid].fingerprint != e["fingerprint"]:
            raise HarnessError(
                f"{EQUIV_FILE}: {mid!r} was reviewed as {e['fingerprint']} but the mutant is now {by_id[mid].fingerprint}; "
                "the code under it changed, so the equivalence has to be judged again"
            )
    return idx, rules, mutants, equiv


def diff_of(idx: _Index, m: Mutant) -> str:
    a = idx.src.decode().splitlines(keepends=True)
    b = m.source.decode().splitlines(keepends=True)
    d = difflib.unified_diff(a, b, f"a/{SOURCE_REL}", f"b/{SOURCE_REL}", n=2)
    return "".join(d if d else ["(no textual difference)\n"])


# --------------------------------------------------------------------------- running


def _env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for k in ("DEPS_SWEEP_TARGET", "DEPS_SWEEP_COVDIR", "DEPS_SWEEP_TEST", "PYTHONPATH"):
        env.pop(k, None)
    env.update(extra or {})
    return env


def make_tree(root: Path, dest: Path) -> Path:
    for d in COPIED_DIRS:
        src = root / d
        if not src.is_dir():
            raise HarnessError(f"{src} is missing")
        shutil.copytree(src, dest / d, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return dest


class Sweep:
    def __init__(self, root: Path, jobs: int, timeout: int, scratch: Path, log):
        self.root, self.jobs, self.timeout, self.scratch, self.log = root, jobs, timeout, scratch, log
        self.control = make_tree(root, scratch / "control")
        (scratch / "_sweep").mkdir()
        (scratch / "_sweep" / "sitecustomize.py").write_text(SITECUSTOMIZE_SRC)
        (scratch / "_sweep" / "runner.py").write_text(RUNNER_SRC)
        (scratch / "_sweep" / "list.py").write_text(LIST_SRC)
        self.tests: list[str] = []
        self.lines: dict[str, set[int]] = {}  # test -> executed lines
        self.secs: dict[str, float] = {}

    # -- the control and the trace
    def list_tests(self) -> list[str]:
        proc = subprocess.run(
            [sys.executable, "-B", str(self.scratch / "_sweep" / "list.py"), SUITE_PATTERN],
            cwd=self.control / "checker", env=_env(), capture_output=True, text=True,
        )
        ids = [x for x in proc.stdout.split() if x]
        bad = [i for i in ids if "_FailedTest" in i]
        if proc.returncode != 0 or not ids or bad:
            raise HarnessError(f"cannot list the gate-proof tests:\n{proc.stdout[-600:]}\n{proc.stderr[-1200:]}")
        return ids

    def source_key(self) -> str:
        """What the recorded coverage is valid for: the checker and every gate-proof test file, byte for byte."""
        h = hashlib.sha256()
        for p in sorted((self.control / "checker").glob("*.py")):
            if p.name == "mutation_sweep.py" or p.name.startswith("test_mutation"):
                continue
            h.update(p.name.encode() + b"\0" + p.read_bytes() + b"\0")
        return h.hexdigest()

    def trace(self, ids: list[str], cache: Path | None = None) -> None:
        """Run every test once on the unmutated tree, tracing which lines each executes. This is the control.

        With a cache file the trace of an identical checker and suite is reused (a local convenience: the gate never
        passes one, so the control is always run)."""
        if cache is not None and cache.is_file():
            try:
                doc = json.loads(cache.read_text())
                if doc.get("key") == self.source_key() and sorted(doc["secs"]) == sorted(ids):
                    self.secs = {t: float(v) for t, v in doc["secs"].items()}
                    self.lines = {t: set(v) for t, v in doc["lines"].items()}
                    self.tests = sorted(ids)
                    self.log(f"control: reusing the recorded trace of {len(ids)} tests ({cache.name})")
                    return
            except (ValueError, KeyError, OSError):
                pass
        if shutil.which("cargo") is None:
            raise HarnessError("cargo is not on PATH: the gate-proof suite would skip, and a skipped control proves nothing")
        covdir = self.scratch / "cov"
        covdir.mkdir()
        results = self.scratch / "results"
        results.mkdir()
        shards = [ids[i :: self.jobs * 2] for i in range(self.jobs * 2)]
        shards = [s for s in shards if s]
        target = str((self.control / "checker" / "deps_check.py").resolve())
        env = _env(
            {
                "PYTHONPATH": str(self.scratch / "_sweep"),
                "DEPS_SWEEP_TARGET": target,
                "DEPS_SWEEP_COVDIR": str(covdir),
            }
        )

        def run(n: int) -> tuple[int, str]:
            proc = subprocess.run(
                [sys.executable, "-B", str(self.scratch / "_sweep" / "runner.py"), str(results / f"{n}.json"), *shards[n]],
                cwd=self.control / "checker", env=env, capture_output=True, text=True,
            )
            return proc.returncode, proc.stderr[-3000:]

        with concurrent.futures.ThreadPoolExecutor(self.jobs) as ex:
            outs = list(ex.map(run, range(len(shards))))
        res: dict[str, list] = {}
        for p in sorted(results.glob("*.json")):
            res.update(json.loads(p.read_text()))
        red = sorted(t for t, (s, _) in res.items() if s == "fail")
        skipped = sorted(t for t, (s, _) in res.items() if s == "skip")
        missing = sorted(set(ids) - set(res))
        if red or missing or any(rc not in (0, 1) for rc, _ in outs):
            tails = "\n".join(t for rc, t in outs if rc)
            raise HarnessError(f"the unmutated control is not green: failed {red[:5]}, not run {missing[:5]}\n{tails}")
        if skipped:
            # A test that skips itself where it cannot run (one that needs a case-insensitive file system, say) is no failure of
            # the control, but it kills nothing on this host, so say so. cargo missing is refused above: that would skip the lot.
            self.log(f"control: {len(skipped)} test(s) skip themselves on this host and kill nothing here: {skipped[:6]}")
        self.secs = {t: v[1] for t, v in res.items()}
        for p in sorted(covdir.glob("*.json")):
            for t, lines in json.loads(p.read_text()).items():
                self.lines.setdefault(t, set()).update(lines)
        self.tests = sorted(ids)
        self.log(f"control: {len(ids)} gate-proof tests green on the unmutated checker")
        if cache is not None:
            cache.write_text(json.dumps({"key": self.source_key(), "secs": self.secs, "lines": {t: sorted(v) for t, v in self.lines.items()}}))

    # -- selecting tests for a mutant
    def traced_tests(self, idx: _Index, m: Mutant) -> list[str]:
        """The tests that, in the traced control run, executed the changed line (or, for a module-level change, a line that
        reads the name it changes). Nothing else counts: no hint, no fallback to the whole suite. This is what decides whether
        a line is reached at all."""
        lines = set(range(m.start, m.end + 1))
        if m.module_level:
            lines = idx.use_lines(m.names) if m.names else set()  # it takes effect where the name is used, not defined
        return [t for t in self.tests if self.lines.get(t, set()) & lines]

    def tests_for(self, idx: _Index, m: Mutant) -> list[str]:
        """What to run against a mutant: the traced tests, fastest first, after any hinted ones."""
        hit = self.traced_tests(idx, m)
        if m.module_level and not hit:
            hit = list(self.tests)  # a heuristic by use: when it finds nothing, give the whole suite the chance
        hinted = [t for t in self.tests if any(h in t for h in m.hints)]
        order = {t: i for i, t in enumerate(hinted)}
        rest = sorted((t for t in hit if t not in order), key=lambda t: (self.secs.get(t, 0.0), t))
        return hinted + rest

    # -- one mutant
    def run_tests(self, tree: Path, ids: list[str]) -> tuple[bool, str]:
        """Run the tests in this tree, stop at the first failure. True when something failed (the mutant is killed).

        A run that takes far longer than the same tests took on the unmutated checker is a hang (a pattern that now
        backtracks forever, a loop that no longer ends): it is cut off and counts as a kill, as a hang would fail CI."""
        base = 30 + 5 * sum(max(self.secs.get(t, 1.0), 0.5) for t in ids)
        proc = None
        # A run that exceeds its limit is tried once more with four times the limit before it is called a hang, so a busy
        # machine does not turn a slow pass into a kill: the same inputs must give the same verdict on any machine.
        for attempt, limit in enumerate((min(self.timeout, base), min(self.timeout * 4, base * 4))):
            try:
                proc = subprocess.run(
                    [sys.executable, "-B", "-m", "unittest", "-f", *ids],
                    cwd=tree / "checker", env=_env(), capture_output=True, text=True, timeout=limit,
                )
                break
            except subprocess.TimeoutExpired:
                if attempt:
                    return True, f"hang: cut off twice, after {limit:.0f}s (a hang is a kill)"
        if proc.returncode == 0:
            return False, ""
        m = re.search(r"^(?:FAIL|ERROR): (\S+) \(([^)]+)\)", proc.stderr, re.M)
        return True, f"{m.group(2)}.{m.group(1)}" if m else "run failed"

    def run_mutant(self, idx: _Index, m: Mutant, tree: Path) -> Outcome:
        ids = self.tests_for(idx, m)
        unreached = not ids
        if unreached:
            # A trace can lose lines (a test that ends in a RecursionError switches Python's tracer off), so a line with no
            # recorded test is not taken on trust: the whole suite gets the chance to kill the mutant.
            ids = sorted(self.tests, key=lambda t: (self.secs.get(t, 0.0), t))
        target = tree / SOURCE_REL
        original = target.read_bytes()
        try:
            target.write_bytes(m.source)
            killed, by = self.run_tests(tree, ids)
            if not killed and m.module_level and len(ids) < len(self.tests):
                killed, by = self.run_tests(tree, self.tests)  # selection by use is a heuristic: confirm on the whole suite
            if not killed:
                if unreached:
                    return Outcome(m, "unreached", "no test executes the changed line (the whole suite passed)")
                return Outcome(m, "survived", f"{len(ids)} test(s) that execute the line all passed")
            return Outcome(m, "killed", killed_by=by)
        finally:
            target.write_bytes(original)

    def sweep(self, idx: _Index, mutants: list[Mutant]) -> list[Outcome]:
        trees: "queue.Queue[Path]" = queue.Queue()
        for i in range(self.jobs):
            trees.put(make_tree(self.root, self.scratch / f"w{i}"))

        def work(m: Mutant) -> Outcome:
            tree = trees.get()
            try:
                return self.run_mutant(idx, m, tree)
            finally:
                trees.put(tree)

        done = 0
        outs: list[Outcome] = []
        with concurrent.futures.ThreadPoolExecutor(self.jobs) as ex:
            for o in ex.map(work, mutants):
                outs.append(o)
                done += 1
                if done % 25 == 0:
                    self.log(f"  {done}/{len(mutants)} mutants run")
        return outs


# --------------------------------------------------------------------------- reporting


def report(rules: list[Rule], outs: list[Outcome], idx: _Index, equiv: dict[str, dict], full: bool, out=sys.stdout) -> int:
    stale_equiv = [o.mutant.id for o in outs if o.status == "killed" and o.mutant.id in equiv]
    for o in outs:
        if o.status == "survived" and o.mutant.id in equiv:  # a line no test reaches is never equivalent
            o.status = "equivalent"
    outs.sort(key=lambda o: (o.mutant.rule, o.mutant.id))
    print(f"{'rule':<14}{'req':<5}{'mutants':>8}{'killed':>8}{'survived':>9}{'equiv':>7}  title", file=out)
    exit_code = EXIT_OK
    for r in rules:
        mine = [o for o in outs if o.mutant.rule == r.id]
        if not mine:
            continue
        k = sum(o.status == "killed" for o in mine)
        s = sum(o.status in ("survived", "unreached") for o in mine)
        e = sum(o.status == "equivalent" for o in mine)
        print(f"{r.id:<14}{'yes' if r.required else 'no':<5}{len(mine):>8}{k:>8}{s:>9}{e:>7}  {r.title}", file=out)
        if s and r.required:
            exit_code = EXIT_SURVIVED
    total = len(outs)
    print(
        f"{'total':<19}{total:>8}{sum(o.status == 'killed' for o in outs):>8}"
        f"{sum(o.status in ('survived', 'unreached') for o in outs):>9}{sum(o.status == 'equivalent' for o in outs):>7}",
        file=out,
    )
    survivors = [o for o in outs if o.status in ("survived", "unreached")]
    if survivors:
        print("\nSURVIVORS (each one is a rule that can be removed or bent with no test failing):", file=out)
        req = {r.id: r.required for r in rules}
        for o in survivors:
            m = o.mutant
            print(f"\n[{m.rule}{'' if req[m.rule] else ' (not required)'}] {m.id}  (lines {m.start}-{m.end}, {o.status}: {o.detail})", file=out)
            print(f"fingerprint {m.fingerprint}", file=out)
            print(diff_of(idx, m), end="", file=out)
    if stale_equiv:
        print("\nALLOW-LIST ENTRIES THAT NOW DIE (no longer equivalent; remove them from equivalent_mutants.toml):", file=out)
        for mid in stale_equiv:
            print(f"  {mid}", file=out)
        exit_code = max(exit_code, EXIT_SURVIVED)
    if not full:
        print("\nPARTIAL RUN (a rule filter, a shard or a sample): this proves nothing about the mutants that were not run.", file=out)
    return exit_code


def list_mutants(rules: list[Rule], mutants: list[Mutant], equiv: dict[str, dict], out=sys.stdout) -> None:
    req = {r.id: r.required for r in rules}
    print(f"{'rule':<14}{'req':<5}{'lines':<11}{'fingerprint':<14}id", file=out)
    for m in mutants:
        span = f"{m.start}" if m.start == m.end else f"{m.start}-{m.end}"
        flag = "  (equivalent: allow-listed)" if m.id in equiv else ""
        print(f"{m.rule:<14}{'yes' if req[m.rule] else 'no':<5}{span:<11}{m.fingerprint:<14}{m.id}{flag}", file=out)
    per = {r.id: sum(m.rule == r.id for m in mutants) for r in rules}
    print(f"\n{len(mutants)} mutants over {len(rules)} rules: " + ", ".join(f"{k} {v}" for k, v in per.items()), file=out)


# --------------------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mutation_sweep.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=str(DEFAULT_ROOT), help="repository to sweep (default: this one)")
    ap.add_argument("--list", action="store_true", help="list every mutant with its rule and fingerprint, run nothing")
    ap.add_argument("--rule", action="append", default=[], metavar="ID", help="only this rule's mutants (repeatable), e.g. --rule DEP-4")
    ap.add_argument("--mutant", action="append", default=[], metavar="ID", help="only this mutant (repeatable): to re-run a survivor after adding a test")
    ap.add_argument("--jobs", type=int, default=min(os.cpu_count() or 2, 8), help="parallel workers (default: min(cpus, 8))")
    ap.add_argument("--timeout", type=int, default=1800, help="upper bound in seconds for one mutant's tests (the real limit is 30s plus 5x their time on the unmutated checker)")
    ap.add_argument("--shard", metavar="K/N", help="only shard K of N (K from 0): every N-th mutant in id order, so N runs together cover them all (CI runs the shards side by side)")
    ap.add_argument("--sample", type=int, metavar="N", help="run only N mutants, chosen with --seed (a quick local look, not the gate)")
    ap.add_argument("--seed", type=int, default=0, help="seed for --sample (default 0); the same seed picks the same mutants")
    ap.add_argument("--show-diff", action="store_true", help="with --list, print each mutant's diff")
    ap.add_argument("--quiet", action="store_true", help="no progress lines on stderr")
    ap.add_argument("--killers", action="store_true", help="after the report, print which test killed each killed mutant (the first to fail; it can differ between runs)")
    ap.add_argument("--coverage-cache", metavar="FILE", help="reuse (or write) the traced control run in FILE while the checker and the tests are byte-identical; local use only")
    ap.add_argument("--only-equivalents", action="store_true", help="run only the allow-listed mutants (implies --audit-equivalents): the audit on its own")
    ap.add_argument("--audit-equivalents", action="store_true", help="also run the allow-listed mutants, to find an entry the suite now kills")
    args = ap.parse_args(argv)
    if args.jobs < 1 or args.timeout < 1 or (args.sample is not None and args.sample < 1):
        print("error: --jobs, --timeout and --sample must be positive", file=sys.stderr)
        return EXIT_HARNESS
    root = Path(args.root).resolve()
    log = (lambda *_: None) if args.quiet else (lambda s: print(s, file=sys.stderr, flush=True))
    try:
        idx, rules, mutants, equiv = collect(root)
        known = {r.id for r in rules}
        unknown = sorted(set(args.rule) - known)
        if unknown:
            raise HarnessError(f"unknown rule(s) {unknown}; known: {sorted(known)}")
        if args.only_equivalents:
            args.audit_equivalents = True
        chosen = [m for m in mutants if (not args.only_equivalents or m.id in equiv) and (not args.rule or m.rule in args.rule) and (not args.mutant or m.id in args.mutant)]
        missing = sorted(set(args.mutant) - {m.id for m in mutants})
        if missing:
            raise HarnessError(f"unknown mutant id(s) {missing}")
        shard = None
        if args.shard is not None:
            m = re.fullmatch(r"(\d+)/(\d+)", args.shard)
            if not m or int(m.group(2)) < 1 or int(m.group(1)) >= int(m.group(2)):
                raise HarnessError(f"--shard {args.shard!r}: use K/N with 0 <= K < N, for example 0/4")
            shard = (int(m.group(1)), int(m.group(2)))
            chosen = [m_ for i, m_ in enumerate(sorted(chosen, key=lambda x: x.id)) if i % shard[1] == shard[0]]
            chosen.sort(key=lambda x: (x.rule, x.id))
        if args.sample is not None and args.sample < len(chosen):
            picked = set(random.Random(args.seed).sample([m.id for m in chosen], args.sample))
            chosen = [m for m in chosen if m.id in picked]
        full = not args.rule and not args.mutant and args.sample is None and shard is None and not args.only_equivalents
        if args.list:
            list_mutants(rules, chosen, equiv)
            if args.show_diff:
                for m in chosen:
                    print(f"\n--- {m.id}\n{diff_of(idx, m)}", end="")
            return EXIT_OK
        started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="deps-sweep-") as tmp:
            scratch = Path(tmp).resolve()
            sw = Sweep(root, args.jobs, args.timeout, scratch, log)
            cache = Path(args.coverage_cache).resolve() if args.coverage_cache else None
            if cache is not None and root in cache.parents:
                raise HarnessError("--coverage-cache must be outside the tree being swept")
            sw.trace(sw.list_tests(), cache)
            # An allow-listed mutant is not run by default, so check without running it that some test reaches its line: a
            # line no test executes is untested, not equivalent, and listing it would hide that.
            unreached = sorted(m.id for m in chosen if m.id in equiv and not sw.traced_tests(idx, m))
            if unreached:
                raise HarnessError(
                    f"{EQUIV_FILE} lists {unreached}, but no test executes the changed line(s): that is a missing test, not an "
                    "equivalent mutant. Write the test (or remove the dead code) and drop the entry"
                )
            to_run = [m for m in chosen if args.audit_equivalents or m.id not in equiv]
            running = {m.id for m in to_run}
            log(f"running {len(to_run)} mutants on {args.jobs} workers ({len(chosen) - len(to_run)} allow-listed as equivalent, not run)")
            outs = sw.sweep(idx, to_run)
            outs += [Outcome(m, "equivalent", "allow-listed; not run") for m in chosen if m.id not in running]
        code = report(rules, outs, idx, equiv, full)
        if args.killers:
            print("\nKILLED BY:")
            for o in outs:
                if o.status == "killed":
                    print(f"  {o.mutant.id}  <-  {o.killed_by}")
        log(f"elapsed {time.monotonic() - started:.0f}s")
        return code
    except HarnessError as exc:
        print(f"harness error: {exc}", file=sys.stderr)
        return EXIT_HARNESS


if __name__ == "__main__":
    sys.exit(main())
