#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""workflow_hygiene: flag dangerous patterns in .github/workflows/*.yml (and *.yaml) of one or more repositories.

Python 3.11+ standard library only; offline; reads nothing but the workflow files. Run it as `python3 -I`: the files it
reads are untrusted.

    python3 -I checker/workflow_hygiene.py [--repo DIR]...        (default: the current directory)

Exit codes follow deps_check.py: 0 clean, 1 findings, 2 the invocation is malformed (a --repo that is not a directory).

Rules (each finding is `path:line: [rule] message`):

  pull-request-target   a `pull_request_target` trigger in the `on:` section (it runs with the base
                        repository's secrets and a write token against code from a fork)
  write-permission      `permissions: write-all` anywhere, or `contents: write` in a workflow-level `permissions` block
                        or in a job whose id is not a release job (`release` or `publish`, alone or followed by `-`/`_`
                        and a suffix). `write-all` is refused even for a release job: name the scope.
  swallowed-failure     `|| true`, `|| :` or `|| exit 0` in a `run:` script: the step can no longer fail
  unpinned-action       a `uses:` that is not `owner/name[/path]@<40 lowercase hex>`. A local action (`./path`) and a
                        `docker://image@sha256:<64 hex>` digest are accepted
  secrets-inherit       `secrets: inherit` (hands every secret of the caller to the called workflow)
  pipe-to-shell         `curl|wget ... | sh|bash|...` (also `sh <(curl ...)`, `bash -c "$(curl ...)"`) in a `run:` script

And, because a scan that cannot read a file must not pass it: `unreadable` (not UTF-8, over 1 MiB, cannot be read),
`symlink` (a symlinked workflow, `.github` or `.github/workflows` is never read through), `unparsed` (flow-style `jobs:`,
or a `permissions:` value this scan does not recognise, such as a YAML alias).

This is a line scan with indentation, not a YAML parser. It is conservative: it prefers a false finding to a miss. It
does not look into composite actions (`action.yml`), does not follow YAML anchors, aliases or merge keys, and does not
judge `continue-on-error`, `set +e`, `if: always()` or the other write scopes (`packages`, `pull-requests`, `id-token`).
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

EXIT_OK = 0
EXIT_VIOLATIONS = 1
EXIT_ERROR = 2

MAX_BYTES = 1 << 20

PULL_REQUEST_TARGET = "pull-request-target"
WRITE_PERMISSION = "write-permission"
SWALLOWED_FAILURE = "swallowed-failure"
UNPINNED_ACTION = "unpinned-action"
SECRETS_INHERIT = "secrets-inherit"
PIPE_TO_SHELL = "pipe-to-shell"
UNREADABLE = "unreadable"
SYMLINK = "symlink"
UNPARSED = "unparsed"

# A job is a release job (the only place `contents: write` is expected) by its id alone, never by its display name.
RELEASE_JOB = re.compile(r"(?:release|publish)(?:[-_].*)?", re.IGNORECASE)

_PRT = re.compile(r"(?<![\w-])pull_request_target(?![\w-])")
_CONTENTS_WRITE = re.compile(r"""(?<![\w-])["']?contents["']?\s*:\s*["']?write["']?(?![\w-])""", re.IGNORECASE)
_PINNED = re.compile(r"[^@\s]+@[0-9a-f]{40}")
_DOCKER_DIGEST = re.compile(r"docker://[^@\s]+@sha256:[0-9a-f]{64}")
_LOCAL = re.compile(r"\./[^@\s]*")
_SWALLOW = re.compile(r"(?<!\|)\|\|\s*(?:true(?![\w-])|:(?=\s|$|[;)&|}])|exit\s+0(?![\w-]))")
_SHELLS = r"(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby|node)"
_PIPE_SHELL = re.compile(
    r"(?<![\w-])(?:curl|wget)(?![\w-])[^;&\n]*?(?<!\|)\|(?!\|)\s*(?:sudo(?:\s+-\S+)*\s+)?(?:\S*/)?" + _SHELLS + r"(?![\w.-])"
)
_SUBST_PROCESS = re.compile(r"(?<![\w-])(?:sh|bash|zsh|dash|ksh|source|\.)\s+(?:-\S+\s+)*<\(\s*(?:curl|wget)(?![\w-])")
_SUBST_COMMAND = re.compile(r"""(?<![\w-])(?:sh|bash|zsh|dash|ksh|eval)\s+(?:-\S+\s+)*["']?\$\(\s*(?:curl|wget)(?![\w-])""")


@dataclass(frozen=True, order=True)
class Finding:
    path: str
    line: int
    rule: str
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: [{self.rule}] {self.message}"


def _strip_comment(s: str) -> str:
    """Drop a YAML comment: a `#` at the start or after whitespace, outside quotes."""
    quote = ""
    for i, ch in enumerate(s):
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "\"'" and (i == 0 or s[i - 1] in " \t:[{,-"):
            quote = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
    return s.rstrip()


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def _split_key(text: str) -> tuple[str, str] | None:
    """`key: value` -> (key, value) when `text` is a mapping entry (a colon followed by a space or the end, outside quotes)."""
    quote = ""
    for i, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "\"'" and i == 0:
            quote = ch
        elif ch == ":" and (i + 1 == len(text) or text[i + 1] in " \t"):
            return _unquote(text[:i]), text[i + 1 :].strip()
    return None


def _seq_prefix(text: str) -> tuple[str, int]:
    """Strip leading `- ` markers; return the rest and how many columns they took."""
    cols = 0
    while text.startswith("- ") or text == "-":
        step = 2 if text.startswith("- ") else 1
        rest = text[step:]
        stripped = rest.lstrip(" ")
        cols += step + (len(rest) - len(stripped))
        text = stripped
    return text, cols


def _shell_lines(buf: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Join the physical lines of a `run:` script into the logical lines a shell reads (a trailing `\\` or `|` continues)."""
    out: list[tuple[int, str]] = []
    cur: list[str] = []
    start = 0
    for no, raw in buf:
        s = raw.strip()
        if not cur:
            start = no
        if s.endswith("\\"):
            cur.append(s[:-1].rstrip())
            continue
        cur.append(s)
        joined = " ".join(c for c in cur if c)
        cur = []
        if joined.endswith("|"):  # `cmd |` and `cmd ||` continue on the next line
            cur = [joined]
            continue
        out.append((start, joined))
    if cur:
        out.append((start, " ".join(c for c in cur if c)))
    return out


def _scan_shell(path: str, buf: list[tuple[int, str]], out: list[Finding]) -> None:
    for no, line in _shell_lines(buf):
        if not line or line.startswith("#"):
            continue
        m = _SWALLOW.search(line)
        if m:
            out.append(Finding(path, no, SWALLOWED_FAILURE, f"`{m.group(0).strip()}` swallows a failing command; handle the failure explicitly"))
        if _PIPE_SHELL.search(line) or _SUBST_PROCESS.search(line) or _SUBST_COMMAND.search(line):
            out.append(Finding(path, no, PIPE_TO_SHELL, "a download is piped into a shell or interpreter; download, verify a checksum, then run"))


def _action_ok(value: str) -> bool:
    v = _unquote(value)
    return bool(_PINNED.fullmatch(v) or _DOCKER_DIGEST.fullmatch(v) or _LOCAL.fullmatch(v))


def scan_text(text: str, path: str = "workflow.yml") -> list[Finding]:
    """The findings in one workflow file's text, sorted."""
    out: list[Finding] = []
    top: str | None = None  # the current column-0 key
    job_col: int | None = None  # column of the job ids under `jobs:`
    job: str | None = None
    perm_col: int | None = None  # a `permissions:` block is open: lines deeper than this column belong to it
    perm_job: str | None = None
    scalar_col: int | None = None  # a block or `run:` scalar is open: lines deeper than this column are its text
    scalar_run = False
    run_buf: list[tuple[int, str]] = []

    def flush() -> None:
        nonlocal scalar_col, scalar_run, run_buf
        if scalar_run:
            _scan_shell(path, run_buf, out)
        scalar_col, scalar_run, run_buf = None, False, []

    for no, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        indent = len(raw) - len(raw.lstrip(" "))
        if scalar_col is not None:
            if not stripped or indent > scalar_col:
                if scalar_run and stripped:
                    run_buf.append((no, raw))
                continue
            flush()
        body = _strip_comment(raw[indent:])
        if not body or body.startswith("---") or body == "...":
            continue
        if raw[indent:].startswith("\t") or "\t" in raw[:indent]:
            out.append(Finding(path, no, UNPARSED, "a tab in the indentation (not valid YAML); refusing (fail closed)"))
        rest, cols = _seq_prefix(body)
        col = indent + cols
        # A permissions block ends at the first line that is not deeper than its key.
        if perm_col is not None and indent <= perm_col:
            perm_col = None
        if perm_col is not None and _CONTENTS_WRITE.search(body):
            if perm_job is None or not RELEASE_JOB.fullmatch(perm_job):
                where = "the workflow" if perm_job is None else f"job `{perm_job}`"
                out.append(Finding(path, no, WRITE_PERMISSION, f"`contents: write` for {where}, which is not a release job"))
        kv = _split_key(rest)
        if kv is not None and cols == 0 and indent == 0:
            top, job, job_col = kv[0], None, None
        if top == "on" and _PRT.search(body):  # the trigger section only: a step's name or `if:` may mention it
            out.append(Finding(path, no, PULL_REQUEST_TARGET, "a `pull_request_target` trigger runs fork code with the base repository's token and secrets"))
        if kv is None:
            continue
        key, value = kv
        value = _strip_comment(value)
        if cols == 0 and indent == 0:
            if key == "jobs" and value:
                out.append(Finding(path, no, UNPARSED, "flow-style `jobs:` is not analysed; refusing (fail closed)"))
        elif top == "jobs" and not cols:
            if job_col is None:
                job_col = indent
            if indent == job_col:
                job = key
        if key == "uses" and not _action_ok(value):
            out.append(Finding(path, no, UNPINNED_ACTION, f"`uses: {_unquote(value)}` is not pinned to a full 40-character commit SHA"))
        elif key == "secrets" and _unquote(value) == "inherit":
            out.append(Finding(path, no, SECRETS_INHERIT, "`secrets: inherit` passes every secret to the called workflow; list the ones it needs"))
        elif key == "permissions":
            scope = job if top == "jobs" else None
            v = _unquote(value)
            if v.lower() == "write-all":
                out.append(Finding(path, no, WRITE_PERMISSION, "`permissions: write-all`; grant the scopes the job needs"))
            elif v.lower() == "read-all":
                pass
            elif not value:
                perm_col, perm_job = col, scope
            elif value.startswith("{"):
                perm_col, perm_job = col, scope
                if _CONTENTS_WRITE.search(value) and (scope is None or not RELEASE_JOB.fullmatch(scope)):
                    where = "the workflow" if scope is None else f"job `{scope}`"
                    out.append(Finding(path, no, WRITE_PERMISSION, f"`contents: write` for {where}, which is not a release job"))
            else:
                out.append(Finding(path, no, UNPARSED, f"`permissions: {value}` is not a form this scan reads; refusing (fail closed)"))
        if key == "run":
            scalar_col, scalar_run = col, True
            if value and value[0] not in "|>":
                run_buf.append((no, value))
        elif value[:1] in ("|", ">"):
            scalar_col, scalar_run = col, False
    flush()
    return sorted(set(out))


def _read(path: Path) -> tuple[str | None, str | None]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        return None, f"cannot be read ({exc.strerror or type(exc).__name__}); refusing (fail closed)"
    if len(data) > MAX_BYTES:
        return None, f"is over {MAX_BYTES} bytes; refusing (fail closed)"
    try:
        return data.decode("utf-8-sig"), None
    except UnicodeDecodeError:
        return None, "is not valid UTF-8; refusing (fail closed)"


def scan_repo(repo: Path) -> list[Finding]:
    """The findings in every workflow file of ``repo``. A repository with no `.github/workflows` has none."""
    out: list[Finding] = []
    github = repo / ".github"
    flows = github / "workflows"
    for guarded in (github, flows):
        if guarded.is_symlink():
            rel = guarded.relative_to(repo).as_posix()
            out.append(Finding(rel, 0, SYMLINK, f"{rel} is a symlink and is never read through; refusing (fail closed)"))
            return sorted(out)
    if not flows.is_dir():
        return out
    try:
        names = sorted(os.listdir(flows))
    except OSError as exc:
        return [Finding(".github/workflows", 0, UNREADABLE, f"cannot be listed ({exc.strerror or type(exc).__name__}); refusing (fail closed)")]
    for name in names:
        if not name.lower().endswith((".yml", ".yaml")):
            continue
        rel = f".github/workflows/{name}"
        p = flows / name
        if p.is_symlink():
            out.append(Finding(rel, 0, SYMLINK, "a symlinked workflow is never read through; refusing (fail closed)"))
            continue
        if not p.is_file():
            continue
        text, problem = _read(p)
        if text is None:
            out.append(Finding(rel, 0, UNREADABLE, problem or "cannot be read"))
            continue
        out.extend(scan_text(text, rel))
    return sorted(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Flag dangerous patterns in .github/workflows of a repository.")
    ap.add_argument("--repo", action="append", default=None, metavar="DIR", help="a repository to scan (repeatable; default: .)")
    args = ap.parse_args(argv)
    repos = [Path(r) for r in (args.repo or ["."])]
    for r in repos:
        if not r.is_dir():
            print(f"error: --repo {r} is not a directory", file=sys.stderr)
            return EXIT_ERROR
    total = 0
    for r in repos:
        found = scan_repo(r)
        total += len(found)
        label = f"{r}: " if len(repos) > 1 else ""
        for f in found:
            print(f"{label}{f}")
    if total:
        print(f"{total} workflow hygiene finding(s)", file=sys.stderr)
        return EXIT_VIOLATIONS
    print("workflow hygiene: clean")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
