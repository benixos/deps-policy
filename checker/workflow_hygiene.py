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
  write-permission      `permissions: write-all` anywhere, or `<scope>: write` (contents, packages, id-token, pull-requests,
                        ... every GITHUB_TOKEN scope) in a workflow-level `permissions` block or in a job that is not a
                        release job. A release job is a job whose id is `release` or `publish`, alone or followed by `-`/`_`
                        and a suffix, in a workflow that has no untrusted trigger (`pull_request*`, `issue_comment`,
                        `issues`, `discussion*`, `fork`, `workflow_run`). `write-all` is refused even for a release job.
  missing-permissions   no workflow-level `permissions:` and a job without its own: the token gets the repository default
  swallowed-failure     `|| true`, `|| :` or `|| exit 0` or `set +e` in a `run:` script, or `continue-on-error: true`: the step
                        can no longer fail
  unpinned-action       a `uses:` that is not `owner/name[/path]@<40 lowercase hex>`. A local action (`./path`, no `..`) and a
                        `docker://image@sha256:<64 hex>` digest are accepted
  secrets-inherit       `secrets: inherit` (hands every secret of the caller to the called workflow)
  pipe-to-shell         `curl|wget ... | sh|bash|...` (also `sh <(curl ...)`, `bash -c "$(curl ...)"`) in a `run:` script

And, because a scan that cannot read a file must not pass it: `unreadable` (not UTF-8, over 1 MiB, cannot be read),
`symlink` (a symlinked workflow, `.github` or `.github/workflows` is never read through), `unparsed` (a form this scan does
not read, so it cannot vouch for it: a flow-style `jobs:`, job or `steps:` value or step (`{...}`, `[...]`), a YAML alias
(`*name`) or merge key (`<<:`), a `permissions:` value it does not recognise, a tab in the indentation).

This is a line scan with indentation, not a YAML parser. It is conservative: it prefers a false finding to a miss. It
does not look into composite actions (`action.yml`), and does not judge `${{ github.event.* }}` interpolated into a script, `persist-credentials`, self-hosted runners or `if: always()`.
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
MISSING_PERMISSIONS = "missing-permissions"
UNPINNED_ACTION = "unpinned-action"
SECRETS_INHERIT = "secrets-inherit"
PIPE_TO_SHELL = "pipe-to-shell"
UNREADABLE = "unreadable"
SYMLINK = "symlink"
UNPARSED = "unparsed"

# A job is a release job (the only place a write scope is expected) by its id alone, never by its display name, and only
# in a workflow that nobody outside the repository can trigger.
RELEASE_JOB = re.compile(r"(?:release|publish)(?:[-_].*)?", re.IGNORECASE)
_UNTRUSTED_TRIGGER = re.compile(
    r"(?<![\w-])(?:pull_request(?:_target|_review|_review_comment)?|issue_comment|issues|discussion(?:_comment)?|fork|workflow_run)(?![\w-])"
)
TOKEN_SCOPES = (
    "actions", "attestations", "checks", "contents", "deployments", "discussions", "id-token", "issues", "models",
    "packages", "pages", "pull-requests", "security-events", "statuses",
)

_PRT = re.compile(r"(?<![\w-])pull_request_target(?![\w-])")
_WRITE_SCOPE = re.compile(
    r"""(?<![\w-])["']?(""" + "|".join(TOKEN_SCOPES) + r""")["']?\s*:\s*["']?write["']?(?![\w-])""", re.IGNORECASE
)
_ALIAS = re.compile(r"(?:^|[\s:\[{,])\*[A-Za-z0-9_-]+")
_PINNED = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@\s]+)?@[0-9a-f]{40}")
_DOCKER_DIGEST = re.compile(r"docker://[^@\s]+@sha256:[0-9a-f]{64}")
_SET_PLUS_E = re.compile(r"(?<![\w-])set\s+(?:-\S+\s+)*(?:\+[A-Za-z]*e[A-Za-z]*|\+o\s+errexit)(?![\w-])")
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


def _blank_quotes(s: str) -> str:
    """``s`` with the inside of quoted strings replaced by spaces (so a `*` or a `:` in a string is not syntax)."""
    out, quote = [], ""
    for i, ch in enumerate(s):
        if quote:
            out.append(" " if ch != quote else ch)
            if ch == quote:
                quote = ""
        else:
            if ch in "\"'" and (i == 0 or s[i - 1] in " \t:[{,-"):
                quote = ch
            out.append(ch)
    return "".join(out)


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
        if _SET_PLUS_E.search(line):
            out.append(Finding(path, no, SWALLOWED_FAILURE, "`set +e` stops a failing command from failing the step; handle the failure explicitly"))
        if _PIPE_SHELL.search(line) or _SUBST_PROCESS.search(line) or _SUBST_COMMAND.search(line):
            out.append(Finding(path, no, PIPE_TO_SHELL, "a download is piped into a shell or interpreter; download, verify a checksum, then run"))


def _action_ok(value: str) -> bool:
    v = _unquote(value)
    local = v.startswith("./") and "@" not in v and ".." not in v.split("/") and " " not in v
    return bool(_PINNED.fullmatch(v) or _DOCKER_DIGEST.fullmatch(v) or local)


def scan_text(text: str, path: str = "workflow.yml") -> list[Finding]:
    """The findings in one workflow file's text, sorted."""
    out: list[Finding] = []
    top: str | None = None  # the current column-0 key
    job_col: int | None = None  # column of the job ids under `jobs:`
    job: str | None = None
    jobs_seen: dict[str, int] = {}  # job id -> line
    jobs_with_permissions: set[str] = set()
    top_permissions = False
    untrusted_trigger = False
    release_writes: list[tuple[int, str]] = []  # write scopes in a release job, refused if the workflow has an untrusted trigger
    perm_col: int | None = None  # a `permissions:` block is open: lines deeper than this column belong to it
    perm_job: str | None = None
    steps_col: int | None = None  # a `steps:` list is open
    step_indent: int | None = None  # the column of its items
    scalar_col: int | None = None  # a block or `run:` scalar is open: lines deeper than this column are its text
    scalar_run = False
    run_buf: list[tuple[int, str]] = []

    def flush() -> None:
        nonlocal scalar_col, scalar_run, run_buf
        if scalar_run:
            _scan_shell(path, run_buf, out)
        scalar_col, scalar_run, run_buf = None, False, []

    def write_scopes(no: int, where_job: str | None, fragment: str) -> None:
        for m in _WRITE_SCOPE.finditer(fragment):
            scope = m.group(1).lower()
            if where_job is not None and RELEASE_JOB.fullmatch(where_job):
                release_writes.append((no, f"`{scope}: write` for job `{where_job}`"))
            else:
                where = "the workflow" if where_job is None else f"job `{where_job}`"
                out.append(Finding(path, no, WRITE_PERMISSION, f"`{scope}: write` for {where}, which is not a release job"))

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
        if raw[indent:].startswith("\t"):
            out.append(Finding(path, no, UNPARSED, "a tab in the indentation (not valid YAML); refusing (fail closed)"))
        if _ALIAS.search(_blank_quotes(body)):
            out.append(Finding(path, no, UNPARSED, "a YAML alias (`*name`) hides what a value is; refusing (fail closed)"))
        rest, cols = _seq_prefix(body)
        col = indent + cols
        # A permissions block ends at the first line that is not deeper than its key.
        if perm_col is not None and indent <= perm_col:
            perm_col = None
        if perm_col is not None:
            write_scopes(no, perm_job, body)
        kv = _split_key(rest)
        if kv is not None and cols == 0 and indent == 0:
            top, job, job_col = kv[0], None, None
            steps_col = step_indent = None
        if top == "on":  # the trigger section only: a step's name or `if:` may mention a trigger
            if _PRT.search(body):
                out.append(Finding(path, no, PULL_REQUEST_TARGET, "a `pull_request_target` trigger runs fork code with the base repository's token and secrets"))
            if _UNTRUSTED_TRIGGER.search(body):
                untrusted_trigger = True
        if steps_col is not None:
            if indent < steps_col or (indent == steps_col and not cols):
                steps_col = step_indent = None
            elif cols and (step_indent is None or indent == step_indent):
                step_indent = indent
                if rest.startswith(("{", "[")):
                    out.append(Finding(path, no, UNPARSED, "a flow-style step (`{...}`, `[...]`) is not analysed; refusing (fail closed)"))
        if kv is None:
            continue
        key, value = kv
        value = _strip_comment(value)
        if key == "<<":
            out.append(Finding(path, no, UNPARSED, "a YAML merge key (`<<:`) hides what a mapping holds; refusing (fail closed)"))
        if cols == 0 and indent == 0:
            if key == "jobs" and value:
                out.append(Finding(path, no, UNPARSED, "flow-style `jobs:` is not analysed; refusing (fail closed)"))
            if key == "permissions":
                top_permissions = True
        elif top == "jobs" and not cols:
            if job_col is None:
                job_col = indent
            if indent == job_col:
                job = key
                jobs_seen.setdefault(key, no)
                if value:
                    out.append(Finding(path, no, UNPARSED, f"job `{key}` is not a block mapping; refusing (fail closed)"))
        if key == "steps" and top == "jobs":
            if value:
                out.append(Finding(path, no, UNPARSED, "a flow-style `steps:` value is not analysed; refusing (fail closed)"))
            else:
                steps_col, step_indent = col, None
        if key == "continue-on-error" and _unquote(value).lower() == "true":
            out.append(Finding(path, no, SWALLOWED_FAILURE, "`continue-on-error: true` lets the step fail without failing the job"))
        if key == "uses" and not _action_ok(value):
            out.append(Finding(path, no, UNPINNED_ACTION, f"`uses: {_unquote(value)}` is not pinned to a full 40-character commit SHA"))
        elif key == "secrets" and _unquote(value) == "inherit":
            out.append(Finding(path, no, SECRETS_INHERIT, "`secrets: inherit` passes every secret to the called workflow; list the ones it needs"))
        elif key == "permissions":
            scope = job if top == "jobs" else None
            if scope is not None:
                jobs_with_permissions.add(scope)
            v = _unquote(value)
            if v.lower() == "write-all":
                out.append(Finding(path, no, WRITE_PERMISSION, "`permissions: write-all`; grant the scopes the job needs"))
            elif v.lower() == "read-all":
                pass
            elif not value:
                perm_col, perm_job = col, scope
            elif value.startswith("{"):
                perm_col, perm_job = col, scope
                write_scopes(no, scope, value)
            else:
                out.append(Finding(path, no, UNPARSED, f"`permissions: {value}` is not a form this scan reads; refusing (fail closed)"))
        if key == "run":
            scalar_col, scalar_run = col, True
            if value and value[0] not in "|>":
                run_buf.append((no, value))
        elif value[:1] in ("|", ">"):
            scalar_col, scalar_run = col, False
    flush()
    if untrusted_trigger:
        out.extend(Finding(path, no, WRITE_PERMISSION, f"{what}: a release job is only exempt in a workflow nobody outside the repository can trigger") for no, what in release_writes)
    if not top_permissions:
        for name, no in jobs_seen.items():
            if name not in jobs_with_permissions:
                out.append(Finding(path, no, MISSING_PERMISSIONS, f"job `{name}` has no `permissions:` and the workflow has none: the token gets the repository default"))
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
