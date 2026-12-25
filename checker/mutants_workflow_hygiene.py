#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mutation check for workflow_hygiene.py: every mutant below must make checker/test_hygiene_workflows.py fail.

    python3 -I checker/mutants_workflow_hygiene.py          # prints one line per mutant, then "N mutants: K killed, S survived"

Each mutant is one textual change (``old`` must occur exactly once in ``file``, so a table that has gone stale after an edit
to the script is an error, not a silent pass) applied to a scratch copy of ``checker/`` and ``.github/``; the suite is then
run against the copy. Exit 0 only if every mutant was killed. Standard library only; it does not touch this checkout and
does not depend on any other test harness. It is not named ``test_*.py`` on purpose: it runs the suite once per mutant.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = "checker/workflow_hygiene.py"
CI = ".github/workflows/ci.yml"
SUITE = "test_hygiene_workflows.py"
PIN_GREP = "if bad=$(grep -rnE '^\\s*(-\\s*)?uses:' .github/workflows | grep -vE 'uses:\\s*[^@[:space:]]+@[0-9a-f]{40}(\\s|$)'); then"

# (name, file, old, new)
MUTANTS: list[tuple[str, str, str, str]] = [
    # pull-request-target
    ("trigger rule removed", SCRIPT, 'if _PRT.search(body):', "if False:"),
    ("trigger rule read on every line", SCRIPT, 'if top == "on":  #', "if True:  #"),
    ("trigger word boundary dropped", SCRIPT, '_PRT = re.compile(r"(?<![\\w-])pull_request_target(?![\\w-])")', '_PRT = re.compile(r"pull_request_target")'),
    # write-permission
    ("block scope scan removed", SCRIPT, "        if perm_col is not None:\n            write_scopes(no, perm_job, body)", "        pass"),
    ("write-all removed", SCRIPT, 'if v.lower() == "write-all":', "if False:"),
    ("write-all compared case-sensitively", SCRIPT, 'if v.lower() == "write-all":', 'if v == "write-all":'),
    ("flow scopes not read", SCRIPT, "                write_scopes(no, scope, value)", "                pass"),
    ("scope value compared case-sensitively", SCRIPT, '["\']?\\s*:\\s*["\']?write["\']?(?![\\w-])""", re.IGNORECASE', '["\']?\\s*:\\s*["\']?write["\']?(?![\\w-])"""'),
    ("only contents is a scope", SCRIPT, '"actions", "attestations", "checks", "contents", "deployments", "discussions", "id-token", "issues", "models",\n    "packages", "pages", "pull-requests", "security-events", "statuses",', '"contents",'),
    ("id-token is not a scope", SCRIPT, '"id-token", ', ""),
    ("release exemption removed", SCRIPT, 'RELEASE_JOB = re.compile(r"(?:release|publish)(?:[-_].*)?", re.IGNORECASE)', 'RELEASE_JOB = re.compile(r"(?!)")'),
    ("every job is a release job", SCRIPT, 'RELEASE_JOB = re.compile(r"(?:release|publish)(?:[-_].*)?", re.IGNORECASE)', 'RELEASE_JOB = re.compile(r".*")'),
    ("release prefix matches any suffix", SCRIPT, 'RELEASE_JOB = re.compile(r"(?:release|publish)(?:[-_].*)?", re.IGNORECASE)', 'RELEASE_JOB = re.compile(r"(?:release|publish).*", re.IGNORECASE)'),
    ("release exemption ignores the trigger", SCRIPT, "    if untrusted_trigger:\n        out.extend", "    if False:\n        out.extend"),
    ("untrusted trigger never seen", SCRIPT, "                untrusted_trigger = True", "                pass"),
    ("pull_request is not untrusted", SCRIPT, "pull_request(?:_target|_review|_review_comment)?|issue_comment", "pull_request_target|pull_request_review|pull_request_review_comment|issue_comment"),
    ("issue_comment is not untrusted", SCRIPT, "|issue_comment|", "|"),
    ("permissions block never ends", SCRIPT, "if perm_col is not None and indent <= perm_col:\n            perm_col = None", "if False:\n            perm_col = None"),
    ("read-all refused as unrecognised", SCRIPT, 'elif v.lower() == "read-all":\n                pass', "elif False:\n                pass"),
    # missing-permissions
    ("missing permissions not reported", SCRIPT, "    if not top_permissions:", "    if False:"),
    ("a top-level block does not count", SCRIPT, "                top_permissions = True", "                pass"),
    ("a job-level block does not count", SCRIPT, "                jobs_with_permissions.add(scope)", "                pass"),
    # swallowed-failure
    ("swallow rule removed", SCRIPT, "m = _SWALLOW.search(line)", "m = None"),
    ("`|| :` not read", SCRIPT, "|:(?=\\s|$|[;)&|}])", ""),
    ("`|| :;` not read", SCRIPT, "|:(?=\\s|$|[;)&|}])", "|:(?=\\s|$|[)&|}])"),
    ("`|| :)` not read", SCRIPT, "|:(?=\\s|$|[;)&|}])", "|:(?=\\s|$|[;&|}])"),
    ("`|| exit 0` not read", SCRIPT, "|exit\\s+0(?![\\w-])", ""),
    ("`|| true_x` read as true", SCRIPT, "true(?![\\w-])", "true"),
    ("comment lines scanned", SCRIPT, 'if not line or line.startswith("#"):', "if not line:"),
    ("line continuation not joined", SCRIPT, 'if s.endswith("\\\\"):', "if False:"),
    ("trailing pipe not joined", SCRIPT, 'if joined.endswith("|"):', "if False:"),
    ("set +e not read", SCRIPT, "if _SET_PLUS_E.search(line):", "if False:"),
    ("set +e after flags not read", SCRIPT, "set\\s+(?:-\\S+\\s+)*(?:", "set\\s+(?:"),
    ("continue-on-error not read", SCRIPT, 'if key == "continue-on-error" and', 'if False and'),
    ("continue-on-error read case-sensitively", SCRIPT, '_unquote(value).lower() == "true"', '_unquote(value) == "true"'),
    # unpinned-action
    ("pin rule removed", SCRIPT, 'if key == "uses" and not _action_ok(value):', 'if key == "uses" and False:'),
    ("short sha accepted", SCRIPT, "@[0-9a-f]{40}\")\n_DOCKER", "@[0-9a-f]{7,40}\")\n_DOCKER"),
    ("uppercase sha accepted", SCRIPT, "@[0-9a-f]{40}\")\n_DOCKER", "@[0-9a-fA-F]{40}\")\n_DOCKER"),
    ("empty owner accepted", SCRIPT, '_PINNED = re.compile(r"[A-Za-z0-9_.-]+/', '_PINNED = re.compile(r"[A-Za-z0-9_.-]*/'),
    ("empty name accepted", SCRIPT, "/[A-Za-z0-9_.-]+(?:/[^@\\s]+)?@", "/[A-Za-z0-9_.-]*(?:/[^@\\s]+)?@"),
    ("no slash needed", SCRIPT, '_PINNED = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@\\s]+)?@', '_PINNED = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?(?:/[^@\\s]+)?@'),
    ("docker tag accepted", SCRIPT, 'r"docker://[^@\\s]+@sha256:[0-9a-f]{64}"', 'r"docker://\\S+"'),
    ("local action refused", SCRIPT, 'local = v.startswith("./")', "local = False and v.startswith('./')"),
    ("`..` allowed in a local path", SCRIPT, ' and ".." not in v.split("/")', ""),
    ("a local path with a ref allowed", SCRIPT, 'and "@" not in v and', "and"),
    ("a local path with a space allowed", SCRIPT, ' and " " not in v', ""),
    # secrets-inherit
    ("secrets inherit removed", SCRIPT, 'elif key == "secrets" and _unquote(value) == "inherit":', "elif False:"),
    ("secrets inherit quotes not stripped", SCRIPT, 'elif key == "secrets" and _unquote(value) == "inherit":', 'elif key == "secrets" and value == "inherit":'),
    # pipe-to-shell
    ("pipe form removed", SCRIPT, "if _PIPE_SHELL.search(line) or _SUBST_PROCESS", "if _SUBST_PROCESS"),
    ("process substitution removed", SCRIPT, "or _SUBST_PROCESS.search(line) or", "or"),
    ("command substitution removed", SCRIPT, "or _SUBST_COMMAND.search(line):", "):"),
    ("interpreters other than shells removed", SCRIPT, "sh|bash|zsh|dash|ksh|python3?|perl|ruby|node)", "sh|bash|zsh|dash|ksh)"),
    ("`||` counted as a pipe", SCRIPT, "(?<!\\|)\\|(?!\\|)\\s*(?:sudo", "\\|\\s*(?:sudo"),
    ("sudo not skipped", SCRIPT, "(?:sudo(?:\\s+-\\S+)*\\s+)?(?:\\S*/)?\" + _SHELLS", "(?:\\S*/)?\" + _SHELLS"),
    ("a word that merely starts with sh is a shell", SCRIPT, '+ _SHELLS + r"(?![\\w.-])"', '+ _SHELLS + r""'),
    ("a semicolon no longer ends the download", SCRIPT, "[^;&\\n]*?(?<!\\|)", "[^\\n]*?(?<!\\|)"),
    # script text versus structure, flow style, aliases
    ("script text read as structure", SCRIPT, "if not stripped or indent > scalar_col:", "if False:"),
    ("block scalars that are not scripts read as structure", SCRIPT, 'elif value[:1] in ("|", ">"):\n            scalar_col, scalar_run = col, False', "elif False:\n            pass"),
    ("flow-style jobs accepted", SCRIPT, 'if key == "jobs" and value:', "if False:"),
    ("a flow-style job accepted", SCRIPT, "                if value:\n                    out.append(Finding(path, no, UNPARSED, f\"job `{key}`", "                if False:\n                    out.append(Finding(path, no, UNPARSED, f\"job `{key}`"),
    ("a flow-style steps value accepted", SCRIPT, "            if value:\n                out.append(Finding(path, no, UNPARSED, \"a flow-style `steps:`", "            if False:\n                out.append(Finding(path, no, UNPARSED, \"a flow-style `steps:`"),
    ("a flow-style step accepted", SCRIPT, 'if rest.startswith(("{", "[")):', "if False:"),
    ("only a brace is a flow step", SCRIPT, 'if rest.startswith(("{", "[")):', 'if rest.startswith("{"):'),
    ("only a bracket is a flow step", SCRIPT, 'if rest.startswith(("{", "[")):', 'if rest.startswith("["):'),
    ("steps never open", SCRIPT, "                steps_col, step_indent = col, None", "                pass"),
    ("steps never close", SCRIPT, "            if indent < steps_col or (indent == steps_col and not cols):\n                steps_col = step_indent = None", "            if False:\n                steps_col = step_indent = None"),
    ("an alias accepted", SCRIPT, "if _ALIAS.search(_blank_quotes(body)):", "if False:"),
    ("a quoted star is an alias", SCRIPT, "_ALIAS.search(_blank_quotes(body))", "_ALIAS.search(body)"),
    ("an alias in a flow collection accepted", SCRIPT, '_ALIAS = re.compile(r"(?:^|[\\s:\\[{,])', '_ALIAS = re.compile(r"(?:^|[\\s:])'),
    ("a merge key accepted", SCRIPT, 'if key == "<<":', "if False:"),
    ("an unrecognised permissions value reported under another rule", SCRIPT, "out.append(Finding(path, no, UNPARSED, f\"`permissions: {value}`", "out.append(Finding(path, no, WRITE_PERMISSION, f\"`permissions: {value}`"),
    ("a tab accepted", SCRIPT, 'if raw[indent:].startswith("\\t"):', "if False:"),
    # reading files
    ("a symlinked directory read through", SCRIPT, "if guarded.is_symlink():", "if False:"),
    ("a symlinked workflow read through", SCRIPT, "if p.is_symlink():", "if False:"),
    ("the size limit is off", SCRIPT, "if len(data) > MAX_BYTES:", "if False:"),
    ("the size limit is exclusive", SCRIPT, "if len(data) > MAX_BYTES:", "if len(data) >= MAX_BYTES:"),
    ("the size limit is one over", SCRIPT, "if len(data) > MAX_BYTES:", "if len(data) > MAX_BYTES + 1:"),
    ("undecodable bytes replaced", SCRIPT, 'data.decode("utf-8-sig")', 'data.decode("utf-8-sig", "replace")'),
    ("a byte order mark kept", SCRIPT, 'data.decode("utf-8-sig")', 'data.decode("utf-8")'),
    (".yaml ignored", SCRIPT, '(".yml", ".yaml")', '(".yml",)'),
    ("every file read", SCRIPT, 'if not name.lower().endswith((".yml", ".yaml")):\n            continue', "if False:\n            continue"),
    ("findings exit 0", SCRIPT, 'return EXIT_VIOLATIONS\n    print("workflow', 'return EXIT_OK\n    print("workflow'),
    ("a missing repository is clean", SCRIPT, "return EXIT_ERROR\n    total", "pass\n    total"),
    # the CI wiring
    ("the CI step is a no-op", CI, "run: python3 -I checker/workflow_hygiene.py --repo .", "run: 'true'"),
    ("the CI step scans nothing", CI, "run: python3 -I checker/workflow_hygiene.py --repo .", "run: python3 -I checker/workflow_hygiene.py --repo /nonexistent-x && true"),
    ("the pin check swallows a failure again", CI, PIN_GREP, 'bad=$(true || true); if [ -n "$bad" ]; then'),
]


def run(mutant: tuple[str, str, str, str]) -> tuple[bool, str]:
    name, file, old, new = mutant
    with tempfile.TemporaryDirectory(prefix="wfh-mutant-") as td:
        work = Path(td) / "w"
        shutil.copytree(ROOT / "checker", work / "checker", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / ".github", work / ".github")
        target = work / file
        text = target.read_text()
        if text.count(old) != 1:
            return False, f"STALE: the pattern occurs {text.count(old)} times in {file}"
        target.write_text(text.replace(old, new))
        proc = subprocess.run(
            [sys.executable, "-I", "-m", "unittest", "discover", "-s", str(work / "checker"), "-p", SUITE],
            capture_output=True, text=True, cwd=td, timeout=300,
        )
        return proc.returncode != 0, ""


def main() -> int:
    killed = survived = stale = 0
    for mutant in MUTANTS:
        ok, why = run(mutant)
        if why:
            stale += 1
            print(f"ERROR     {mutant[0]}: {why}")
        elif ok:
            killed += 1
            print(f"killed    {mutant[0]}")
        else:
            survived += 1
            print(f"SURVIVED  {mutant[0]}")
    print(f"{len(MUTANTS)} mutants: {killed} killed, {survived} survived, {stale} stale")
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())
