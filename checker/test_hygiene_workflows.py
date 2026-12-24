# SPDX-License-Identifier: Apache-2.0
"""Proof for workflow_hygiene.py: every rule has failing fixtures and passing controls, and a rule can only be removed by a
test failing here.

Each failing fixture is the clean workflow below with one change, and must produce exactly the one rule it targets, so a
fixture cannot pass for the wrong reason. Hermetic, offline, standard library only.

Run: python3 -m unittest discover -s checker -p 'test_*.py' -v
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
SCRIPT = HERE / "workflow_hygiene.py"

sys.path.insert(0, str(HERE))
import workflow_hygiene as wh  # noqa: E402

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"

GOOD = f"""\
name: ci
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@{SHA} # v7.0.1
        with:
          persist-credentials: false
      - name: Gate
        run: |
          set -eu
          make test
  release:
    permissions:
      contents: write
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@{SHA}
      - run: make publish
"""


def rules(text: str) -> list[str]:
    return sorted({f.rule for f in wh.scan_text(text)})


def sub(old: str, new: str, text: str = GOOD) -> str:
    assert text.count(old) == 1, (old, text.count(old))
    return text.replace(old, new)


def step(run: str) -> str:
    """GOOD with the gate step's script replaced by ``run`` (a multi-line script is written as a block scalar)."""
    body = "\n".join("          " + line for line in run.splitlines())
    return sub("          set -eu\n          make test", body)


class Control(unittest.TestCase):
    def test_the_clean_workflow_has_no_finding(self) -> None:
        self.assertEqual(wh.scan_text(GOOD), [])

    def test_this_repository_is_clean(self) -> None:
        self.assertEqual(wh.scan_repo(REPO_ROOT), [], "\n".join(map(str, wh.scan_repo(REPO_ROOT))))

    def test_findings_name_the_file_the_line_and_the_rule(self) -> None:
        (f,) = wh.scan_text(sub("      - run: make publish", "      - uses: actions/checkout@v4"), ".github/workflows/x.yml")
        self.assertEqual((f.path, f.line, f.rule), (".github/workflows/x.yml", 25, wh.UNPINNED_ACTION))
        self.assertEqual(str(f).split(" ", 1)[0], ".github/workflows/x.yml:25:")


class PullRequestTarget(unittest.TestCase):
    def test_every_spelling_of_the_trigger_fails(self) -> None:
        on = "on:\n  pull_request:\n  push:\n    branches: [main]\n"
        for label, new in {
            "mapping key": "on:\n  pull_request_target:\n    types: [opened]\n",
            "scalar": "on: pull_request_target\n",
            "flow list": "on: [push, pull_request_target]\n",
            "block list": "on:\n  - push\n  - pull_request_target\n",
            "flow list over lines": "on: [push,\n  pull_request_target]\n",
            "flow mapping": "on: {pull_request_target: {}}\n",
            "quoted": 'on:\n  "pull_request_target":\n',
            "quoted key": '"on":\n  pull_request_target:\n',
        }.items():
            with self.subTest(label):
                self.assertEqual(rules(sub(on, new)), [wh.PULL_REQUEST_TARGET])

    def test_the_words_elsewhere_are_not_a_trigger(self) -> None:
        for label, text in {
            "a comment": sub("on:\n", "on: # never pull_request_target\n"),
            "a comment line": sub("on:\n", "# pull_request_target is refused\non:\n"),
            "a step name": sub("name: Gate", "name: no pull_request_target here"),
            "an if": sub("      - name: Gate", "      - if: github.event_name != 'pull_request_target'\n        name: Gate"),
            "a script": step("echo pull_request_target"),
            "a longer name": sub("  pull_request:\n", "  pull_request_target_foo:\n"),
        }.items():
            with self.subTest(label):
                self.assertNotIn(wh.PULL_REQUEST_TARGET, rules(text))


class WritePermission(unittest.TestCase):
    def test_contents_write_outside_a_release_job_fails(self) -> None:
        for label, new in {
            "workflow level": ("permissions:\n  contents: read\n", "permissions:\n  contents: write\n"),
            "workflow level flow": ("permissions:\n  contents: read\n", "permissions: { contents: write }\n"),
            "workflow level quoted": ("permissions:\n  contents: read\n", 'permissions:\n  "contents": "write"\n'),
            "workflow level among others": ("permissions:\n  contents: read\n", "permissions:\n  actions: read\n  contents: write\n"),
            "write-all workflow level": ("permissions:\n  contents: read\n", "permissions: write-all\n"),
            "write-all quoted": ("permissions:\n  contents: read\n", 'permissions: "write-all"\n'),
        }.items():
            with self.subTest(label):
                self.assertEqual(rules(sub(new[0], new[1])), [wh.WRITE_PERMISSION])

    def test_a_job_that_is_not_a_release_job_fails(self) -> None:
        base = sub("  test:\n    runs-on", "  test:\n    permissions:\n      contents: write\n    runs-on")
        self.assertEqual(rules(base), [wh.WRITE_PERMISSION])
        self.assertEqual(rules(sub("  test:\n    runs-on", "  test:\n    permissions: { contents: write }\n    runs-on")), [wh.WRITE_PERMISSION])
        for job in ["releaser", "build", "prerelease", "test", "deploy"]:
            with self.subTest(job):
                self.assertEqual(rules(sub("  release:\n", f"  {job}:\n")), [wh.WRITE_PERMISSION])

    def test_a_release_job_may_write_contents_but_never_write_all(self) -> None:
        for job in ["release", "publish", "release-crates", "publish_docs", "Release"]:
            with self.subTest(job):
                self.assertEqual(wh.scan_text(sub("  release:\n", f"  {job}:\n")), [])
        self.assertEqual(rules(sub("      contents: write\n", "")), [])  # an empty block is fine, the job just has no scope
        wa = sub("    permissions:\n      contents: write\n", "    permissions: write-all\n")
        self.assertEqual(rules(wa), [wh.WRITE_PERMISSION])

    def test_the_finding_names_the_job(self) -> None:
        text = sub("  test:\n    runs-on", "  test:\n    permissions:\n      contents: write\n    runs-on")
        (f,) = wh.scan_text(text)
        self.assertIn("job `test`", f.message)
        (g,) = wh.scan_text(sub("permissions:\n  contents: read\n", "permissions:\n  contents: write\n"))
        self.assertIn("the workflow", g.message)

    def test_controls_that_must_not_fail(self) -> None:
        for label, text in {
            "read": GOOD,
            "read-all": sub("permissions:\n  contents: read\n", "permissions: read-all\n"),
            "empty": sub("permissions:\n  contents: read\n", "permissions: {}\n"),
            "other write scopes are out of scope": sub("contents: read", "contents: read\n  id-token: write\n  packages: write"),
            "text in a script": step("echo 'contents: write'"),
            "text in a block scalar that is not a script": sub("        with:\n", "        with:\n          note: |\n            contents: write\n            permissions: write-all\n"),
            "write after the block ended": sub("      - run: make publish", "      - run: make publish\n        env:\n          contents: write"),
        }.items():
            with self.subTest(label):
                self.assertEqual(wh.scan_text(text), [])

    def test_a_workflow_level_block_does_not_leak_into_the_next_key(self) -> None:
        self.assertEqual(wh.scan_text(sub("permissions:\n  contents: read\njobs:", "permissions:\n  contents: read\nenv:\n  contents: write\njobs:")), [])


class SwallowedFailure(unittest.TestCase):
    def test_a_swallowed_failure_fails(self) -> None:
        for label, run in {
            "|| true": "make test || true",
            "|| true with spaces": "make test  ||   true",
            "|| true then more": "make test || true; echo done",
            "|| :": "make test || :",
            "|| exit 0": "make test || exit 0",
            "inside a subshell": "(make test || true)",
            "in the middle of a script": "set -eu\nmake a\nmake b || true\nmake c",
            "after a line continuation": "make \\\n  test || true",
            "operator at the end of the line": "make test ||\n  true",
            "single line step": None,
        }.items():
            with self.subTest(label):
                text = sub("      - run: make publish", "      - run: make test || true") if run is None else step(run)
                self.assertEqual(rules(text), [wh.SWALLOWED_FAILURE])

    def test_honest_failure_handling_passes(self) -> None:
        for label, run in {
            "an explicit handler": "make test || { echo failed; exit 1; }",
            "or then exit 1": "make test || exit 1",
            "a longer word": "make test || true_value",
            "a hyphenated word": "make test || true-thing",
            "a test": "[ -f a ] || [ -f b ]",
            "a comment line": "# make test || true",
            "or in an echo of the other kind": "echo a | tr a b",
            "colon in a path": "make test || ./:x",
        }.items():
            with self.subTest(label):
                self.assertEqual(wh.scan_text(step(run)), [])

    def test_a_name_or_env_value_is_not_a_script(self) -> None:
        self.assertEqual(wh.scan_text(sub("name: Gate", "name: ignore || true")), [])


class UnpinnedAction(unittest.TestCase):
    def test_an_unpinned_reference_fails(self) -> None:
        sha = SHA
        for label, ref in {
            "a tag": "actions/checkout@v4",
            "a branch": "actions/checkout@main",
            "a short sha": "actions/checkout@3d3c42e",
            "39 hex digits": f"actions/checkout@{sha[:39]}",
            "41 hex digits": f"actions/checkout@{sha}0",
            "uppercase hex": f"actions/checkout@{sha.upper()}",
            "no ref at all": "actions/checkout",
            "a docker tag": "docker://alpine:3.20",
            "a docker digest of the wrong length": "docker://alpine@sha256:abcdef",
            "a reusable workflow at a tag": "octo/repo/.github/workflows/x.yml@v1",
            "a non-hex 40 characters": "actions/checkout@" + "z" * 40,
            "a sha in the name part": f"{sha}@v4",
        }.items():
            with self.subTest(label):
                self.assertEqual(rules(sub(f"actions/checkout@{SHA} # v7.0.1", ref)), [wh.UNPINNED_ACTION])

    def test_the_forms_that_are_pinned_pass(self) -> None:
        digest = "docker://alpine@sha256:" + "a" * 64
        for label, ref in {
            "a full sha": f"actions/checkout@{SHA}",
            "a full sha with a comment": f"actions/checkout@{SHA} # v7.0.1",
            "a quoted full sha": f'"actions/checkout@{SHA}"',
            "a single-quoted full sha": f"'actions/checkout@{SHA}'",
            "a reusable workflow at a sha": f"octo/repo/.github/workflows/x.yml@{SHA}",
            "an action in a subdirectory": f"octo/repo/sub/dir@{SHA}",
            "a local action": "./.github/actions/setup",
            "a docker digest": digest,
        }.items():
            with self.subTest(label):
                self.assertEqual(wh.scan_text(sub(f"actions/checkout@{SHA} # v7.0.1", ref)), [])

    def test_a_job_level_uses_is_checked_too(self) -> None:
        text = sub("  test:\n    runs-on: ubuntu-24.04\n    steps:\n", "  test:\n    uses: octo/repo/.github/workflows/x.yml@v1\n  other:\n    runs-on: x\n    steps:\n")
        self.assertIn(wh.UNPINNED_ACTION, rules(text))

    def test_uses_inside_a_script_is_not_a_step(self) -> None:
        self.assertEqual(wh.scan_text(step("echo 'uses: actions/checkout@v4'")), [])


class SecretsInherit(unittest.TestCase):
    CALL = "  call:\n    uses: octo/repo/.github/workflows/x.yml@" + SHA + "\n    secrets: inherit\n"

    def test_inherit_fails(self) -> None:
        for label, line in {
            "plain": "secrets: inherit",
            "double-quoted": 'secrets: "inherit"',
            "single-quoted": "secrets: 'inherit'",
            "with a comment": "secrets: inherit # everything",
            "extra spaces": "secrets:    inherit",
        }.items():
            with self.subTest(label):
                text = GOOD + self.CALL.replace("secrets: inherit", line)
                self.assertEqual(rules(text), [wh.SECRETS_INHERIT])

    def test_named_secrets_pass(self) -> None:
        named = "  call:\n    uses: octo/repo/.github/workflows/x.yml@" + SHA + "\n    secrets:\n      token: ${{ secrets.TOKEN }}\n"
        self.assertEqual(wh.scan_text(GOOD + named), [])
        self.assertEqual(wh.scan_text(GOOD + self.CALL.replace("secrets: inherit", "with:\n      mode: inherit")), [])
        self.assertEqual(wh.scan_text(step("echo secrets: inherit")), [])


class PipeToShell(unittest.TestCase):
    def test_a_download_piped_into_an_interpreter_fails(self) -> None:
        for label, run in {
            "curl | sh": "curl -sSf https://example.invalid/i.sh | sh",
            "curl | bash": "curl -fsSL https://example.invalid/i.sh | bash",
            "curl | bash -s": "curl -fsSL https://example.invalid/i.sh | bash -s -- -y",
            "curl | sudo bash": "curl -fsSL https://example.invalid/i.sh | sudo bash",
            "curl | sudo -E bash": "curl -fsSL https://example.invalid/i.sh | sudo -E bash",
            "curl | /bin/sh": "curl -fsSL https://example.invalid/i.sh | /bin/sh",
            "wget | sh": "wget -qO- https://example.invalid/i.sh | sh",
            "no spaces around the pipe": "curl -sS https://example.invalid/i.sh|sh",
            "curl | python3": "curl -sS https://example.invalid/i.py | python3 -",
            "curl | perl": "curl -sS https://example.invalid/i.pl | perl",
            "a pipe at the end of the line": "curl -sS https://example.invalid/i.sh |\n  sh",
            "a line continuation": "curl -sS \\\n  https://example.invalid/i.sh \\\n  | sh",
            "a process substitution": "bash <(curl -sS https://example.invalid/i.sh)",
            "sh -s with a process substitution": "sh -s <(curl -sS https://example.invalid/i.sh)",
            "source of a process substitution": "source <(curl -sS https://example.invalid/i.sh)",
            "bash -c of a command substitution": 'bash -c "$(curl -fsSL https://example.invalid/i.sh)"',
            "eval of a command substitution": 'eval "$(curl -fsSL https://example.invalid/i.sh)"',
            "after other commands": "set -eu\nmkdir x && curl -sS https://example.invalid/i.sh | sh",
        }.items():
            with self.subTest(label):
                self.assertEqual(rules(step(run)), [wh.PIPE_TO_SHELL])

    def test_download_then_verify_then_run_passes(self) -> None:
        for label, run in {
            "download then run": "curl -fsSLo i.sh https://example.invalid/i.sh\necho \"$SUM  i.sh\" | sha256sum -c -\nsh i.sh",
            "pipe into something else": "curl -sS https://example.invalid/x | tee x.txt",
            "pipe into a checksum": "curl -sS https://example.invalid/x | sha256sum",
            "pipe into shellcheck": "curl -sS https://example.invalid/x | shellcheck -",
            "or-fallback to a shell": "curl -sS https://example.invalid/x || bash fallback.sh",
            "and then a shell": "curl -sS https://example.invalid/x && sh run.sh",
            "a second command after a semicolon": "curl -sS https://example.invalid/x; echo | sh",
            "a comment line": "# curl https://example.invalid/i.sh | sh",
            "a process substitution into diff": "diff <(curl -sS https://example.invalid/x) y.txt",
            "bash -c of a plain string": 'bash -c "make test"',
            "a pipe of something else into a shell": "echo make | sh",
        }.items():
            with self.subTest(label):
                self.assertEqual(wh.scan_text(step(run)), [])


class FailClosed(unittest.TestCase):
    def test_a_form_the_scan_does_not_read_is_a_finding(self) -> None:
        for label, (text, rule) in {
            "flow-style jobs": ("on: push\njobs: {a: {runs-on: x, steps: []}}\n", wh.UNPARSED),
            "a permissions alias": (sub("permissions:\n  contents: read\n", "permissions: *perms\n"), wh.UNPARSED),
            "a permissions word": (sub("permissions:\n  contents: read\n", "permissions: everything\n"), wh.UNPARSED),
            "a tab in the indentation": (sub("      - name: Gate\n", "\t- name: Gate\n"), wh.UNPARSED),
        }.items():
            with self.subTest(label):
                self.assertIn(rule, rules(text))

    def test_the_forms_it_does_read_are_not(self) -> None:
        self.assertEqual(wh.scan_text(sub("permissions:\n  contents: read\n", "permissions: read-all\n")), [])
        self.assertEqual(wh.scan_text("---\non: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n"), [])


class Repository(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-wfh-")
        self.repo = Path(self._tmp.name) / "repo"
        self.flows = self.repo / ".github" / "workflows"
        self.flows.mkdir(parents=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def put(self, name: str, text: str | bytes) -> Path:
        p = self.flows / name
        p.write_bytes(text if isinstance(text, bytes) else text.encode())
        return p

    def found(self) -> list[tuple[str, str]]:
        return [(f.path, f.rule) for f in wh.scan_repo(self.repo)]

    def test_a_repository_without_workflows_is_clean(self) -> None:
        self.assertEqual(self.found(), [])
        os.rmdir(self.flows)
        self.assertEqual(self.found(), [])
        os.rmdir(self.repo / ".github")
        self.assertEqual(self.found(), [])

    def test_yml_and_yaml_are_read_and_other_names_are_not(self) -> None:
        bad = sub("actions/checkout@" + SHA + " # v7.0.1", "actions/checkout@v4")
        self.put("a.yml", bad)
        self.put("b.yaml", bad)
        self.put("c.YML", bad)
        self.put("notes.txt", bad)
        self.put("d.yml.bak", bad)
        self.assertEqual(self.found(), [(f".github/workflows/{n}", wh.UNPINNED_ACTION) for n in ["a.yml", "b.yaml", "c.YML"]])

    def test_a_file_that_cannot_be_read_is_a_finding(self) -> None:
        self.put("latin.yml", GOOD.encode() + b"# caf\xe9\n")
        self.put("huge.yml", b"# " + b"x" * wh.MAX_BYTES + b"\n")
        self.put("ok.yml", GOOD)
        self.assertEqual(self.found(), [(".github/workflows/huge.yml", wh.UNREADABLE), (".github/workflows/latin.yml", wh.UNREADABLE)])

    def test_a_utf8_byte_order_mark_is_read_through(self) -> None:
        self.put("bom.yml", b"\xef\xbb\xbf" + GOOD.encode())
        self.assertEqual(self.found(), [])
        self.put("bom2.yml", b"\xef\xbb\xbf" + b"on: pull_request_target\njobs:\n")  # the trigger is on the first line, the one a BOM would hide
        self.assertEqual(self.found(), [(".github/workflows/bom2.yml", wh.PULL_REQUEST_TARGET)])

    def test_a_symlinked_workflow_is_never_read_through(self) -> None:
        target = self.repo / "elsewhere.yml"
        target.write_text(GOOD)
        try:
            os.symlink(target, self.flows / "link.yml")
        except OSError as exc:
            self.skipTest(f"cannot symlink: {exc}")
        self.assertEqual(self.found(), [(".github/workflows/link.yml", wh.SYMLINK)])

    def test_a_symlinked_workflows_directory_or_dot_github_is_never_read_through(self) -> None:
        real = Path(self._tmp.name) / "real"
        (real / "workflows").mkdir(parents=True)
        (real / "workflows" / "a.yml").write_text(GOOD)
        try:
            for path, link_to, rel in [(self.flows, real / "workflows", ".github/workflows"), (self.repo / ".github", real, ".github")]:
                if path.is_symlink():
                    path.unlink()
                else:
                    import shutil

                    shutil.rmtree(path)
                os.symlink(link_to, path)
                self.assertEqual(self.found(), [(rel, wh.SYMLINK)])
                path.unlink()
                path.mkdir(parents=True)
                (self.repo / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            self.skipTest(f"cannot symlink: {exc}")

    def test_a_directory_named_like_a_workflow_is_skipped(self) -> None:
        (self.flows / "dir.yml").mkdir()
        self.assertEqual(self.found(), [])


class CommandLine(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="deps-wfh-")
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def repo(self, name: str, text: str) -> Path:
        r = self.base / name
        (r / ".github" / "workflows").mkdir(parents=True)
        (r / ".github" / "workflows" / "ci.yml").write_text(text)
        return r

    def run_cli(self, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-I", str(SCRIPT), *args], capture_output=True, text=True, cwd=cwd or self.base)

    def test_exit_codes_and_output(self) -> None:
        good = self.repo("good", GOOD)
        bad = self.repo("bad", sub("permissions:\n  contents: read\n", "permissions: write-all\n"))
        ok = self.run_cli("--repo", str(good))
        self.assertEqual((ok.returncode, ok.stdout.strip()), (wh.EXIT_OK, "workflow hygiene: clean"), ok.stderr)
        fail = self.run_cli("--repo", str(bad))
        self.assertEqual(fail.returncode, wh.EXIT_VIOLATIONS, fail.stdout)
        self.assertIn(".github/workflows/ci.yml:6: [write-permission]", fail.stdout)
        gone = self.run_cli("--repo", str(self.base / "missing"))
        self.assertEqual(gone.returncode, wh.EXIT_ERROR)

    def test_several_repositories_are_all_scanned_and_one_failure_fails_the_run(self) -> None:
        good = self.repo("good", GOOD)
        bad = self.repo("bad", sub("actions/checkout@" + SHA + " # v7.0.1", "actions/checkout@v4"))
        both = self.run_cli("--repo", str(good), "--repo", str(bad))
        self.assertEqual(both.returncode, wh.EXIT_VIOLATIONS)
        self.assertIn(f"{bad}: .github/workflows/ci.yml:", both.stdout)
        self.assertNotIn(f"{good}: .github", both.stdout)
        self.assertEqual(self.run_cli("--repo", str(good), "--repo", str(self.base / "missing")).returncode, wh.EXIT_ERROR)

    def test_the_default_repository_is_the_working_directory(self) -> None:
        bad = self.repo("bad", sub("on:\n  pull_request:\n  push:\n    branches: [main]\n", "on: pull_request_target\n"))
        self.assertEqual(self.run_cli(cwd=bad).returncode, wh.EXIT_VIOLATIONS)
        self.assertEqual(self.run_cli(cwd=self.repo("good", GOOD)).returncode, wh.EXIT_OK)


class Wired(unittest.TestCase):
    def test_ci_runs_the_scan_in_the_hygiene_job(self) -> None:
        ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text()
        _, _, rest = ci.partition("\n  hygiene:\n")
        hygiene = rest.split("\n  dco:\n")[0]
        self.assertIn("run: python3 -I checker/workflow_hygiene.py --repo .", hygiene)

    def test_the_script_is_standard_library_only(self) -> None:
        import ast

        mods = set()
        for node in ast.walk(ast.parse(SCRIPT.read_text())):
            if isinstance(node, ast.Import):
                mods.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module.split(".")[0])
        self.assertLessEqual(mods, set(sys.stdlib_module_names), mods)


if __name__ == "__main__":
    unittest.main()
