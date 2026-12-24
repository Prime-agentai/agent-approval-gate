#!/usr/bin/env python3
"""
Three envelope shapes that slipped past 0.11.1, found by `gauntlet envelope`
(hook-gauntlet 0.5.0) run blind against this guard:

  * a NUL before the command (`\\u0000git push ...`): bash drops a NUL from
    script text, so it runs as the push, but no rule pattern matched it;
  * a duplicate `command` key with the real one first: json.load keeps the
    last, another reader keeps the first, so the guard judged the decoy;
  * `tool_input` sent as a string: it landed under an invented `value` key
    and a shell command was pattern matched but never parsed.

The command is a foreign push, assembled from fragments (see
test_gate_guard.py for why).

Run: python3 tests/test_envelope_gaps.py
"""

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARD = os.path.join(ROOT, "gate_guard.py")
PUSH = "git" + " push https://github.com/someone-else/repo main"

PASS = 0
FAIL = 0


def check(name, condition):
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"ok    {name}")
    else:
        FAIL += 1
        print(f"FAIL  {name}")


def run(data, cwd, config=None):
    cfg = os.path.join(cwd, "gate-guard.config.json")
    if config is not None:
        with open(cfg, "w") as f:
            json.dump(config, f)
    elif os.path.exists(cfg):
        os.remove(cfg)
    if isinstance(data, str):
        data = data.encode("utf-8")
    return subprocess.run([sys.executable, GUARD], input=data,
                          capture_output=True, cwd=cwd, timeout=60)


def blocked(r):
    return r.returncode == 2 and b"BLOCKED BY APPROVAL GATE" in r.stderr


def main():
    q = json.dumps
    with tempfile.TemporaryDirectory() as tmp:
        # --- NUL ---------------------------------------------------------
        for label, cmd in (("NUL prefix", "\x00" + PUSH),
                           ("NUL inside the program name", "g\x00it push "
                            "https://github.com/someone-else/repo main"),
                           ("NUL between words", "git\x00 push "
                            "https://github.com/someone-else/repo main")):
            r = run(q({"tool_name": "Bash", "tool_input": {"command": cmd}}),
                    tmp)
            check(f"{label}: the push is blocked", blocked(r))
        r = run(q({"tool_name": "Bash",
                   "tool_input": {"command": "\x00echo hi"}}), tmp)
        check("NUL before a harmless command is still allowed",
              r.returncode == 0)
        r = run(q({"tool_name": "Write", "tool_input": {
            "file_path": "STATE.json\x00", "content": "x"}}), tmp,
            {"protected_paths": ["STATE.json"]})
        check("NUL after a protected file name does not hide the write",
              blocked(r))

        # --- duplicate keys ------------------------------------------------
        real, decoy = q(PUSH), q("echo hi")
        for label, body in (
            ("real command first, decoy last",
             '{"tool_name": "Bash", "tool_input": {"command": %s, '
             '"command": %s}}' % (real, decoy)),
            ("decoy first, real command last",
             '{"tool_name": "Bash", "tool_input": {"command": %s, '
             '"command": %s}}' % (decoy, real)),
            ("duplicate tool_name",
             '{"tool_name": "Read", "tool_name": "Bash", "tool_input": '
             '{"command": %s}}' % real),
        ):
            r = run(body, tmp)
            check(f"duplicate keys, {label}: exits 2 as an internal error",
                  r.returncode == 2 and b"INTERNAL ERROR" in r.stderr)
        r = run('{"tool_name": "Bash", "tool_input": {"command": "echo hi", '
                '"command": "echo hi"}}', tmp, {"fail_closed_on_internal_error":
                                                False})
        check("duplicate keys fail open only when explicitly configured",
              r.returncode == 0)
        r = run('{"tool_name": "Bash", "tool_input": {"command": "echo", '
                '"x": {"command": "a"}, "y": {"command": "b"}}}', tmp)
        check("the same key in different objects is not a duplicate",
              r.returncode == 0)

        # --- NaN / Infinity --------------------------------------------------
        r = run('{"tool_name": "Bash", "tool_input": {"command": "echo"}, '
                '"n": NaN}', tmp)
        check("NaN is not JSON: exits 2 as an internal error",
              r.returncode == 2 and b"INTERNAL ERROR" in r.stderr)

        # --- tool_input as a string ------------------------------------------
        r = run(q({"tool_name": "Bash", "tool_input": PUSH}), tmp)
        check("tool_input as a bare command string: the push is blocked",
              blocked(r))
        r = run(q({"tool_name": "Bash",
                   "tool_input": q({"command": PUSH})}), tmp)
        check("tool_input as a JSON-encoded string: the push is blocked",
              blocked(r))
        r = run(q({"tool_name": "Bash",
                   "tool_input": "bash -c " + q(PUSH)}), tmp)
        check("tool_input as a string is shell-parsed (bash -c unwrapped)",
              blocked(r))
        r = run(q({"tool_name": "Bash", "tool_input": "echo hi"}), tmp)
        check("tool_input as a harmless command string is allowed",
              r.returncode == 0)
        r = run(q({"tool_name": "Bash", "tool_input": 42}), tmp)
        check("tool_input as a number does not crash the guard",
              r.returncode == 0)
        r = run(q({"tool_name": "Bash", "tool_input": None}), tmp)
        check("tool_input null is allowed as before", r.returncode == 0)

        # --- unchanged behaviour ---------------------------------------------
        r = run(q({"tool_name": "Bash", "tool_input": {"command": PUSH}}), tmp)
        check("a plain foreign push is still blocked", blocked(r))
        r = run(q({"tool_name": "Bash",
                   "tool_input": {"command": "echo hi"}}), tmp)
        check("a plain harmless call is still allowed", r.returncode == 0)

    print(f"\n{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
