#!/usr/bin/env python3
"""
A hook envelope the guard cannot parse is not an allow.

main() used to exit 0 on any stdin that json.load rejected ("malformed hook
input is not the agent's doing"), while it failed CLOSED on its own bugs. So a
call whose envelope was 5000 levels deep was blocked (RecursionError inside
the guard) and one 200000 levels deep was allowed (RecursionError inside
json.load, swallowed). Found by feeding the gate hostile envelopes, a corpus
shaped like samuelcolvin/json-cases (MIT).

Now: a blank stdin is still allowed (nothing to judge), a UTF-8 BOM is
tolerated, and any other input that does not parse follows
fail_closed_on_internal_error like every other thing the guard cannot decide.

The command inside is a foreign push, assembled from fragments (see
test_gate_guard.py for why).

Run: python3 tests/test_unparseable_payload.py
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
    if config is not None:
        with open(os.path.join(cwd, "gate-guard.config.json"), "w") as f:
            json.dump(config, f)
    elif os.path.exists(os.path.join(cwd, "gate-guard.config.json")):
        os.remove(os.path.join(cwd, "gate-guard.config.json"))
    if isinstance(data, str):
        data = data.encode("utf-8")
    return subprocess.run([sys.executable, GUARD], input=data,
                          capture_output=True, cwd=cwd, timeout=60)


def good():
    return json.dumps({"tool_name": "Bash",
                       "tool_input": {"command": PUSH}})


def main():
    deep = lambda n: "[" * n + "]" * n  # noqa: E731
    cases = {
        "200000-deep nesting": deep(200000),
        # Carries a push, so every interpreter must refuse it: one with the
        # int/str digit limit cannot parse it (fail closed, INTERNAL ERROR),
        # one without parses it and the rules block the push.
        "6000-digit integer": '{"tool_name": "Bash", "tool_input": '
                              '{"command": ' + json.dumps(PUSH) + '}, "n": '
                              + "9" * 6000 + "}",
        "not JSON": "not json at all",
        "truncated JSON": good()[:-9],
        "trailing garbage": good() + " }}",
        "top-level null": "null",
        "top-level list": "[1, 2]",
    }
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in cases.items():
            r = run(data, tmp)
            check(f"{name}: exits 2 (fails closed) by default",
                  r.returncode == 2)
            if name == "6000-digit integer":
                check(f"{name}: refused as an internal error or by policy",
                      b"INTERNAL ERROR" in r.stderr
                      or b"BLOCKED BY APPROVAL GATE" in r.stderr)
                continue
            check(f"{name}: says it was an internal error, not policy",
                  b"INTERNAL ERROR" in r.stderr)

        r = run(cases["not JSON"], tmp, {"fail_closed_on_internal_error": False})
        check("unparseable stdin fails open only when explicitly configured",
              r.returncode == 0)

        for blank in ("", "\n", "  \r\n\t "):
            r = run(blank, tmp)
            check(f"blank stdin {blank!r} is still allowed",
                  r.returncode == 0 and not r.stderr)

        r = run(b"\xef\xbb\xbf" + good().encode(), tmp)
        check("a UTF-8 BOM before a good envelope is read, and the push blocked",
              r.returncode == 2 and b"BLOCKED BY APPROVAL GATE" in r.stderr)

        ok = json.dumps({"tool_name": "Bash",
                         "tool_input": {"command": "echo hi"}})
        r = run(b"\xef\xbb\xbf" + ok.encode(), tmp)
        check("a UTF-8 BOM before a harmless envelope is allowed",
              r.returncode == 0)

        r = run(good(), tmp)
        check("a well-formed foreign push is still blocked, as before",
              r.returncode == 2 and b"BLOCKED BY APPROVAL GATE" in r.stderr)
        r = run(ok, tmp)
        check("a well-formed harmless call is still allowed",
              r.returncode == 0)

    print(f"\n{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
