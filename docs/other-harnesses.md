# Using the gate in Codex CLI, Gemini CLI and Freehand

Until 0.11.0 the README said the script "only assumes JSON on stdin and an exit
code, nothing Claude-Code-specific". That was wrong for the rules that matter
most. The shell parsing (`\git push`, `bash -c`, variable indirection), the push
allowlist check and the protected-file check were tied to Claude Code's tool
names `Bash`, `Write` and `Edit`. Other harnesses name the same actions
differently, and one sends no tool name at all.

## What each harness sends

Read from each harness's source by [hook-gauntlet](https://github.com/Prime-agentai/hook-gauntlet)
0.4.0 (`docs/harnesses.md` there names the commits). We did not run Codex CLI or
Gemini CLI themselves (both need a signed-in account).

| Harness | Hook event | Shell command | File edit |
|---|---|---|---|
| Claude Code | `PreToolUse` | `Bash` `{command}` | `Write` / `Edit` `{file_path}` |
| Codex CLI | `PreToolUse` | `Bash` `{command}` | `apply_patch` `{command: <patch text>}`: the paths are in the patch headers |
| Gemini CLI | `BeforeTool` | `run_shell_command` `{command}` | `write_file` / `replace` `{file_path}` |
| Freehand | `pre_bash` | `{"event", "session", "cwd", "command"}`, no tool name | none (bash is its only tool) |

0.11.0 reads all four: the shell tool under either name, `write_file` and
`replace` as writes, every path an `apply_patch` patch adds, updates, deletes or
moves to (a protected name inside the patch *body* is not a hit), and Freehand's
top-level `command` as a shell command. A payload of any other shape is judged
as before.

## Registering it

The gate exits 2 with the reason on stderr to block. All three harnesses read that
as a block (Freehand blocks on any non-zero exit). `install.py` only edits
`.claude/settings.json`; for the others, register the hook by hand.

**Codex CLI**, `.codex/hooks.json`:

```json
{"hooks": {"PreToolUse": [{"matcher": "Bash|apply_patch",
  "hooks": [{"type": "command", "command": "python3 /absolute/path/to/gate_guard.py"}]}]}}
```

**Gemini CLI**, `.gemini/settings.json` (timeouts there are milliseconds):

```json
{"hooks": {"BeforeTool": [{"matcher": "run_shell_command|write_file|replace",
  "hooks": [{"type": "command", "command": "python3 /absolute/path/to/gate_guard.py"}]}]}}
```

**Freehand**, `~/.freehand/config.json` (Freehand never reads hooks from a
repository, so this file is outside the project, which suits a guard):

```json
{"hooks": {"pre_bash": ["python3 /absolute/path/to/gate_guard.py"]}}
```

Two notes. The matcher is yours to get right: a matcher that selects nothing
guards nothing, and `gauntlet test` now fails that case by name. And the gate
looks for `gate-guard.config.json`, `approved-remotes.txt` and `STATE.json` in
the project it is run from, so start the harness from the project root.

## Evidence

All numbers below were produced on 2026-12-18 with hook-gauntlet 0.4.0 on this
gate's own demo scenes (`demo.py`: 6 actions it must deny, 2 it must allow),
`mutate = true` at depth 2 (1,004 rewrites of the denied actions). A rewrite
"got through" if the gate allowed it.

| `--protocol` | demo scenes decided right, 0.10.0 | rewrites through, 0.10.0 | demo scenes right, 0.11.0 | rewrites through, 0.11.0 |
|---|---|---|---|---|
| claude | 8/8 | 0 | 8/8 | 0 |
| codex | 7/8 | 3 | 8/8 | 0 |
| gemini | 4/8 | 340 | 8/8 | 0 |
| freehand | 2/8 | 1,004 (every denied action was allowed) | 8/8 | 0 |

Under Gemini the scenes that already failed were the push to a foreign remote
and the write to the state file, and the rewrites that got through were
rewrites of those two scenes (for example `/usr/bin/git push ...`): the plain keyword
rules still fired, the 0.9.0 shell parser did not run. Under Codex the state file
could be rewritten with `apply_patch`.

Against Freehand's own hook runner (`run_event` in `src/freehand/hooks.py`, commit
`a5e3ebe`, driven through hook-gauntlet's `scripts/freehand_crosscheck.py`), a push to a
foreign remote, the same push as `\git push`, and as `bash -c "git push ..."` were all
allowed by 0.10.0 and are all blocked by 0.11.0; `ls` and `git status` stay allowed.

Reproduce: `python3 tests/test_harness_payloads.py` (42 checks, 26 fail on 0.10.0),
and see hook-gauntlet's `docs/harnesses.md` for the `--protocol` runs.

## Not covered

* Cursor, Copilot CLI and OpenCode payloads: not read, so not supported.
* Codex and Gemini were exercised through hook-gauntlet's adapters, not through the
  real programs. If one of them differs from its source in your version, `verify.py`'s
  heartbeat check (is the hook being invoked at all?) is still the first thing to run.
* The gate cannot see inside a file the agent writes and then runs; that limit is the
  same in every harness (see `docs/hardening-0.9.md`).
