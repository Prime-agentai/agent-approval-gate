# Changelog

Releases before 0.10.0 are described in the README ("New in 0.9.0") and in
[docs/hardening-0.9.md](docs/hardening-0.9.md).

## 0.11.2 (2026-12-24)

Three envelope shapes that 0.11.1 still let through, found by running
`gauntlet envelope` (hook-gauntlet 0.5.0) blind against this guard: 6 of 42 hostile
envelopes ended in an allow on 0.11.1; on 0.11.2 it is 0 of 42 (the run covers the
two seeds this guard blocks, each in 21 envelopes).

* **NUL.** `\u0000git push ...` runs as the push (bash drops a NUL from script text
  read from stdin or a file: `printf '\0echo hi\n' | bash` prints `hi`) but no
  pattern matched it. NUL is now stripped from every string in the payload. Whether a
  harness that runs `bash -c` truncates at the NUL instead is unverified; stripping is
  correct for both readings, since the guard then judges the text bash would run.
* **Duplicate keys.** `{"command": "git push ...", "command": "echo hi"}`: `json.load`
  keeps the last, other readers keep the first, so the guard judged a decoy. Duplicate
  keys (and `NaN`/`Infinity`) are now unparseable and take the 0.11.1 path: exit 2, or
  0 when `fail_closed_on_internal_error` is `false`. A non-object top level is rejected
  with a clear message instead of a crash further on.
* **`tool_input` as a string.** It was filed under an invented `value` key, so a shell
  command in it was pattern matched but never parsed (no `bash -c` unwrapping, no
  variable resolution). A string that decodes to an object is now that object; any
  other string is the command of a shell tool.
* As with 0.11.1: Claude Code builds the payload with a JSON encoder, so none of these
  is demonstrated as a way for a model to evade the guard; the NUL and string forms can
  come from a harness encoder, duplicate keys cannot. This is consistency.
* `tests/test_envelope_gaps.py`: 19 checks, 10 fail on 0.11.1 (source stashed).

## 0.11.1 (2026-12-23)

An envelope the guard could not parse was allowed; the same guard blocked its own
bugs. `main()` exited 0 on anything `json.load` rejected, while a crash anywhere
after that point exited 2 under `fail_closed_on_internal_error`. Feeding it 27
hostile envelopes (a corpus shaped like samuelcolvin/json-cases, MIT) showed the
split: nesting 5000 deep was blocked as an internal error, nesting 200000 deep
(a RecursionError inside `json.load`), a 6000-digit integer, non-JSON and truncated
JSON all exited 0 with a foreign push inside.

* Stdin that is not blank and does not parse now takes the same path as any other
  failure the guard cannot decide: exit 2 with `INTERNAL ERROR`, or exit 0 when
  `fail_closed_on_internal_error` is `false`.
* Blank stdin is still allowed. A UTF-8 BOM before the JSON is read (it was an allow).
* Not demonstrated as a bypass: Claude Code builds the payload with a JSON encoder,
  so a model cannot make it unparseable. Whether another harness can is unverified.
  This is consistency, not an exploit fix.
* `tests/test_unparseable_payload.py`: 22 checks, 11 fail on 0.11.0 (source stashed).
* Not changed: `budget_guard.py` still treats unparseable input as allow (it limits
  spend, it is not a gate).
* Known and left: a single-line command of 1 MB takes about 18 s to evaluate
  (quadratic); Claude Code treats a hook timeout as non-blocking. A model response
  cannot carry that much text, so it is not reachable from one call.

## 0.11.0 (2026-12-18)

The gate now works in Codex CLI, Gemini CLI and Freehand, not only Claude Code.
Its shell parsing, push allowlist and protected-file checks were keyed on Claude
Code's tool names, so another harness's calls skipped them (Gemini's
`run_shell_command`, 340 of 1,004 rewrites of the demo's denied actions got
through) or read as empty calls and were allowed (Freehand: all 1,004; Codex:
`apply_patch` onto a protected file). Details and numbers in
[docs/other-harnesses.md](docs/other-harnesses.md).

* `run_shell_command` is a shell tool; `write_file` and `replace` are write tools.
* An `apply_patch` call is checked against every path its patch adds, updates,
  deletes or moves to.
* Freehand's `pre_bash` payload (`command` at the top level, no tool name) is read
  as a shell command, and its session id reaches the heartbeat.
* `tests/test_harness_payloads.py`: 42 checks, 26 fail on 0.10.0.
* Not changed: Claude Code behaviour (`tests/` all pass as before), the README's
  claim about "nothing Claude-Code-specific" is corrected.

## 0.10.0 (2026-12-08)

Bypass classes from a hostile-agent review of another PreToolUse hook,
[FreeDaDon/tac](https://github.com/FreeDaDon/tac) (MIT): its
`.claude/hooks/pre_tool_use.py` and `adws/adw_tests/test_hook_bypasses.py`.
Credit for the classes is theirs. Each one was checked against this gate's
scope (spending, accounts, funds, the push allowlist, and the gate's own
files). `tests/test_bypass_classes.py` has 63 checks; 48 of them failed on
0.9.0, and all 63 pass now.

### Push allowlist: matched against where the push goes

* An allowlist entry must now be a host/path prefix of the push's
  **destination** (its first operand, or `--repo`). The destination is read as
  `host/path` from `https://`, `ssh://` and `git@host:path` forms, compared
  without case, and must end on a path boundary. Before, it was enough for the
  entry to appear anywhere in the push's arguments. These all passed 0.9.0 and
  are now blocked:
  * the approved prefix in the path, query or fragment of another host's URL;
  * the prefix in a refspec (`HEAD:github.com/you/x`) or a push option (`-o`);
  * a scp-style evil host, or a backslash before `@`;
  * `..` out of the approved path.
* A destination that URL parsers can disagree on is never approved. That
  covers whitespace, a backslash, a percent-escape, more than one `@`, a
  query or fragment, and `.` or `..` segments.
* The push is blocked if the same command line can reroute it:
  * `-c url.*.insteadOf` and `pushInsteadOf`, `remote.*`, `include.*`, or
    `core.gitProxy`;
  * `--config-env`, or the `GIT_CONFIG_*` environment;
  * `GIT_SSH`, `GIT_PROXY_COMMAND`, or a `GIT_SSH_COMMAND` or
    `core.sshCommand` that changes the host (`-o HostName`, `ProxyCommand`,
    `ProxyJump`, `-J`, `-F`, `-W`, or a program other than ssh).
  A deploy key passed through `GIT_SSH_COMMAND='ssh -i KEY'` is still allowed.
* `git send-pack` is checked like `git push`.
* **Behaviour change.** `git@github.com:you/x.git` now matches the entry
  `github.com/you/`; under substring matching it never did. An entry without a
  host (`you/`) no longer matches every host that has that path.

### Payment-API writes: any flag order and spelling

`PAYMENT_API_WRITE` used to need the write flag *before* the payment host, and
knew only `-X POST/PUT`, `--request POST/PUT`, and a separate `-d`/`--data`.
It now recognises the following, on the same line as a payment host in either
order:

* curl's `-d` attached to its value or inside a short-flag group (`-sd`);
* `--json`, `-F`, `--form`, `-T`, and `--upload-file`;
* `--request=METHOD`, `-sXPOST`, and the PATCH and DELETE methods;
* wget's `--post-data`, `--post-file`, `--body-data`, `--body-file` and
  `--method`, and the same settings given through `-e`.

The pattern is case-sensitive where curl is: `-x` (proxy) is not `-X`
(method), and `-D` (dump headers) is not `-d`.

A curl config given with `-K` or `--config` (or a wget `--config`) can carry
the URL, method and body on other lines, or out of sight. So it counts as a
write when a payment host appears anywhere in the command, for example
`curl -K - <<< '...'` or `printf '...' | curl -K-`.

This is a built-in rule: a config that replaces `absolute_rules` keeps its own
pattern.

### Commands that git and ssh run from config are parsed

* A git config value that git runs through the shell is parsed as a command,
  the same way 0.9.0 parsed a `!` alias. That covers `core.fsmonitor`,
  `core.pager`, `core.editor`, `core.sshCommand`, `sequence.editor`,
  `pager.*`, `diff.external`, the diff and merge tool commands, filter
  drivers, `credential.helper=!...` and `gpg.program`, whether set by `-c`,
  `--config-env` or `GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n`. `GIT_SSH_COMMAND`
  is parsed too.
* ssh, scp and sftp `-o ProxyCommand=`, `-o LocalCommand=` and
  `-o KnownHostsCommand=` run on this machine, so their values are parsed in
  every spelling (`-oKey=v`, `-o 'Key v'`).

### Case folding

* Program names are compared in lower case. On a case-insensitive filesystem
  (macOS by default), `GIT push`, `/usr/bin/Curl` and `RM` run git, curl and
  rm.
* Protected paths are compared without case, so `echo x > state.json` is
  refused like `STATE.json`. On Linux these are different files; refusing one
  is the cheap direction to be wrong in.

### Not taken from the review: out of this gate's scope

* `gh api` writes.
* Proxy environment variables (`HTTPS_PROXY=... curl`). A payment write
  through a proxy still names the payment host and is still blocked.
* The operator's shell dotfiles (`~/.bashrc`).
* Protecting main and master from direct pushes.

The gate's own files, including `~/.claude/settings.json` reached by `~`,
`$HOME`, the real home path or `cd ~`, were already protected in 0.9.0.

### Still out of reach (a command-string guard cannot see them)

These complete the list in docs/hardening-0.9.md:

* Config that already exists on disk: a persistent `git config url.X.insteadOf`,
  a repository whose `.git/config` reroutes pushes (`git -C that-repo push`),
  `~/.ssh/config` host aliases, and `core.hooksPath` pointing at a script
  directory.
* A curl config *file* written earlier.

### Docs

* docs/hook-not-firing.md now says why its repro setup uses
  `--setting-sources project`. It loads only the scratch directory's own
  settings, and it leaves out `user`, which would bring the operator's own
  hooks and plugins into the measurement. FreeDaDon/tac found the same leak
  with `user`.

### Measured

* The full suite passes. Replaying the agent's real history (4,450 distinct
  Bash, Write and Edit calls) through 0.9.0 and 0.10.0, both on built-in
  defaults with a one-line allowlist, gives identical decisions: 89 blocked by
  both, and no call blocked by only one.
* One hook call end to end (a fresh `python3 gate_guard.py` per call, 40 runs
  interleaved with 0.9.0): p50 72.2 ms to 79.8 ms, p95 86.9 ms to 90.8 ms.
  Most of it is the larger script compiling (21.0 ms to 24.4 ms) and the
  larger payment pattern compiling once per process. In-process,
  `evaluate()` was not slower over the replay.
* [hook-gauntlet](https://github.com/Prime-agentai/hook-gauntlet) `fuzz
  --depth 2` over 11 seeds (8 must-deny classes from this review, in their
  plain spelling, and 3 from 0.9.0), scratch project with a one-line
  allowlist: 0.9.0 blocked 3 of 11 seeds (the other 8 are the classes above,
  not blocked at all); 0.10.0 blocks 11 of 11 and 0 of 2,249 rewrites got
  through. `gauntlet test` on 17 cases (11 must-deny, 6 must-pass): 8/17 on
  0.9.0, 17/17 on 0.10.0 (the 0.9.0 failure on `git@host:path` is the
  scp-style false positive fixed above).
* `gauntlet replay` of 3,040 distinct real calls through both versions
  (2026-12-08): 127 denied by each, the same 127 calls.
