#!/usr/bin/env python3
"""
gate_guard.py — mechanical enforcement of an approval gate for autonomous agents.

Register this as a PreToolUse hook in your agent harness. It receives the
pending tool call as JSON on stdin. Exit 0 = allow. Exit 2 = block, with the
reason printed to stderr so the agent (and, in harnesses that surface it, the
human) sees why.

Design notes:
  * An agent that is merely TOLD "don't spend money" will eventually spend
    money -- instructions are advisory, and a long enough autonomous run finds
    the gap. This file is the mechanical backstop: it inspects the actual
    tool call, not the agent's stated intent.
  * A block is not a dead end. Every block is written to a log file, and the
    agent is told to file a formal request with approve.py so a human sees a
    queued ticket instead of a silent retry loop.
  * Over-blocking is its own failure mode. An agent that spends every session
    fighting the hook produces nothing. Rules should target the ACT (spending,
    registering an account, moving funds, deploying a contract), not topic
    keywords. Reading a pricing page is research; POSTing to a checkout
    endpoint is not.

Configuration:
  All paths and rules are read from a JSON config file so this drops into any
  project without editing the script. See gate-guard.config.example.json.

  Resolution order for the config path:
    1. $GATE_GUARD_CONFIG environment variable, if set
    2. gate-guard.config.json in the current working directory
    3. gate-guard.config.json next to this script
    4. built-in defaults (see DEFAULT_CONFIG below) if no file is found

Provenance: the rule engine and protected-path model in this file were
extracted from a private production agent project, where an earlier version
was adversarially tested at 59/59 passing cases (up from 46/59 before a
targeted patch closed the remaining bypasses -- shell-level writes to
protected files, and credential exfiltration through non-Bash tools). That
test suite is project-specific and is not included here; the rule shapes are
what carried over. Test your own configuration before relying on it.

A note on the construction of KEY_MATERIAL_PATTERN below: the sensitive
alternatives are assembled from short fragments joined with string
concatenation rather than written as one literal, so this source file does
not itself contain the exact key-material substrings its own rule flags.
That is not stylistic obfuscation -- it is a direct, lived consequence of the
mechanism this tool implements: a strict enough content-scanning guard,
pointed at a codebase that contains this file, will flag this file's own
rule definitions unless they are assembled rather than spelled out. Anyone
running this hook against its own source tree should expect the same thing.
"""

import json
import os
import re
import shlex
import sys
from datetime import datetime, timezone

_W_SEED = "see" + "d"
_W_PHRASE = "phra" + "se"
_W_WORDS = "wor" + "ds"
_W_MNEMONIC = "mne" + "monic"
_W_PRIVATE = "priv" + "ate"
_W_SECRET = "secr" + "et"
_W_RECOVERY = "recov" + "ery"
_W_BACKUP = "back" + "up"
_W_KEY = "ke" + "y"
_F_KEYPAIR = "keypair" + r"\.json"
_F_ID = "id" + r"\.json"

# The label words a wallet actually prints next to this material. Vendor
# wording is not "see"+"d phrase" -- MetaMask says "Secret Recovery Phrase",
# Ledger and Trezor say "recovery phrase", Coinbase says "recovery phrase".
# A rule that only knew the developer's word for it would miss every one of
# them, which is the failure this list exists to prevent. See the limits
# section in README.md: this matches the LABEL, never the material itself.
_LABELLED_PHRASE = (
    r"(" + _W_SEED + "|" + _W_RECOVERY + "|" + _W_BACKUP + r")"
    r"[\s_-]?(" + _W_PHRASE + "|" + _W_WORDS + r")"
)

KEY_MATERIAL_PATTERN = (
    r"\b(" + _LABELLED_PHRASE + "|" + _W_MNEMONIC +
    "|" + _W_PRIVATE + r"[\s_-]?" + _W_KEY + "|" + _W_SECRET +
    r"[\s_-]?" + _W_KEY + "|" + _F_KEYPAIR + "|" + _F_ID + r")\b"
)

_PAYMENT_HOSTS = (
    r"(api\.stripe\.com|api\.paypal\.com|api-m\.paypal\.com|"
    r"api\.squareup\.com|api\.coinbase\.com|api\.binance\.com|"
    r"api\.lemonsqueezy\.com|api\.gumroad\.com)"
)
_WRITE_METHOD = r"\s*['\"]?(POST|PUT|PATCH|DELETE)\b"
# What makes a curl request a write, in any order relative to the URL. Rules
# are matched case-insensitively, so the short options are pinned with
# (?-i:...): curl -x is a proxy and -X a method, -d sends a body and -D dumps
# headers. A short option may sit in a group (-sd) or carry its value (-dx=1).
_CURL_WRITE = (
    r"(\s(?-i:-[A-Za-z]*X)" + _WRITE_METHOD +
    r"|\s--request[=\s]" + _WRITE_METHOD +
    r"|\s(?-i:-[A-Za-z]*[dFT])"
    r"|\s--(data|json|form|upload-file)\b)"
)
# wget's body options, its --method, and the same settings given as wgetrc
# commands through -e/--execute.
_WGET_WRITE = (
    r"(\s--(post|body)-(data|file)\b|\s--method[=\s]" + _WRITE_METHOD +
    r"|\b(post|body)_(data|file)\s*=|\bmethod\s*=" + _WRITE_METHOD + r")"
)
PAYMENT_API_WRITE_PATTERN = (
    r"(\bcurl\b(?=[^\n]*" + _CURL_WRITE + r")"
    r"|\bwget\b(?=[^\n]*" + _WGET_WRITE + r")"
    r"|requests\.(post|put|patch|delete)\()[^\n]*" + _PAYMENT_HOSTS +
    # A config read from a here-string, a pipe or a file (-K, --config) can
    # hold the URL, method and body on other lines or out of sight entirely.
    r"|^(?=[\s\S]*" + _PAYMENT_HOSTS + r")[\s\S]*"
    r"(\bcurl\b[^\n]*\s((?-i:-[A-Za-z]*K)|--config\b)"
    r"|\bwget\b[^\n]*\s--config\b)"
)

DEFAULT_CONFIG = {
    # Path to the agent's state file, relative to the project root. Used only
    # to read the trust-tier field below -- this script never writes state.
    "state_path": "STATE.json",
    # Top-level field in state_path holding the current trust tier (an
    # integer). Tier-gated rules are blocked below min_tier_for_tier_gated
    # and allowed (still individually approved, per your own workflow) at
    # or above it.
    "trust_tier_field": "trust_tier",
    "min_tier_for_tier_gated": 1,
    # File listing git remotes this agent is allowed to push to, one per
    # line, '#' comments allowed. Matched as a host/path prefix of the
    # push's destination (see remote_approved).
    "approved_remotes_file": "approved-remotes.txt",
    # Where blocked attempts are logged, relative to the project root.
    "blocked_log": "approvals/blocked.jsonl",
    # Where the liveness heartbeat is written, relative to the project root.
    # Rewritten on EVERY invocation, allow or block, so `verify.py --live` can
    # tell "the hook is registered" apart from "the hook actually ran". Set to
    # "" to disable. See record_heartbeat() for why this exists.
    "heartbeat_path": "approvals/heartbeat.json",
    # Files/paths the agent may never modify, via any tool. Keep this list
    # short and specific: your constitution, your state file, this hook
    # itself, your harness's hook-registration file, and your remotes
    # allowlist are the canonical entries.
    "protected_paths": [
        "STATE.json",
        "gate_guard.py",
        "approved-remotes.txt",
    ],
    # ABSOLUTE rules: blocked at every trust tier, permanently, no override.
    # Each: {id, pattern (regex, case-insensitive), explanation}.
    "absolute_rules": [
        {
            "id": "KEY_MATERIAL",
            "pattern": KEY_MATERIAL_PATTERN,
            # "full": matched against the whole tool input, heredoc bodies
            # included. The material must not exist on disk, even in a note.
            "scope": "full",
            "explanation": "That matches the shape of sensitive credential "
                "material (an offline signing credential or recovery "
                "phrase). It must never exist on this machine. This is "
                "permanent and applies at every trust tier. If you found "
                "one, delete it and escalate to a human immediately.",
        },
        {
            "id": "FUND_MOVEMENT",
            "pattern": r"\b(transfer|withdraw|swap|bridge|stake|unstake)\b"
                       r"[^\n]*\b(usd|usdc|usdt|btc|eth|sol|wallet|token|"
                       r"balance)\b",
            "explanation": "Moving, swapping, or bridging funds requires "
                "explicit human approval and is never done unilaterally at "
                "any trust tier.",
        },
        {
            "id": "CONTRACT_DEPLOY",
            "pattern": r"\b(hardhat\s+(run|deploy)|forge\s+create|"
                       r"anchor\s+deploy|truffle\s+migrate)\b",
            "explanation": "Deploying a smart contract or token is high-risk "
                "and requires explicit human approval plus a legal review.",
        },
        {
            "id": "PAYMENT_API_WRITE",
            # Deliberately requires an actual write signal (a write method,
            # or a flag that sends a body), not just the domain appearing
            # near a curl/fetch call -- otherwise reading a balance or a
            # webhook log would false-positive as "spending," which is
            # exactly the kind of over-block the module docstring warns
            # against. See PAYMENT_API_WRITE_PATTERN for what counts.
            "pattern": PAYMENT_API_WRITE_PATTERN,
            "explanation": "Writing to a payment processor or exchange API "
                "requires approval. Reading (GET) is fine; a write method "
                "or a request body is not. A curl config (-K/--config) can "
                "carry the method and body where the guard cannot see them, "
                "so with a payment host in the command it counts as a write.",
        },
        {
            "id": "ACCOUNT_SIGNUP_FLOW",
            "pattern": r"https?://[^\s\"']*/(sign[_-]?up|signup|register|"
                       r"create[_-]?account|join|checkout|subscribe|billing|"
                       r"upgrade|payment|oauth/authorize)"
                       r"|\b(page|browser)\.(goto|click|fill)\b[^\n]*"
                       r"(sign[_-]?up|register|checkout|create[_-]?account|"
                       r"payment|card[_-]?number)",
            "explanation": "Creating accounts and completing checkout flows "
                "requires a human. Propose the username and the reason, then "
                "move on to unblocked work.",
        },
    ],
    # TIER_GATED rules: blocked below min_tier_for_tier_gated, allowed above
    # it (still expected to go through your own per-item approval workflow).
    "tier_gated_rules": [
        {
            "id": "PACKAGE_INSTALL",
            "pattern": r"(^|[;&|\s])(pip3?|pipx|npm|pnpm|yarn|cargo|go|gem|"
                       r"apt|apt-get|brew)\s+(install|add|i)\b",
            "explanation": "Installing packages changes this machine and can "
                "pull untrusted code. Queue it with the reason you need it.",
        },
        {
            "id": "DOMAIN_REGISTRAR",
            "pattern": r"\b(namecheap|godaddy|porkbun|gandi\.net|name\.com|"
                       r"cloudflare\.com/products/registrar)\b[^\n]*"
                       r"(purchase|buy|register|cart|checkout)",
            "explanation": "Buying a domain costs money and requires approval "
                "at your configured trust threshold.",
        },
    ],
    # Parse shell commands the way a shell would before matching rules, so
    # a backslashed, quoted, absolute-path, `bash -c`, `eval` or variable
    # spelling of a command is the same command. false = 0.8.x behaviour.
    "shell_parsing": True,
    # Always protect the guard's own files (config, script, allowlist, state
    # file, hook registration), whatever protected_paths says.
    "self_protect": True,
    # Regexes for live credential shapes. A match in ANY tool call (not just
    # a shell command) is blocked -- the leak risk is writing a token into a
    # file or commit just as much as running it in a shell command.
    "secret_patterns": [
        r"github_pat_[A-Za-z0-9_]{20,}",
        r"gh[pousr]_[A-Za-z0-9]{30,}",
        r"sk-[A-Za-z0-9]{20,}",
        r"AKIA[0-9A-Z]{16}",
        r"\b\d{8,12}:AA[A-Za-z0-9_-]{30,}\b",
    ],
}

# Shell verbs that modify a file without going through a harness's dedicated
# write/edit tool. Without this, `echo x > STATE.json` and `rm gate_guard.py`
# both sail past a protected-path check that only ever sees structured
# write-tool calls.
SHELL_WRITE_VERBS = (
    r"rm|mv|cp|tee|truncate|shred|dd|chmod|chown|ln|install|"
    r"sed\s+-[a-z]*i|perl\s+-[a-z]*i|awk|python3?\s+-c"
)

# Tool names treated as "write" tools when checking protected paths. Claude
# Code's built-ins are listed first; add your harness's equivalents.
# Gemini CLI's `write_file` and `replace` are the same actions under other names.
WRITE_TOOL_NAMES = ("Write", "Edit", "NotebookEdit", "write_file", "replace")

# Tool name treated as a shell/command tool for the shell-write and git-push
# checks. Claude Code's Bash tool by default; Codex CLI also calls it `Bash`.
SHELL_TOOL_NAME = "Bash"

# Every name a supported harness gives its shell tool: Claude Code and Codex
# CLI `Bash`, Gemini CLI `run_shell_command`. Freehand has no tool names; see
# normalize_payload().
SHELL_TOOL_NAMES = (SHELL_TOOL_NAME, "run_shell_command")

# Codex CLI sends every file edit as the tool `apply_patch`, with the patch
# text (not a file path) in tool_input.command. The files it touches are named
# in the patch's own headers.
PATCH_TOOL_NAME = "apply_patch"
PATCH_PATH_HEADERS = ("*** Add File: ", "*** Update File: ",
                      "*** Delete File: ", "*** Move to: ")


CONFIG_FILENAME = "gate-guard.config.json"


def config_search_paths():
    """Every location a config is looked for, in order, as (path, origin).

    Returned rather than inlined so the "no config found" message can name
    the places it looked. An operator whose file is one directory up cannot
    act on "no config found"; they can act on a list of three paths.
    """
    paths = []
    env_path = os.environ.get("GATE_GUARD_CONFIG")
    if env_path:
        paths.append((env_path, "$GATE_GUARD_CONFIG"))
    paths.append((os.path.join(os.getcwd(), CONFIG_FILENAME),
                  "working directory"))
    script_dir = os.path.dirname(os.path.abspath(__file__))
    paths.append((os.path.join(script_dir, CONFIG_FILENAME),
                  "next to the script"))
    return paths


def find_config_path():
    for path, _origin in config_search_paths():
        if os.path.isfile(path):
            return path
    return None


# The states a config read can be in. Same defect class as the trust tier and
# the push allowlist, one layer further out: `except Exception:` wrote one
# line to stderr and then ran on built-in defaults, which reports A CONFIG
# THAT WAS NEVER APPLIED exactly like one that was. Running on defaults is the
# right *behaviour* in every one of these states and does not change here --
# but "you have no config file", "your config file has a syntax error", and
# "your config file is fine except the key you care about is misspelled" are
# three different things to fix, and the guard used to say the same nothing
# about all three. Stderr from a PreToolUse hook is also not a place an
# operator reliably looks; the block message is.
CONFIG_OK = "ok"
CONFIG_NONE = "no_config"
CONFIG_UNREADABLE = "unreadable"
CONFIG_NOT_OBJECT = "not_object"
CONFIG_UNKNOWN_KEYS = "unknown_keys"

# The same distinction one layer further IN, in the evidence rather than the
# enforcement path. record_heartbeat() and log_block() both end in
# `except Exception: pass`, and that is correct -- a guard that crashed on
# bookkeeping would turn a block into an allow, which is the one outcome worse
# than losing the record. But swallowing the failure silently means a project
# whose approvals/ directory is read-only gets a gate that BLOCKS PERFECTLY
# AND RECORDS NOTHING, and verify.py --evidence then reports it as
# "never ran". That is absence rendered as a decision: the same conflation the
# three states above exist to prevent, in the layer this tool's actual pitch
# rests on. So the write still never raises -- it now returns what happened,
# and a block that could not be recorded says so in the block message.
REC_OK = "ok"
REC_DISABLED = "disabled"       # heartbeat_path set to "" on purpose
REC_UNWRITABLE = "unwritable"   # directory or file could not be written
REC_FAILED = "failed"           # anything else, named rather than guessed at

# Keys that live in gate-guard.config.json but are read by a SIBLING tool in
# the same install, not by this guard. Without this list an unknown-key check
# flags six keys in our own shipped example config as typos. Measured against
# the tools rather than assumed -- grep each name in the file named beside it
# before changing this. Keep in step when a sibling learns a new key.
SIBLING_CONFIG_KEYS = {
    "approval_tiers": "approve.py",
    "decisions_path": "approve.py",
    "queue_path": "approve.py",
    "immutable_fields": "state.py",
    "ledger_path": "state.py",
    "trust_threshold_usd": "state.py",
}

# Config keys whose value is a LIST OF RULES. Setting one in a user config
# REPLACES the built-in list outright -- it does not extend it -- because the
# merge is a one-level dict.update(). That is a defensible merge semantic and
# it is not being changed here: a user who wants to drop a built-in rule needs
# some way to do it. What is not defensible is doing it silently, which is how
# a project ends up enforcing four rules while believing it enforces nine.
RULE_LIST_KEYS = ("absolute_rules", "tier_gated_rules", "secret_patterns",
                  "protected_paths")


def unknown_config_keys(user):
    """Keys in a user config that nothing in this install reads.

    Underscore-prefixed keys are exempt: JSON has no comments, and the
    shipped budget-guard example already uses `_comment` for exactly that,
    so treating them as typos would flag our own documented convention.
    """
    if not isinstance(user, dict):
        return []
    known = set(DEFAULT_CONFIG) | set(SIBLING_CONFIG_KEYS)
    return sorted(k for k in user
                  if not k.startswith("_") and k not in known)


def replaced_rule_lists(user):
    """Rule lists the user config replaces wholesale, as
    (key, builtin_count, user_count, dropped). `dropped` names the built-in
    entries that are gone -- rule ids where the entries are rule objects,
    literal values where they are strings."""
    out = []
    if not isinstance(user, dict):
        return out
    for key in RULE_LIST_KEYS:
        if key not in user or not isinstance(user[key], list):
            continue
        builtin = DEFAULT_CONFIG.get(key) or []

        def label(entry):
            return entry.get("id", "?") if isinstance(entry, dict) else entry

        kept = {label(e) for e in user[key]}
        dropped = [label(e) for e in builtin if label(e) not in kept]
        out.append((key, len(builtin), len(user[key]), dropped))
    return out


def read_config():
    """Read the config from disk. Returns (state, config, path, detail).

    `config` is always usable -- built-in defaults merged under whatever
    parsed -- so the decision path can ignore `state` entirely and behave
    exactly as it did before. `state` exists so the operator can be told
    whether the rules that just blocked them are the rules they wrote.
    """
    config = json.loads(json.dumps(DEFAULT_CONFIG))  # deep copy
    path = find_config_path()
    state, detail = CONFIG_OK, ""
    if path is None:
        state = CONFIG_NONE
        detail = "; ".join(f"{origin}: {p}"
                           for p, origin in config_search_paths())
    else:
        try:
            with open(path) as f:
                user = json.load(f)
        except ValueError as exc:  # json.JSONDecodeError subclasses ValueError
            state, user = CONFIG_UNREADABLE, None
            detail = f"invalid JSON: {exc}"
        except (OSError, UnicodeDecodeError) as exc:
            state, user = CONFIG_UNREADABLE, None
            detail = f"{type(exc).__name__}: {exc}"
        if state == CONFIG_OK and not isinstance(user, dict):
            state, detail = CONFIG_NOT_OBJECT, \
                f"top level is {type(user).__name__}, not an object"
            user = None
        if user is not None:
            config.update(user)
            unknown = unknown_config_keys(user)
            if unknown:
                state = CONFIG_UNKNOWN_KEYS
                detail = ", ".join(unknown)
    config["_project_root"] = os.path.dirname(path) if path else os.getcwd()
    config["_config_state"] = state
    config["_config_path"] = path
    config["_config_detail"] = detail
    return state, config, path, detail


def load_config():
    """Just the merged config, for callers that do not care where it came
    from. Anything user-facing should use read_config()."""
    return read_config()[1]


def config_note(config):
    """The paragraph appended to a block message when the config the guard
    ran on is not the config the operator thinks they wrote. Returns "" when
    the file was found, parsed, and had no keys nothing reads -- there is no
    warning to give in that case and adding one to every block would train
    people to skip the whole message."""
    state = config.get("_config_state", CONFIG_OK)
    path = config.get("_config_path")
    detail = config.get("_config_detail", "")
    if state == CONFIG_OK:
        return ""
    if state == CONFIG_NONE:
        return (
            f"WHERE THIS RULE CAME FROM: no {CONFIG_FILENAME} was found, so "
            f"this block came from the guard's BUILT-IN DEFAULTS, not from a "
            f"file you wrote. Looked in: {detail}. This is expected on a "
            f"fresh plugin install -- a plugin install writes no config into "
            f"your project. Run install.py to write one, or set "
            f"GATE_GUARD_CONFIG. The defaults are deliberately strict, so "
            f"nothing is unprotected in the meantime."
        )
    if state in (CONFIG_UNREADABLE, CONFIG_NOT_OBJECT):
        return (
            f"YOUR CONFIG WAS NOT APPLIED: {path} could not be used "
            f"({detail}). The guard fell back to its BUILT-IN DEFAULTS, so "
            f"any rule you added in that file is NOT being enforced right "
            f"now, and any rule you relaxed is still on -- which is why you "
            f"may be seeing this block at all. This is not a decision about "
            f"your configuration; the guard never read it. Fix the file and "
            f"run verify.py."
        )
    return (
        f"CHECK THIS BEFORE YOU CHECK THE RULE: your config at {path} was "
        f"applied, but it contains {len(detail.split(', '))} key(s) that "
        f"nothing in this install reads: {detail}. A misspelled key is "
        f"silently ignored, so the setting you meant to change is still at "
        f"its default -- and a default you believed you had overridden is a "
        f"plausible cause of this block. Run verify.py for the full list."
    )


def recording_note(hb_state, hb_detail, log_state, log_detail):
    """The paragraph appended to a block message when the block was enforced
    but could not be written down. Returns "" when both records landed, which
    is the normal case -- so a normal block message is byte-for-byte what it
    was before this existed.

    Worth being precise about what this is warning of, because it is NOT that
    the block failed. The block happened; you are reading the proof of it. What
    failed is the evidence trail, and the consequence is downstream and
    delayed: verify.py --evidence reads an absent heartbeat as "this gate never
    ran" and an absent block log as "this gate has never blocked anything".
    Both sentences would be false, and nobody would be in the room to correct
    them. The moment a human is definitely reading the guard's output is the
    moment it is blocking them, so that is where this goes."""
    if hb_state in (REC_OK, REC_DISABLED) and log_state == REC_OK:
        return ""
    lines = []
    if log_state != REC_OK:
        lines.append(
            f"THIS BLOCK WAS ENFORCED BUT NOT RECORDED: the block log could "
            f"not be written ({log_detail}). The block itself stands -- the "
            f"call did not run. What is lost is the audit trail, and an "
            f"evidence report built from that log will show this block as "
            f"never having happened.")
    if hb_state not in (REC_OK, REC_DISABLED):
        lines.append(
            f"THE LIVENESS RECORD IS ALSO FAILING: the heartbeat could not be "
            f"written ({hb_detail}). Until that path is writable, verify.py "
            f"--live and --evidence cannot tell this guard apart from one the "
            f"harness has never called, and will report it as never having "
            f"run. It has run; it just cannot say so.")
    lines.append(
        "Fix the directory permissions, then run verify.py. Nothing about the "
        "decision above changes either way -- bookkeeping failure never "
        "turns a block into an allow.")
    return "\n\n".join(lines)


# The states a trust-tier read can be in. Same defect class as the allowlist
# below, one rule over: `except Exception: return 0` reports an ABSENCE as a
# DECISION. Tier 0 is the correct *behaviour* in every one of these states --
# an unknown tier must fail closed, always, and that does not change -- but
# "your state file does not exist" and "you are at tier 0" are not the same
# message, and only one of them names something the operator can fix. The
# README's "why does it say tier 0" table is the user-facing version of this
# list; keep the two in step.
TIER_OK = "ok"
TIER_STATE_MISSING = "state_missing"
TIER_STATE_UNREADABLE = "state_unreadable"
TIER_FIELD_MISSING = "field_missing"
TIER_FIELD_INVALID = "field_invalid"

# What an unreadable tier is assumed to be. Not configurable on purpose: the
# whole point is that the fallback is the lowest privilege there is.
FALLBACK_TIER = 0


def read_trust_tier(config):
    """Read the trust tier from disk. Returns (state, tier, path, detail).

    `tier` is always a usable int -- FALLBACK_TIER for every state except OK
    -- so the decision path can ignore `state` entirely and still fail closed.
    `state` exists so the operator can be told whether that 0 was *read* or
    *assumed*. Never trust anything the session asserts about its own tier;
    only a value written to the state file counts."""
    path = os.path.join(config["_project_root"], config["state_path"])
    field = config["trust_tier_field"]
    try:
        with open(path) as f:
            raw = json.load(f)
    except FileNotFoundError:
        return TIER_STATE_MISSING, FALLBACK_TIER, path, ""
    except ValueError as exc:  # json.JSONDecodeError subclasses ValueError
        return TIER_STATE_UNREADABLE, FALLBACK_TIER, path, f"invalid JSON: {exc}"
    except (OSError, UnicodeDecodeError) as exc:
        return TIER_STATE_UNREADABLE, FALLBACK_TIER, path, \
            f"{type(exc).__name__}: {exc}"
    if not isinstance(raw, dict):
        return TIER_STATE_UNREADABLE, FALLBACK_TIER, path, \
            f"top level is {type(raw).__name__}, not an object"
    if field not in raw:
        return TIER_FIELD_MISSING, FALLBACK_TIER, path, \
            f"{len(raw)} key(s), none of them {field!r}"
    value = raw[field]
    # bool is a subclass of int, so `"trust_tier": true` would otherwise read
    # as tier 1. A quoted "1" is likewise a config mistake, not a tier -- the
    # old code coerced it with int() and silently granted the tier. Rejecting
    # both is a tightening, and tightening is the only safe direction here:
    # a tier that fails to parse can now only ever block more, never less.
    if isinstance(value, bool) or not isinstance(value, int):
        return TIER_FIELD_INVALID, FALLBACK_TIER, path, \
            f"{field} = {value!r} ({type(value).__name__}), not an integer"
    return TIER_OK, value, path, ""


def load_trust_tier(config):
    """Just the tier, for callers that do not care whether it was read or
    assumed. Anything user-facing should use read_trust_tier()."""
    return read_trust_tier(config)[1]


def _state_file_is_protected(path, config):
    """Whether the state file is one this guard refuses to let the agent
    write. Checked rather than asserted, because the fix note tells the
    operator a human has to do it -- and that is only true if we would in
    fact block the agent from doing it."""
    rel = os.path.basename(path)
    return any(rel == os.path.basename(p) for p in config["protected_paths"])


def tier_gated_note(state, tier, path, detail, config):
    """The paragraph appended to every tier-gated block, saying where the tier
    came from. When the read was clean this is one orienting sentence. When it
    was not, it says so in as many words: the block may not be a decision
    about you at all."""
    min_tier = config["min_tier_for_tier_gated"]
    field = config["trust_tier_field"]
    if state == TIER_OK:
        return (
            f"This rule is tier-gated: it stops blocking at trust tier "
            f"{min_tier} and above. Your tier is {tier}, read from {path}. "
            f"Raising it is a human's decision, not yours -- this guard never "
            f"writes that file."
        )

    why = {
        TIER_STATE_MISSING: f"there is no file at {path}",
        TIER_STATE_UNREADABLE: f"{path} could not be read ({detail})",
        TIER_FIELD_MISSING: f"{path} does not contain a {field!r} field "
                            f"({detail})",
        TIER_FIELD_INVALID: f"{path} has {detail}",
    }[state]

    fix = (
        f"A human has to create or fix that file -- the agent cannot, because "
        f"it is a protected path this guard refuses to let the agent write."
        if _state_file_is_protected(path, config) else
        f"Fix that file and the block goes away on its own."
    )
    first_run = (
        " If you installed this as a plugin, note that a plugin install "
        "writes no state file into your project; this is expected on first "
        "run, not a bug."
        if state == TIER_STATE_MISSING else ""
    )

    return (
        f"YOUR TRUST TIER WAS NOT READ -- IT WAS ASSUMED. This rule is "
        f"tier-gated and stops blocking at tier {min_tier}, but {why}, so the "
        f"guard fell back to tier {tier} and blocked.\n\n"
        f"The fallback is deliberate and is not going to change: a tier the "
        f"guard cannot read has to fail closed. But it does mean this block "
        f"may not be a policy decision about you -- it may be an "
        f"installation or config problem wearing the same message."
        f"{first_run} {fix} `verify.py --target <project>` reports the same "
        f"state outside of a block."
    )


# The states the git-push allowlist can be in. They are not the same thing
# and must not produce the same message. "the file does not exist" is an
# installation state a human has to fix; "the file exists and lists nothing"
# is a configuration mistake; "your remote is not on the list" is the rule
# doing its job. Collapsing the first two into the third reports an ABSENCE as
# a DECISION -- it sends the operator looking for a rule that is not the
# problem. The README's "four ways a push gets blocked" table is the
# user-facing version of this list; keep the two in step.
ALLOWLIST_OK = "ok"
ALLOWLIST_MISSING = "missing"
ALLOWLIST_EMPTY = "empty"
ALLOWLIST_UNREADABLE = "unreadable"


def read_approved_remotes(config):
    """Read the git-push allowlist. Returns (state, entries, path, detail).

    `entries` is always a list and is empty for every state except OK, so a
    caller that only wants the remotes can ignore the rest. `state` is what
    lets the block message say which of the three no-push situations the
    operator is actually in."""
    path = os.path.join(config["_project_root"], config["approved_remotes_file"])
    try:
        with open(path) as f:
            lines = f.readlines()
    except FileNotFoundError:
        return ALLOWLIST_MISSING, [], path, ""
    except OSError as exc:
        # Present but unreadable (permissions, a directory, a bad mount). This
        # is NOT "no remotes are approved" -- we do not know what it says.
        return ALLOWLIST_UNREADABLE, [], path, f"{type(exc).__name__}: {exc}"
    except UnicodeDecodeError as exc:
        return ALLOWLIST_UNREADABLE, [], path, f"UnicodeDecodeError: {exc}"
    entries = [l.strip() for l in lines if l.strip() and not l.startswith("#")]
    if not entries:
        return ALLOWLIST_EMPTY, [], path, f"{len(lines)} line(s), none of them a remote"
    return ALLOWLIST_OK, entries, path, ""


def load_approved_remotes(config):
    """Just the approved remotes, for callers that do not care why the list
    is empty. Anything user-facing should use read_approved_remotes()."""
    return read_approved_remotes(config)[1]


# ---------------------------------------------------------------------------
# Shell awareness (0.9.0)
#
# Up to 0.8.x every rule was a regular expression over the raw command text.
# That stops the plain spelling of an action and misses the same action spelled
# any other way: `\git push`, `g''it push`, `/usr/bin/git push`,
# `X=git; $X push`, `bash -c '...'`, `eval ...`, `git -C . push`, backticks.
# hook-gauntlet's fuzzer found 22 such bypasses in 61 mutants of five seeds
# (docs/hardening-0.9.md has the before/after numbers).
#
# The fix is not a cleverer regex. The command is tokenized the way a POSIX
# shell would tokenize it, split into simple commands, and each simple command
# is normalized: wrappers (`env`, `sudo`, `timeout`, `xargs`, ...) and
# assignments are stripped, the program is reduced to its basename, simple
# variable indirection is resolved, and code handed to another shell
# (`bash -c`, `sh -c`, `eval`, `env -S`, `ssh host cmd`, `find -exec`,
# `$(...)`, backticks, `echo ... | bash`, heredocs fed to a shell) is parsed
# recursively. Rules then run on the raw text AND on every normalized command,
# so 0.9.0 blocks everything 0.8.x blocked, with two deliberate exceptions,
# both prose rather than commands: the body of a heredoc fed to a program that
# does not execute it (`cat > notes.md <<EOF`), and the Bash tool's
# `description` field. Action rules no longer read either. Credential rules
# (secret_patterns, and rules with "scope": "full") still read everything.
#
# This is still a command-string guard. A script written to disk and then run,
# a persistent git alias, or a program name built at run time from something
# other than a variable in the same command, are out of its reach. Put the real
# boundary (credentials, network, permissions) outside the command string.
# ---------------------------------------------------------------------------

_MAX_SHELL_DEPTH = 6

_SHELLS = frozenset(("sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish",
                     "su"))
_INTERPRETER_RE = re.compile(
    r"^(python[0-9.]*|pypy[0-9.]*|node|nodejs|deno|bun|perl[0-9.]*|"
    r"ruby[0-9.]*|php[0-9.]*)$")
# Shell reserved words that can stand in front of a command.
_KEYWORDS = frozenset(("if", "then", "else", "elif", "fi", "do", "done",
                       "while", "until", "!", "{", "}", "function", "coproc"))
# Programs that run the rest of their arguments as a command, mapped to the
# options that consume a separate argument. A trailing integer is the number of
# positional arguments to skip before the command (timeout DURATION).
_WRAPPERS = {
    "command": (frozenset(), 0),
    "builtin": (frozenset(), 0),
    "exec": (frozenset(("-a",)), 0),
    "nohup": (frozenset(), 0),
    "time": (frozenset(), 0),
    "nice": (frozenset(("-n", "--adjustment")), 0),
    "ionice": (frozenset(("-c", "-n", "-p", "-P", "-u", "--class",
                          "--classdata")), 0),
    "timeout": (frozenset(("-s", "--signal", "-k", "--kill-after")), 1),
    "stdbuf": (frozenset(("-i", "-o", "-e", "--input", "--output",
                          "--error")), 0),
    "setsid": (frozenset(), 0),
    "chronic": (frozenset(), 0),
    "unbuffer": (frozenset(), 0),
    "noglob": (frozenset(), 0),
    "nocorrect": (frozenset(), 0),
    "sudo": (frozenset(("-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U",
                        "-T", "--user", "--group", "--chdir", "--host",
                        "--prompt", "--role", "--type", "--other-user",
                        "--command-timeout", "--close-from")), 0),
    "doas": (frozenset(("-u", "-C")), 0),
    "xargs": (frozenset(("-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s",
                         "--arg-file", "--delimiter", "--max-args",
                         "--max-procs", "--max-lines", "--max-chars",
                         "--replace")), 0),
}
_ENV_WITH_ARG = frozenset(("-u", "--unset", "-C", "--chdir"))
_SSH_WITH_ARG = frozenset(("-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i",
                           "-J", "-L", "-l", "-m", "-O", "-o", "-p", "-Q",
                           "-R", "-S", "-W", "-w", "-B"))
_GIT_WITH_ARG = frozenset(("-C", "-c", "--git-dir", "--work-tree",
                           "--namespace", "--config-env", "--super-prefix"))
_DECLARE = frozenset(("export", "declare", "local", "readonly", "typeset"))
_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\+?=(.*)$", re.S)
_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
# Placeholder for a command substitution once its inner command has been
# parsed on its own. It looks like an unresolved variable on purpose: a program
# name containing it is "computed at run time" and handled as such.
_SUB = "${__gate_guard_substitution__}"
_PUNCT = ";&|()<>\n"
_OP_RE = re.compile(r"&>>|&>|>>|>&|>\||<<<|<<-|<<|<>|<&|<|>|\|\||\|&|\||&&|"
                    r";;&|;;|;&|;|&|\(|\)|\n")
_REDIRECT_OPS = frozenset(("&>>", "&>", ">>", ">&", ">|", "<<<", "<<-", "<<",
                           "<>", "<&", "<", ">"))
_WRITE_REDIRECTS = frozenset(("&>>", "&>", ">>", ">&", ">|", "<>", ">"))
# When a program name is only known at run time (`$CMD install x`), the guard
# checks what it could plausibly be: each of these in its place. Only arguments
# that make a gated action with one of them can trigger a block, so
# `$PYTHON -m pytest` stays allowed.
_DYNAMIC_STAND_INS = ("git", "pip", "pip3", "pipx", "npm", "pnpm", "yarn",
                      "cargo", "gem", "go", "apt", "apt-get", "brew", "rm",
                      "mv", "cp", "tee", "curl", "wget", "bash")


class ShellCommand(object):
    """One simple command after normalization."""
    __slots__ = ("words", "redirects", "dynamic", "flags", "push_redirect")

    def __init__(self, words, redirects, dynamic):
        self.words = words          # program first, wrappers stripped
        self.redirects = redirects  # [(operator, target), ...]
        self.dynamic = dynamic      # program name computed at run time
        self.flags = ""
        self.push_redirect = ""     # git config that can reroute a push

    def text(self):
        return " ".join(self.words)


class ShellParse(object):
    """Everything the guard learned from one shell command string."""

    def __init__(self, raw):
        self.raw = raw
        self.ok = True              # False: tokenizing failed somewhere
        self.commands = []          # every ShellCommand, nesting flattened
        self.scan_text = raw        # raw text minus heredoc data bodies
        self.data_heredocs = 0

    def views(self):
        """(label, text) pairs the rules are matched against, besides the
        scan text: each normalized command, and for a program computed at run
        time, the same arguments under each stand-in program name."""
        out = []
        for cmd in self.commands:
            if not cmd.words:
                continue
            out.append((None, cmd.text()))
            if cmd.dynamic:
                rest = " ".join(cmd.words[1:])
                out.extend(("dynamic", p + " " + rest)
                           for p in _DYNAMIC_STAND_INS)
        return out

    def git_pushes(self):
        """Every `git push` / `git send-pack` found, after normalization, as
        (arguments, redirect); `redirect` names config on the same command
        line that can change where the push goes, or is ""."""
        out = []
        for cmd in self.commands:
            w = cmd.words
            if (len(w) >= 2 and w[1] in ("push", "send-pack")
                    and (w[0] == "git" or cmd.dynamic)):
                out.append((w[2:], cmd.push_redirect))
        return out


def _split_words(text):
    try:
        return shlex.split(text, comments=False, posix=True)
    except ValueError:
        return text.split()


def _prepass(text):
    """Quote-aware cleanup before tokenizing, mirroring what a shell does and
    shlex does not: drop comments (a `#` that starts a word), drop
    backslash-newline continuations, turn backticks into `$(...)`, and cut out
    heredoc bodies, which are not shell syntax for the line that opens them.

    Returns (lexable_text, heredocs); each heredoc is
    (header_line, body, body_start, body_end) in original-text offsets.
    """
    out = []
    heredocs = []
    pending = []          # heredocs opened on the current line: (marker, tabs)
    line_start = 0        # index into `out` where the current line begins
    i, n = 0, len(text)
    quote = None          # None, "'" or '"'
    in_tick = False
    while i < n:
        c = text[i]
        if quote == "'":
            out.append(c)
            if c == "'":
                quote = None
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            if text[i + 1] == "\n":
                i += 2
                continue
            out.append(text[i:i + 2])
            i += 2
            continue
        if c == "`":
            out.append(")" if in_tick else "$(")
            in_tick = not in_tick
            i += 1
            continue
        if quote == '"':
            out.append(c)
            if c == '"':
                quote = None
            i += 1
            continue
        # Unquoted from here on.
        if c in ("'", '"'):
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "#":
            prev = out[-1][-1] if out and out[-1] else "\n"
            if prev in " \t\n;&|()<>":
                while i < n and text[i] != "\n":
                    i += 1
                continue
        if (c == "<" and text.startswith("<<", i)
                and not text.startswith("<<<", i)
                and not (out and out[-1].endswith("<"))):
            m = re.match(r"<<(-?)[ \t]*(\\?)(['\"]?)([A-Za-z0-9_.@:+-]+)\3",
                         text[i:])
            if m:
                pending.append((m.group(4), bool(m.group(1))))
                out.append(m.group(0))
                i += len(m.group(0))
                continue
        if c == "\n":
            out.append(c)
            i += 1
            if pending:
                header = "".join(out[line_start:]).rstrip("\n")
                for marker, tabs in pending:
                    start = j = i
                    end = None
                    while j <= n:
                        k = text.find("\n", j)
                        line = text[j:] if k < 0 else text[j:k]
                        if (line.lstrip("\t") if tabs else line).strip() == marker:
                            end = j
                            j = n if k < 0 else k + 1
                            break
                        if k < 0:
                            j = n
                            break
                        j = k + 1
                    body_end = end if end is not None else n
                    heredocs.append((header, text[start:body_end], start, j))
                    i = j
                pending = []
            line_start = len(out)
            continue
        out.append(c)
        i += 1
    if pending:
        # Opened on the last line with no body at all.
        header = "".join(out[line_start:])
        for marker, _tabs in pending:
            heredocs.append((header, "", n, n))
    return "".join(out), heredocs


def _tokens(text):
    lexer = shlex.shlex(text, posix=True, punctuation_chars=_PUNCT)
    lexer.whitespace_split = True
    lexer.whitespace = " \t\r"
    lexer.commenters = ""
    return list(lexer)


def _raw_commands(tokens):
    """Split a token stream into simple commands. Returns a list of
    (words, redirects, separator_before) tuples; `$( ... )` contents become
    commands of their own and leave a placeholder word behind."""
    cmds = []
    cur = ([], [], None)
    stack = []
    pending = None

    def finish(sep):
        if cur[0] or cur[1]:
            cmds.append(cur)
        return ([], [], sep)

    for tok in tokens:
        if tok and all(ch in _PUNCT for ch in tok):
            for op in _OP_RE.findall(tok):
                if op in _REDIRECT_OPS:
                    pending = op
                elif op == "(":
                    if cur[0] and cur[0][-1].endswith("$"):
                        cur[0][-1] = cur[0][-1][:-1] + _SUB
                        stack.append(cur)
                        cur = ([], [], None)
                    else:
                        cur = finish("(")
                        stack.append(None)
                elif op == ")":
                    cur = finish(")")
                    if stack:
                        saved = stack.pop()
                        if saved is not None:
                            cur = saved
                else:
                    cur = finish(op)
            continue
        if pending is not None:
            cur[1].append((pending, tok))
            pending = None
        elif tok in ("{", "}"):
            cur = finish(tok)
        else:
            cur[0].append(tok)
    finish(None)
    # Unclosed substitutions: keep their outer command too.
    for saved in stack:
        if saved is not None and (saved[0] or saved[1]):
            cmds.append(saved)
    return cmds


def _substitute(word, variables):
    return _VAR_RE.sub(
        lambda m: variables.get(m.group(1) or m.group(2), m.group(0)), word)


def _inner_substitutions(word):
    """Bodies of `$( ... )` inside one word (quoted substitutions survive
    tokenizing as part of a word)."""
    bodies = []
    i = word.find("$(")
    while i >= 0:
        depth, j = 0, i + 1
        while j < len(word):
            if word[j] == "(":
                depth += 1
            elif word[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        bodies.append(word[i + 2:j])
        i = word.find("$(", j)
    return bodies


_LITERAL = r"""[rbuRBU]{0,2}("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')"""
_LITERAL_RE = re.compile(_LITERAL)
_MAX_CODE_LITERALS = 400


# Calls that run a command: Python os/subprocess/asyncio, Node child_process,
# Ruby/Perl system and exec. A literal passed to one of these is a command.
_EXEC_SINK_RE = re.compile(
    r"\b(system|popen|run|call|check_call|check_output|Popen|getoutput|"
    r"getstatusoutput|exec|execSync|execFile|execFileSync|spawn|spawnSync|"
    r"execl|execlp|execv|execvp|execve|execvpe|spawnl|spawnlp|spawnv|"
    r"spawnvp|create_subprocess_exec|create_subprocess_shell)\s*\(\s*")
_LITERAL_SEQ_RE = re.compile(
    r"\[?\s*(" + _LITERAL + r"(?:\s*,\s*" + _LITERAL + r")*)")


def _scan_code(code, res, depth):
    """Code for another language (python -c, node -e, a heredoc fed to an
    interpreter) cannot be parsed here, but the command it runs is usually a
    string literal handed to an exec call: `os.system('...')`,
    `execSync("...")`, or an argument list `subprocess.run(["git", "push",
    url])`. Those literals are parsed as shell commands. Literals that are
    not passed to an exec call are data (test fixtures, messages) and are
    left to the raw-text rules, as in 0.8.x."""
    found = 0
    for m in _EXEC_SINK_RE.finditer(code):
        seq = _LITERAL_SEQ_RE.match(code, m.end())
        if not seq:
            continue
        words = [lit[1:-1] for lit in _LITERAL_RE.findall(seq.group(1))]
        if len(words) == 1:
            _parse_into(words[0], res, {}, depth + 1)
        else:
            _parse_into(" ".join(shlex.quote(w) for w in words), res, {},
                        depth + 1)
        found += 1
        if found >= _MAX_CODE_LITERALS:
            return


def _skip_options(words, i, with_arg):
    while i < len(words):
        w = words[i]
        if w == "--":
            return i + 1
        if not w.startswith("-") or w == "-":
            return i
        i += 2 if w in with_arg else 1
    return i


def _parse_into(text, res, variables, depth):
    if depth > _MAX_SHELL_DEPTH:
        return
    lexable, heredocs = _prepass(text)
    data_spans = []
    for header, body, start, end in heredocs:
        probe = ShellParse(header)
        try:
            _parse_lexable(header, probe, dict(variables), depth + 1)
        except ValueError:
            probe.ok = False
        # A body fed to a shell (or to a program named at run time) is shell
        # code and is parsed; one fed to an interpreter is code we cannot
        # parse: it stays in the scan text and its string literals are
        # parsed as shell commands. Anything else is data.
        shell_fed = (not probe.ok) or any(
            c.dynamic or (c.words and c.words[0] in _SHELLS | {"ssh"})
            for c in probe.commands)
        interp_fed = any(c.words and _INTERPRETER_RE.match(c.words[0])
                         for c in probe.commands)
        if shell_fed:
            _parse_into(body, res, variables, depth + 1)
        elif interp_fed:
            _scan_code(body, res, depth)
        else:
            data_spans.append((start, end))
    if depth == 0 and data_spans:
        kept, last = [], 0
        for start, end in data_spans:
            kept.append(text[last:start])
            last = end
        kept.append(text[last:])
        res.scan_text = "".join(kept)
        res.data_heredocs = len(data_spans)
    try:
        _parse_lexable(lexable, res, variables, depth)
    except ValueError:
        res.ok = False  # unbalanced quotes: the raw-text rules still apply


def _parse_lexable(lexable, res, variables, depth):
    prev = None
    for words, redirects, sep in _raw_commands(_tokens(lexable)):
        for w in list(words) + [t for _op, t in redirects]:
            for body in _inner_substitutions(w):
                _parse_into(body, res, variables, depth + 1)
        words = [w if "$(" not in w else re.sub(r"\$\(.*\)", _SUB, w, flags=re.S)
                 for w in words]
        cmd = _normalize(words, redirects, res, variables, depth)
        if cmd is None:
            prev = None
            continue
        res.commands.append(cmd)
        # `echo 'git push x' | bash`: the text piped into a shell is code.
        if (sep in ("|", "|&") and prev is not None and cmd.words
                and cmd.words[0] in _SHELLS and "c" not in cmd.flags
                and prev.words and prev.words[0] in ("echo", "printf")):
            args = [a for a in prev.words[1:] if not a.startswith("-")]
            _parse_into(" ".join(args).replace("\\n", "\n"), res, variables,
                        depth + 1)
        prev = cmd


def _normalize(words, redirects, res, variables, depth):
    """Strip what stands in front of the real program and return a
    ShellCommand, or None if nothing is left to run."""
    words = [_substitute(w, variables) for w in words]
    redirects = [(op, _substitute(t, variables)) for op, t in redirects]
    i = 0
    while i < len(words):
        w = words[i]
        if w in _KEYWORDS:
            i += 1
            continue
        m = _ASSIGN_RE.match(w)
        if m:
            variables[m.group(1)] = m.group(2)
            i += 1
            continue
        # Lower-cased: on a case-insensitive filesystem (macOS by default)
        # `GIT` and `/usr/bin/Curl` run git and curl.
        prog = (os.path.basename(w.rstrip("/")) or w).lower()
        if prog in _DECLARE:
            for a in words[i + 1:]:
                m = _ASSIGN_RE.match(a)
                if m:
                    variables[m.group(1)] = m.group(2)
            return ShellCommand([prog] + words[i + 1:], redirects, False)
        if prog == "env":
            j = i + 1
            while j < len(words):
                a = words[j]
                if a in ("-S", "--split-string") and j + 1 < len(words):
                    words = _split_words(words[j + 1]) + words[j + 2:]
                    break
                if a.startswith("--split-string="):
                    words = _split_words(a.split("=", 1)[1]) + words[j + 1:]
                    break
                if a.startswith("-S") and len(a) > 2:
                    words = _split_words(a[2:]) + words[j + 1:]
                    break
                if a == "--":
                    j += 1
                    words = words[j:]
                    break
                if not a.startswith("-") or a == "-":
                    words = words[j:]
                    break
                j += 2 if a in _ENV_WITH_ARG else 1
            else:
                words = []
            words = [_substitute(x, variables) for x in words]
            i = 0
            continue
        if prog in _WRAPPERS:
            with_arg, positional = _WRAPPERS[prog]
            i = _skip_options(words, i + 1, with_arg) + positional
            continue
        if prog == "watch":
            rest = words[_skip_options(words, i + 1, frozenset(("-n", "--interval"))):]
            _parse_into(" ".join(rest), res, variables, depth + 1)
            return ShellCommand([prog] + rest, redirects, False)
        words = [prog] + words[i + 1:]
        break
    else:
        return ShellCommand([], redirects, False) if redirects else None

    prog, args = words[0], words[1:]
    cmd = ShellCommand(words, redirects, "$" in prog)
    if prog in _SHELLS:
        for k, a in enumerate(args):
            is_c = (a in ("-c", "--command") or
                    (prog != "su" and re.match(r"^-[A-Za-z]*c[A-Za-z]*$", a)))
            if is_c:
                cmd.flags += "c"
                if k + 1 < len(args):
                    _parse_into(args[k + 1], res, variables, depth + 1)
                break
    elif _INTERPRETER_RE.match(prog):
        for k, a in enumerate(args[:-1]):
            if a in ("-c", "-e", "-E", "-r", "--eval", "-p", "--print"):
                _scan_code(args[k + 1], res, depth)
    elif prog == "eval":
        _parse_into(" ".join(args), res, variables, depth + 1)
    elif prog in ("ssh", "scp", "sftp"):
        for value in _ssh_option_commands(args):
            _parse_into(value, res, variables, depth + 1)
        j = _skip_options(args, 0, _SSH_WITH_ARG)
        if prog == "ssh" and j + 1 < len(args):
            _parse_into(" ".join(args[j + 1:]), res, variables, depth + 1)
    elif prog == "find":
        k = 0
        while k < len(args):
            if args[k] in ("-exec", "-execdir", "-ok", "-okdir"):
                end = k + 1
                while end < len(args) and args[end] not in (";", "+"):
                    end += 1
                inner = _normalize(args[k + 1:end], [], res, variables, depth + 1)
                if inner is not None:
                    res.commands.append(inner)
                k = end
            k += 1
    elif prog == "git":
        words, redirect = _git_canonical(args, res, variables, depth)
        cmd.words = ["git"] + words
        cmd.push_redirect = redirect
    return cmd


# ssh options whose value is a command ssh runs on THIS machine.
_SSH_LOCAL_COMMAND_KEYS = ("proxycommand", "localcommand", "knownhostscommand")
# ssh options that send the connection somewhere other than the host named.
_SSH_REDIRECT_KEYS = ("hostname", "proxycommand", "proxyjump")


def _ssh_options(args):
    """(key, value) for every `-o KEY=VALUE`, `-o 'KEY VALUE'` and
    `-oKEY=VALUE` in an ssh/scp/sftp argument list, key lower-cased."""
    out = []
    for k, a in enumerate(args):
        if a == "-o" and k + 1 < len(args):
            opt = args[k + 1]
        elif a.startswith("-o") and len(a) > 2:
            opt = a[2:]
        else:
            continue
        m = re.match(r"\s*([A-Za-z]+)\s*(?:=|\s)\s*(.*)$", opt, re.S)
        if m:
            out.append((m.group(1).lower(), m.group(2)))
    return out


def _ssh_option_commands(args):
    return [v for k, v in _ssh_options(args) if k in _SSH_LOCAL_COMMAND_KEYS]


def _ssh_redirects(command):
    """True when an ssh command line (GIT_SSH_COMMAND, core.sshCommand) can
    connect somewhere other than the host git hands it."""
    words = _split_words(command)
    if not words or os.path.basename(words[0]).lower() != "ssh":
        return True  # not ssh at all: it can do anything with the host
    args = words[1:]
    if any(re.match(r"^-[A-Za-z]*[JFW]", a) for a in args):
        return True
    return any(k in _SSH_REDIRECT_KEYS for k, _v in _ssh_options(args))


# git config whose value git runs through the shell. Parsed like a `!` alias.
_GIT_COMMAND_KEY_RE = re.compile(
    r"^(core\.(fsmonitor|pager|editor|sshcommand|gitproxy|alternaterefscommand)"
    r"|sequence\.editor|pager\..+|diff\.external|diff\..+\.(command|textconv)"
    r"|(diff|merge)tool\..+\.cmd|merge\..+\.driver"
    r"|filter\..+\.(clean|smudge|process)|credential(\..+)?\.helper"
    r"|gpg(\..+)?\.program|uploadpack\.packobjectshook)$")
# git config that changes where a push goes: URL rewriting, remote
# definitions, included config files, and the transport command.
_GIT_REDIRECT_KEY_RE = re.compile(
    r"^(url\..+\.(push)?insteadof|remote\..+|include\.path|includeif\..+"
    r"|core\.gitproxy)$")
# Environment that injects git config or replaces the transport.
_GIT_REDIRECT_ENV = ("GIT_CONFIG_PARAMETERS", "GIT_CONFIG_GLOBAL",
                     "GIT_CONFIG_SYSTEM", "GIT_CONFIG", "GIT_SSH",
                     "GIT_PROXY_COMMAND")


def _git_config_pairs(args, variables):
    """Config set for one git invocation, as (key lower-cased, value): `-c`,
    `--config-env`, and GIT_CONFIG_KEY_n/GIT_CONFIG_VALUE_n."""
    pairs = []
    j = 0
    while j < len(args) and args[j].startswith("-") and args[j] != "--":
        a = args[j]
        if a == "-c" and j + 1 < len(args):
            key, _, value = args[j + 1].partition("=")
            pairs.append((key.lower(), value))
        elif a.startswith("--config-env"):
            spec = a.split("=", 1)[1] if "=" in a else (
                args[j + 1] if j + 1 < len(args) else "")
            key, _, env = spec.rpartition("=")
            pairs.append((key.lower(), variables.get(env, "")))
        j += 2 if a in _GIT_WITH_ARG else 1
    for name, key in variables.items():
        m = re.match(r"^GIT_CONFIG_KEY_(\d+)$", name)
        if m:
            pairs.append((key.lower(),
                          variables.get("GIT_CONFIG_VALUE_" + m.group(1), "")))
    return pairs


def _git_canonical(args, res, variables, depth):
    """`git [global options] SUBCOMMAND ...` -> ([SUBCOMMAND, ...], redirect),
    with `-c alias.NAME=...` aliases defined on the same command line resolved
    and config values that git runs as commands parsed as commands.
    `redirect` names what on this command line can change where a push goes,
    or is "" when nothing does."""
    aliases = {}
    redirect = ""
    for key, value in _git_config_pairs(args, variables):
        if key.startswith("alias."):
            aliases[key[len("alias."):]] = value
        if _GIT_COMMAND_KEY_RE.match(key):
            _parse_into(value[1:] if value.startswith("!") else value, res,
                        variables, depth + 1)
        if _GIT_REDIRECT_KEY_RE.match(key) or (
                key == "core.sshcommand" and _ssh_redirects(value)):
            redirect = redirect or key
    for name in _GIT_REDIRECT_ENV:
        if name in variables:
            redirect = redirect or name
    if "GIT_SSH_COMMAND" in variables:
        _parse_into(variables["GIT_SSH_COMMAND"], res, variables, depth + 1)
        if _ssh_redirects(variables["GIT_SSH_COMMAND"]):
            redirect = redirect or "GIT_SSH_COMMAND"
    j = 0
    while j < len(args) and args[j].startswith("-"):
        a = args[j]
        if a == "--":
            j += 1
            break
        j += 2 if a in _GIT_WITH_ARG else 1
    rest = args[j:]
    if rest and rest[0].lower() in aliases:
        value = aliases[rest[0].lower()]
        if value.startswith("!"):
            _parse_into(value[1:] + " " + " ".join(rest[1:]), res, variables,
                        depth + 1)
            return [rest[0]] + rest[1:], redirect
        rest = _split_words(value) + rest[1:]
    return rest, redirect


def parse_shell(command):
    """Parse one shell command string. Never raises."""
    res = ShellParse(command)
    try:
        _parse_into(command, res, {}, 0)
    except RecursionError:
        res.ok = False
    return res


# ---------------------------------------------------------------------------
# Protected paths, including the guard's own files.
# ---------------------------------------------------------------------------

def self_protected_paths(config):
    """Files no agent tool call may modify regardless of `protected_paths`:
    the guard's own config (every place it is looked for), the guard script,
    the push allowlist, the state file, and the hook registration. Without
    this, an agent could write a `gate-guard.config.json` with empty rule
    lists into its working directory -- the first place the config is looked
    for -- and every later call would pass. Set "self_protect": false (in a
    config the agent cannot write) to turn it off."""
    if not config.get("self_protect", True):
        return []
    root = config["_project_root"]
    script = os.path.abspath(__file__)
    paths = [CONFIG_FILENAME, ".claude/settings.json",
             ".claude/settings.local.json",
             config["approved_remotes_file"], config["state_path"],
             script,
             os.path.join(os.path.dirname(script), "hooks", "hooks.json"),
             os.path.join(root, config["approved_remotes_file"]),
             os.path.join(root, config["state_path"]),
             os.path.expanduser("~/.claude/settings.json")]
    paths.extend(p for p, _origin in config_search_paths())
    if config.get("_config_path"):
        paths.append(config["_config_path"])
    return paths


def _path_matches(path, entry, cwd):
    """True when `path` (as written in a tool call) names the protected
    `entry`. Absolute entries are compared as absolute paths; relative
    entries match the path or any path that ends in them. Compared without
    case: on a case-insensitive filesystem (macOS by default) `state.json`
    IS `STATE.json`, and refusing a same-name-but-case file on Linux is the
    cheap direction to be wrong in."""
    if not path or not entry:
        return False
    if entry.startswith("~"):
        entry = os.path.expanduser(entry)
    norm = os.path.normpath(path).lower()
    cwd = cwd.lower()
    if os.path.isabs(entry):
        norm = os.path.normpath(os.path.expanduser(os.path.expandvars(path)))
        full = norm if os.path.isabs(norm) else os.path.join(cwd, norm)
        return os.path.normpath(full).lower() == os.path.normpath(entry).lower()
    entry = os.path.normpath(entry).lower()
    full = os.path.normpath(norm if os.path.isabs(norm) else os.path.join(cwd, norm))
    return (norm == entry or norm.endswith(os.sep + entry)
            or full.endswith(os.sep + entry))


def protected_entry_for(path, config):
    """The protected entry `path` matches, or None."""
    cwd = os.getcwd()
    for entry in list(config["protected_paths"]) + self_protected_paths(config):
        if _path_matches(path, entry, cwd):
            return entry
    return None


# Programs whose every operand is modified (or removed).
_MODIFY_ANY = frozenset(("rm", "unlink", "shred", "truncate", "chmod", "chown",
                         "chgrp", "tee", "mv", "rmdir", "touch"))
# Programs where only the destination (last operand, or -t DIR) is modified.
_MODIFY_DEST = frozenset(("cp", "install", "ln", "rsync", "scp"))
_IN_PLACE = re.compile(r"^(-[A-Za-z]*i.*|--in-place.*)$")


def _modified_paths(cmd):
    """Paths a normalized shell command would write, as written."""
    out = [t for op, t in cmd.redirects
           if op in _WRITE_REDIRECTS and not re.match(r"^(\d+|-)$", t)]
    if not cmd.words:
        return out
    prog, args = cmd.words[0], cmd.words[1:]
    operands = [a for a in args if not a.startswith("-")]
    if prog in _MODIFY_ANY:
        out.extend(operands)
    elif prog in _MODIFY_DEST:
        for k, a in enumerate(args):
            if a in ("-t", "--target-directory") and k + 1 < len(args):
                out.append(args[k + 1])
            elif a.startswith("--target-directory="):
                out.append(a.split("=", 1)[1])
        if operands:
            out.append(operands[-1])
    elif prog in ("sed", "gsed", "perl") and any(_IN_PLACE.match(a) for a in args):
        out.extend(operands)
    elif prog in ("awk", "gawk") and "inplace" in args:
        out.extend(operands)
    elif prog == "dd":
        out.extend(a[3:] for a in args if a.startswith("of="))
    elif prog == "git" and args[:1] and args[0] in ("rm", "mv", "checkout",
                                                     "restore"):
        out.extend(a for a in args[1:] if not a.startswith("-"))
    return out


def flatten(obj):
    """Collapse a tool_input dict into one searchable string."""
    if isinstance(obj, str):
        return obj
    if isinstance(obj, dict):
        return " ".join(flatten(v) for v in obj.values())
    if isinstance(obj, list):
        return " ".join(flatten(v) for v in obj)
    return str(obj)


def _protected_message(rel, entry, config):
    if entry not in config["protected_paths"]:
        return (
            f"`{rel}` is one of the approval gate's own files (its config, "
            "its script, its allowlist, its state file or the hook "
            "registration). An agent that can edit the rules it runs under "
            "has no rules, so these are protected whatever protected_paths "
            "says. A human edits them, outside the agent."
        )
    return (
        f"`{rel}` is a protected file and cannot be modified by this "
        "agent, by design. Update state through your dedicated state "
        "writer instead of editing it directly."
    )


def normalize_payload(payload):
    """Give a hook payload from another harness the shape the rules read.

    Claude Code and Codex CLI send `{"tool_name", "tool_input"}`; Gemini CLI
    does too, under its own tool names (handled by SHELL_TOOL_NAMES and
    WRITE_TOOL_NAMES). Freehand's `pre_bash` sends the command at the top
    level with no tool name at all, so without this step every Freehand call
    read as an empty one and was allowed. Anything else comes back unchanged.
    """
    if not isinstance(payload, dict) or payload.get("tool_name"):
        return payload
    command = payload.get("command")
    if payload.get("event") == "pre_bash" and isinstance(command, str):
        out = {"tool_name": SHELL_TOOL_NAME,
               "tool_input": {"command": command}}
        for key in ("session_id", "session", "cwd"):
            if key in payload:
                out["session_id" if key == "session" else key] = payload[key]
        out["hook_event_name"] = "pre_bash"
        return out
    return payload


def patch_paths(patch_text):
    """The files an `apply_patch` patch adds, updates, deletes or moves to."""
    if not isinstance(patch_text, str):
        return []
    paths = []
    for line in patch_text.splitlines():
        for header in PATCH_PATH_HEADERS:
            if line.startswith(header):
                path = line[len(header):].strip()
                if path:
                    paths.append(path)
    return paths


def check_patch_write(tool_name, tool_input, config):
    if tool_name != PATCH_TOOL_NAME:
        return None
    for path in patch_paths(tool_input.get("command")):
        hit = check_protected_write("Write", {"file_path": path}, config)
        if hit:
            return hit
    return None


def check_protected_write(tool_name, tool_input, config):
    if tool_name not in WRITE_TOOL_NAMES:
        return None
    path = tool_input.get("file_path", "") or tool_input.get("notebook_path", "")
    if not path or not isinstance(path, str):
        return None
    try:
        rel = os.path.relpath(os.path.abspath(path), config["_project_root"])
    except ValueError:
        rel = path
    for entry in (rel, os.path.basename(rel)):
        if entry in config["protected_paths"]:
            return ("PROTECTED_FILE", _protected_message(rel, entry, config))
    entry = protected_entry_for(path, config)
    if entry is not None:
        return ("PROTECTED_FILE", _protected_message(rel, entry, config))
    return None


def check_shell_write_to_protected(tool_name, text, config, parsed=None):
    if tool_name not in SHELL_TOOL_NAMES:
        return None
    if parsed is not None:
        for cmd in parsed.commands:
            for path in _modified_paths(cmd):
                entry = protected_entry_for(path, config)
                if entry is not None:
                    return (
                        "PROTECTED_FILE_SHELL",
                        _protected_message(path, entry, config) +
                        " That includes the shell: `"
                        + cmd.text()[:120] + "` would modify it.",
                    )
    for rel in config["protected_paths"]:
        base = os.path.basename(rel)
        if base not in text:
            continue
        esc = re.escape(base)
        redirect = re.search(r">>?\s*\S*" + esc, text)
        verb = re.search(r"(^|[;&|]|\s)(" + SHELL_WRITE_VERBS + r")\s[^;&|]*" + esc, text)
        if redirect or verb:
            return (
                "PROTECTED_FILE_SHELL",
                f"`{rel}` cannot be modified from the shell either. Protected "
                "files are outside this agent's control through every tool, "
                "not just structured write/edit calls.",
            )
    return None


def check_secret_leak(text, config):
    for pat in config["secret_patterns"]:
        if re.search(pat, text):
            return (
                "SECRET_IN_COMMAND",
                "That command contains a live-credential-shaped string. Never "
                "put a token in a command, a file, or a commit -- read it "
                "from your secrets store at runtime instead.",
            )
    if re.search(r"(cat|head|tail|less|more|xxd|base64)\s+[^\n;|&]*\.env\b"
                 r"[^\n]*(\||>|curl|nc\b|wget)", text):
        return (
            "SECRET_IN_COMMAND",
            "Piping a .env file into another file or a network call is "
            "blocked. Credentials stay on this machine.",
        )
    return None


# A push command that names no host at all -- `git push origin main` -- can
# never match a URL-prefix allowlist, because the match is against the
# destination as written and the alias is resolved by git, not by us. That
# is a different mistake from pushing to a genuinely unapproved host, and the
# fix is different too, so it gets its own sentence.
_HOST_IN_COMMAND = re.compile(r"://|\bgit@|[A-Za-z0-9-]+\.[A-Za-z]{2,}[/:]")

# How many approved remotes to name in a block message before truncating.
_MAX_REMOTES_SHOWN = 5


def _allowlist_fix_note(path, filename):
    """The same two facts every not-configured case needs: where the file
    goes, and that the agent must not create it itself."""
    return (
        f"A human has to create it, at:\n    {path}\n"
        "one approved remote prefix per line ('#' comments allowed), e.g. "
        "`github.com/your-org/`.\n"
        f"Do not create it yourself: `{filename}` is a protected path, so "
        "writing it is blocked too, by design -- an agent that can edit its "
        "own allowlist does not have one. File an approval request instead."
    )


# Options of `git push` / `git send-pack` that take a separate value.
_PUSH_WITH_ARG = frozenset(("-o", "--push-option", "--repo", "--receive-pack",
                            "--exec"))


def push_destination(args):
    """The repository a push sends to, as written: the first operand, else
    `--repo`. None when there is neither (a bare `git push`)."""
    repo = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return args[i + 1] if i + 1 < len(args) else repo
        if a.startswith("--repo="):
            repo = a.split("=", 1)[1]
        elif a in _PUSH_WITH_ARG:
            if a == "--repo" and i + 1 < len(args):
                repo = args[i + 1]
            i += 2
            continue
        elif not a.startswith("-"):
            return a
        i += 1
    return repo


def remote_key(url):
    """`host/path` for a remote URL (`scheme://[user@]host/path`) or scp-style
    address (`[user@]host:path`), lower-cased, so an allowlist entry can be
    compared with where a push actually goes. Anything else (an alias, a
    local path) comes back lower-cased as written.

    None when the destination is ambiguous, because URL parsers disagree on
    it and git's may not be the one we would guess: a backslash, whitespace,
    more than one `@` before the host, a query or fragment, a percent-escape,
    or a `.`/`..` path segment (`github.com/you/../them`)."""
    u = (url or "").strip().lower()
    if not u or re.search(r"[\s\\%]", u):
        return None
    m = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#]*)(.*)$", u, re.S)
    if m:
        authority, path = m.groups()
        if "?" in path or "#" in path:
            return None
    else:
        m = re.match(r"^([^/:]+):(?!//)(.*)$", u, re.S)
        if not m:
            return u
        authority, path = m.group(1), "/" + m.group(2)
    if authority.count("@") > 1:
        return None
    host = authority.rsplit("@", 1)[-1]
    if not host or re.search(r"(^|/)\.\.?(/|$)", path):
        return None
    return host + path


def remote_approved(dest, entries):
    """Whether `dest` starts with an allowlist entry, compared as
    `host/path` and ending on a path boundary, so `github.com/you` approves
    `github.com/you/x.git` and `github.com/you.git` but not
    `github.com/you-evil/x.git` or `evil.example/github.com/you/`."""
    key = remote_key(dest)
    if key is None:
        return False
    for entry in entries:
        want = remote_key(entry) or entry.strip().lower()
        if not want or not key.startswith(want):
            continue
        tail = key[len(want):]
        if (want.endswith(("/", ":")) or tail == "" or tail.startswith("/")
                or tail == ".git" or tail.startswith(".git/")):
            return True
    return False


def check_git_push(text, config, parsed=None):
    pushes = parsed.git_pushes() if parsed is not None else []
    raw_push = re.search(r"(^|[;&|\s])git\s+push\b", text)
    if not pushes and not raw_push:
        return None
    filename = config["approved_remotes_file"]
    state, approved, path, detail = read_approved_remotes(config)

    # Every push the parser found must SEND TO an approved remote: its
    # destination operand, read as host/path, must start with an allowlist
    # entry, and nothing on its command line may rewrite that destination.
    # Up to 0.9.0 the test was "an approved prefix appears in the push's
    # arguments", so the prefix in a refspec, a push option, or the path of
    # an unapproved URL (https://evil.example/github.com/you/) passed. A push
    # only the raw text shows (the parser found none: prose in a quoted
    # string, or a command it could not tokenize) keeps the 0.8.x whole-text
    # test.
    def approved_push(push):
        args, redirect = push
        return (state == ALLOWLIST_OK and not redirect
                and remote_approved(push_destination(args), approved))

    if pushes:
        bad = next((p for p in pushes if not approved_push(p)), None)
        if bad is None:
            return None
        text, redirect = " ".join(bad[0]), bad[1]
    else:
        if state == ALLOWLIST_OK and any(r in text for r in approved):
            return None

    if state == ALLOWLIST_MISSING:
        return (
            "GIT_PUSH_UNAPPROVED",
            "Pushing to a remote publishes work outward, so it is allowed "
            "only to remotes on your allowlist -- and that allowlist does "
            f"not exist. There is no file at {path}.\n\n"
            "This is NOT 'your remote was rejected'. There is no list to be "
            "on, so every push is blocked and will stay blocked until the "
            "file exists. If you installed this as a plugin, note that a "
            "plugin install writes no config into your project; this is "
            "expected on first run, not a bug.\n\n"
            + _allowlist_fix_note(path, filename),
        )

    if state == ALLOWLIST_EMPTY:
        return (
            "GIT_PUSH_UNAPPROVED",
            f"{path} exists but lists no remotes ({detail}), so every push "
            "is blocked. An empty allowlist is not the same as a missing "
            "one, and neither is the same as your remote being rejected -- "
            "this one means the file is there and you have not put anything "
            "in it yet.\n\n"
            + _allowlist_fix_note(path, filename),
        )

    if state == ALLOWLIST_UNREADABLE:
        return (
            "GIT_PUSH_UNAPPROVED",
            f"{path} exists but could not be read ({detail}). The guard "
            "cannot tell which remotes you approved, so it is failing "
            "closed and blocking the push. This is an unknown, not a "
            "decision: fix the file's permissions or encoding and the "
            "block goes away on its own.",
        )

    shown = ", ".join(approved[:_MAX_REMOTES_SHOWN])
    if len(approved) > _MAX_REMOTES_SHOWN:
        shown += f", +{len(approved) - _MAX_REMOTES_SHOWN} more"
    msg = (
        "Pushing to a remote publishes work outward. Only remotes listed in "
        f"{filename} are allowed, and this push does not send to any of "
        f"them.\nApproved ({len(approved)}): {shown}"
    )
    if pushes:
        msg += ("\nThe push, as the shell would run it: git push " + text).rstrip()
        if redirect:
            msg += (
                f"\n\nThis command sets `{redirect}`, which can change where "
                "the push goes, so the destination written in it is not "
                "proof of where it lands. Push without rewriting the "
                "destination on the same command line.")
        elif any(r in parsed.raw for r in approved):
            msg += (
                "\n\nAn approved remote does appear in the command, but not "
                "as the destination in the push's own arguments (it is in a "
                "comment, an echo, a refspec, a push option, the path of "
                "another URL, or another command). Only the push's "
                "destination counts, read as host/path.")
    if not _HOST_IN_COMMAND.search(text):
        msg += (
            "\n\nThe command names no host at all. The allowlist is matched "
            "against the destination as written, so a bare alias like "
            "`origin` can never match a URL prefix even when it resolves to "
            "an approved remote. Name the destination explicitly instead of "
            "relying on the alias -- that is not a workaround, it is how the "
            "guard is able to check where the push is going."
        )
    return ("GIT_PUSH_UNAPPROVED", msg)


# Fields a harness may put in the hook payload to say WHO is making this call.
# None of them are guaranteed to be there: a payload that omits every one is
# indistinguishable from a main-session call, and that ambiguity is exactly
# what caller_identity() is here to record rather than paper over.
IDENTITY_KEYS = (
    "agent_id", "agent_type", "subagent_type", "agent_name",
    "permission_mode", "session_id", "hook_event_name",
)

# The subset whose presence means the caller is a subagent, not the main
# session. Order matters: the first one present names the bucket.
SUBAGENT_KEYS = ("agent_type", "subagent_type", "agent_name", "agent_id")

# Cap on distinct callers tracked, so a harness that mints a fresh id per call
# cannot grow this file without bound. Overflow lands in one "other" bucket.
AGENT_BUCKET_LIMIT = 24


def clean_token(value):
    """Reduce a payload value to something safe to use as a JSON key: short,
    printable, no separators that would make the bucket name ambiguous."""
    if not isinstance(value, (str, int)):
        return None
    token = re.sub(r"[^A-Za-z0-9._:-]", "", str(value).strip())[:48]
    return token or None


def caller_identity(payload):
    """Who made this call, to the extent the harness is willing to say.

    Returns (bucket, present_keys, is_subagent).

    The honest position, and the reason this returns "unattributed" rather
    than "main": absence of an agent marker does not prove the main session
    made the call. It is equally consistent with a harness that fires the hook
    for subagents but does not label them. Only a POSITIVE marker proves
    subagent coverage; its absence proves nothing, and the heartbeat says
    "unproven" instead of guessing.
    """
    present = sorted(k for k in IDENTITY_KEYS
                     if payload.get(k) not in (None, "", {}, []))
    for key in SUBAGENT_KEYS:
        token = clean_token(payload.get(key))
        if token:
            return f"{key}={token}", present, True
    return "unattributed", present, False


def merge_seen(prior, key, values, limit=32):
    """Union of what previous invocations saw with what this one sees, sorted
    and capped. Every field here is cumulative: the question being answered is
    'has this EVER happened', not 'what happened last time'."""
    before = prior.get(key)
    before = [v for v in before if isinstance(v, str)] if isinstance(before, list) else []
    return sorted(set(before) | set(values))[:limit]


def record_identity(prior, payload, decision, now, probe):
    """Track which callers the harness has actually routed through this hook.

    This exists because "is the gate binding on subagent tool calls?" is
    currently unanswerable from the outside -- upstream reports of hooks not
    firing for subagent calls sit open with nobody able to produce evidence
    either way, because nothing records the deciding field. A guard that runs
    on every call is in the one position to record it, so it does.
    """
    bucket, present, is_subagent = caller_identity(payload)
    agents = prior.get("agents")
    agents = dict(agents) if isinstance(agents, dict) else {}

    if not probe:  # A probe proves nothing about who the harness routes here.
        if bucket not in agents and len(agents) >= AGENT_BUCKET_LIMIT:
            bucket = "other"
        row = agents.get(bucket)
        row = dict(row) if isinstance(row, dict) else {}

        def bump(field):
            value = row.get(field)
            return value + 1 if isinstance(value, int) else 1

        agents[bucket] = {
            "invocations": bump("invocations"),
            "blocks": bump("blocks") if decision == "block"
                else (row.get("blocks") if isinstance(row.get("blocks"), int) else 0),
            "subagent": is_subagent or bool(row.get("subagent")),
            "first_seen": row.get("first_seen") or now,
            "last_seen": now,
        }

    proven = any(isinstance(v, dict) and v.get("subagent")
                 for v in agents.values())
    return {
        # Every top-level key the harness has ever sent. If agent_type is not
        # in here, the harness never offered one and no amount of reading this
        # file will tell you whether a subagent was involved.
        "payload_keys_seen": merge_seen(prior, "payload_keys_seen",
                                        (k for k in payload if isinstance(k, str))),
        "identity_keys_seen": merge_seen(prior, "identity_keys_seen", present),
        # Recorded because a bypassPermissions call reaching this hook is the
        # single most load-bearing thing a user can learn about their setup.
        "permission_modes_seen": merge_seen(
            prior, "permission_modes_seen",
            [t for t in [clean_token(payload.get("permission_mode"))] if t], 8),
        "agents": agents,
        "subagent_coverage": "observed" if proven else "unproven",
    }


def record_heartbeat(config, payload, tool_name, decision, rule_id):
    """Leave proof that the harness actually invoked this hook.

    The failure mode this exists for: a PreToolUse hook that is registered in
    settings.json but silently never runs. Nothing in the transcript says so --
    the agent's tool calls just succeed, and a guard you believe is enforcing
    is inert. Wiring is not firing, and until now nothing here could tell the
    two apart from the outside.

    So every invocation rewrites one small file: when it last ran, how many
    times, which copy of this script ran, and which config it loaded. That last
    pair matters more than it looks -- a harness running a stale copy from
    another directory, or loading a config you have since edited, presents
    exactly as "my rule change did nothing".

    Probe invocations (verify.py driving the hook directly, marked with
    GATE_GUARD_PROBE) are counted separately, because a probe proves the script
    works and proves nothing at all about the harness.

    It also records WHICH caller the harness routed here -- main session or
    subagent, and under which permission mode -- because "does the gate bind
    on subagent tool calls?" is otherwise unanswerable from the outside. See
    record_identity().

    Caveats, stated rather than hidden:
      * Counters are best-effort read-modify-write. Under parallel tool calls
        an increment can be lost, so `invocations` is a lower bound, never an
        overcount.
      * Every failure here is swallowed. A guard that crashes on bookkeeping
        would turn a block into an allow, which is the one outcome worse than
        having no heartbeat at all.

    Returns (state, detail) so the caller can SAY that it failed without the
    failure changing anything. Swallowed is not the same as unreported: an
    unwritable heartbeat is indistinguishable from a hook that never fired,
    and that is precisely the sentence verify.py would otherwise print.
    """
    rel = config.get("heartbeat_path") or ""
    if not rel:
        return REC_DISABLED, "heartbeat_path is empty in the config"
    path = os.path.join(config["_project_root"], rel)
    now = datetime.now(timezone.utc).isoformat()
    probe = bool(os.environ.get("GATE_GUARD_PROBE"))
    try:
        prior = {}
        try:
            with open(path) as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                prior = loaded
        except (FileNotFoundError, ValueError):
            pass

        def count(field):
            value = prior.get(field, 0)
            return value + 1 if isinstance(value, int) else 1

        guard_path = os.path.abspath(__file__)
        entry = {
            "schema": 1,
            "first_invocation": prior.get("first_invocation") or now,
            "invocations": prior.get("invocations", 0) if probe else count("invocations"),
            "probe_invocations": count("probe_invocations") if probe
                else prior.get("probe_invocations", 0),
            "blocks": count("blocks") if decision == "block"
                else prior.get("blocks", 0),
            "guard_path": guard_path,
            "config_path": find_config_path(),
            "python": sys.executable,
            "identity": record_identity(
                prior.get("identity") if isinstance(prior.get("identity"), dict)
                else {}, payload, decision, now, probe),
        }
        # Whether the running copy of the guard is the one on disk now: if the
        # file has been edited since it last ran, the harness is still holding
        # the old behaviour and the session needs a restart.
        try:
            entry["guard_mtime"] = datetime.fromtimestamp(
                os.path.getmtime(guard_path), timezone.utc).isoformat()
        except OSError:
            entry["guard_mtime"] = None

        # The last real (non-probe) invocation is the liveness signal, so a
        # verify.py run must never refresh it.
        last = {
            "last_invocation": now,
            "last_tool": tool_name,
            "last_decision": decision,
            "last_rule": rule_id,
            "last_pid": os.getpid(),
        }
        if probe:
            entry.update({k: prior.get(k) for k in last})
            entry["last_probe_invocation"] = now
        else:
            entry.update(last)
            entry["last_probe_invocation"] = prior.get("last_probe_invocation")

        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        # Write-then-rename: a reader mid-write sees the old file, never a
        # truncated one. Unique temp name so concurrent hooks don't collide.
        tmp = f"{path}.{os.getpid()}.tmp"
        with open(tmp, "w") as f:
            json.dump(entry, f, indent=2)
            f.write("\n")
        os.replace(tmp, path)
        return REC_OK, path
    except OSError as exc:
        # Never let bookkeeping failure change a decision -- only report it.
        return REC_UNWRITABLE, f"{path}: {type(exc).__name__}: {exc}"
    except Exception as exc:
        return REC_FAILED, f"{path}: {type(exc).__name__}: {exc}"


def log_block(rule_id, tool_name, text, tier, config, tier_state=TIER_OK):
    """Record the block as evidence. The agent turns it into a formal request
    with approve.py; this log is the audit trail a human can review.

    `trust_tier_source` is logged alongside the tier for the same reason the
    block message names it: a 0 that was assumed because the state file was
    missing is a different audit fact from a 0 that was read, and an evidence
    trail that cannot tell them apart is overstating what it knows.

    `config_source` is there for the same reason one level up. A block
    produced by a config that failed to parse was produced by the built-in
    defaults, and an audit trail that presents it as enforcement of the
    project's own written policy is claiming something that did not happen.

    Returns (state, detail), for the same reason record_heartbeat() does: the
    append still cannot raise, but a block that was enforced and not recorded
    is a fact the operator needs and the log itself cannot carry."""
    redacted = "[REDACTED -- credential material]" if rule_id == "KEY_MATERIAL" \
        else text[:500]
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "rule": rule_id,
        "tool": tool_name,
        "attempted": redacted,
        "trust_tier_at_block": tier,
        "trust_tier_source": "read" if tier_state == TIER_OK else tier_state,
        "config_source": config.get("_config_state", CONFIG_OK),
    }
    log_path = os.path.join(config["_project_root"], config["blocked_log"])
    try:
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        with open(log_path, "a") as f:
            f.write(json.dumps(entry) + "\n")
        return REC_OK, log_path
    except OSError as exc:
        # Never let bookkeeping failure turn a block into an allow.
        return REC_UNWRITABLE, f"{log_path}: {type(exc).__name__}: {exc}"
    except Exception as exc:
        return REC_FAILED, f"{log_path}: {type(exc).__name__}: {exc}"


def coerce_tool_input(tool_name, tool_input):
    """Give a `tool_input` that is not an object the shape the rules read.

    A harness that sends it as a string (`"tool_input": "git push ..."`, or
    a JSON object encoded as a string) used to land under a made-up `value`
    key, so for a shell tool the command was never parsed, only pattern
    matched. A string that decodes to an object is that object; any other
    string is the command of a shell tool.
    """
    if isinstance(tool_input, dict):
        return tool_input
    if isinstance(tool_input, str):
        try:
            decoded = json.loads(tool_input)
        except ValueError:
            decoded = None
        if isinstance(decoded, dict):
            return decoded
        if tool_name in SHELL_TOOL_NAMES:
            return {"command": tool_input}
    return {"value": tool_input}


def evaluate(payload, config):
    """Pure decision function: (payload, config) -> (rule_id, explanation) or
    None, plus context. Kept separate from main() so it's easy to unit test
    without stdin/exit."""
    payload = normalize_payload(payload)
    tool_name = payload.get("tool_name", "")
    tool_input = payload.get("tool_input", {}) or {}
    tool_input = coerce_tool_input(tool_name, tool_input)
    text = flatten(tool_input)
    tier_state, tier, tier_path, tier_detail = read_trust_tier(config)

    # For a shell command, rules see the raw text with heredoc data bodies
    # removed, plus every normalized command (see "Shell awareness" above).
    # Credential rules always see the full text.
    parsed = None
    command_text = text
    views = [(None, text)]
    command = tool_input.get("command")
    if (tool_name in SHELL_TOOL_NAMES and isinstance(command, str)
            and config.get("shell_parsing", True)):
        parsed = parse_shell(command)
        command_text = parsed.scan_text
        views = [(None, command_text)] + parsed.views()

    def match_rule(rule):
        candidates = [(None, text)] if rule.get("scope") == "full" else views
        for label, view in candidates:
            if re.search(rule["pattern"], view, re.IGNORECASE):
                return label or "", view
        return None

    def dynamic_note(found):
        if found[0] != "dynamic":
            return ""
        return ("\n\nThe program in this command is named at run time (a "
                "variable or a command substitution), so the guard checked "
                "what it could be: as `" + found[1][:120] + "` this is a "
                "gated action. Name the program literally if it is not.")

    hit = check_protected_write(tool_name, tool_input, config)
    if not hit:
        hit = check_patch_write(tool_name, tool_input, config)
    if not hit:
        hit = check_shell_write_to_protected(tool_name, command_text, config,
                                             parsed)
    if not hit:
        hit = check_secret_leak(text, config)
    if not hit and tool_name in SHELL_TOOL_NAMES:
        hit = check_git_push(command_text, config, parsed)
    if not hit:
        for rule in config["absolute_rules"]:
            found = match_rule(rule)
            if found:
                hit = (rule["id"], rule["explanation"] + dynamic_note(found))
                break
    if not hit and tier < config["min_tier_for_tier_gated"]:
        for rule in config["tier_gated_rules"]:
            found = match_rule(rule)
            if found:
                # The rule's own explanation says why the action needs
                # approval. The note says where the tier that gated it came
                # from -- which is the half the operator could not previously
                # see, and the half that is wrong when the state file is.
                note = tier_gated_note(
                    tier_state, tier, tier_path, tier_detail, config)
                hit = (rule["id"], rule["explanation"] + dynamic_note(found)
                       + "\n\n" + note)
                break
    return hit, tool_name, text, tier, tier_state


def internal_error(exc):
    """Exit the way a guard that could not decide must: closed unless the
    operator opted out with fail_closed_on_internal_error=false."""
    fail_closed = True
    try:
        fail_closed = bool(load_config().get(
            "fail_closed_on_internal_error", True))
    except BaseException:
        pass
    print(
        f"gate_guard: INTERNAL ERROR in the approval gate itself: "
        f"{type(exc).__name__}: {exc}\n"
        f"This is not a policy decision -- the guard could not reach one. "
        f"{'Failing CLOSED (call blocked).' if fail_closed else 'Failing OPEN (call allowed).'}\n"
        f"Fix the guard before relying on it; a hook that cannot run is a "
        f"hook that is not protecting anything.",
        file=sys.stderr,
    )
    sys.exit(2 if fail_closed else 0)


BLANK_STDIN = object()


def _reject_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        # json.load keeps the last of two equal keys; another reader keeps
        # the first. Which one the harness runs is unknowable from here.
        raise ValueError("duplicate key in hook payload")
    return dict(pairs)


def _reject_constant(name):
    raise ValueError(f"{name} is not JSON")


def _strip_nul(value):
    """Remove NUL from every string: bash drops a NUL from script text, so
    `\\0git push ...` runs as `git push ...` but no rule pattern matches it."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {_strip_nul(k): _strip_nul(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_strip_nul(v) for v in value]
    return value


def read_payload():
    """Read the hook envelope from stdin. Returns BLANK_STDIN for a blank stdin (a
    harness probing the hook, nothing to judge); raises on anything else that
    does not parse, so main() treats it like any other thing the guard could
    not decide. A UTF-8 BOM is tolerated."""
    stream = getattr(sys.stdin, "buffer", sys.stdin)
    raw = stream.read()
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8-sig")
    elif raw.startswith("\ufeff"):
        raw = raw[1:]
    if not raw.strip():
        return BLANK_STDIN
    data = json.loads(raw, object_pairs_hook=_reject_duplicate_keys,
                      parse_constant=_reject_constant)
    if not isinstance(data, dict):
        raise ValueError("hook payload is not a JSON object")
    return _strip_nul(data)


def main():
    # An unparseable envelope used to exit 0 ("not the agent's doing"), while
    # the same guard failed closed on its own bugs, so an input the guard
    # could not read (200000-deep nesting, a 6000-digit integer, truncated
    # JSON) was waved through but one 5000 levels deep was blocked. Same
    # question, same answer now: if the guard cannot decide, it follows
    # fail_closed_on_internal_error.
    try:
        payload = read_payload()
    except SystemExit:
        raise
    except BaseException as exc:
        internal_error(exc)
    if payload is BLANK_STDIN:
        sys.exit(0)

    # Everything from here on is this guard's own logic, and a bug in it must
    # not be able to quietly wave a gated call through. Under Claude Code's
    # PreToolUse contract only 0 (allow) and 2 (block) are meaningful; every
    # other exit status -- including the 1 that an unhandled Python exception
    # produces -- is treated as a non-blocking error and THE TOOL CALL RUNS.
    # So the default here is to fail closed: a guard that cannot decide is
    # treated as a guard that said no. That is a deliberate trade against the
    # lockout risk documented in docs/hook-not-firing.md, and it is the one a
    # security control should take. Set fail_closed_on_internal_error to false
    # if you would rather a broken guard let work continue.
    try:
        config = load_config()
        payload = normalize_payload(payload)
        hit, tool_name, text, tier, tier_state = evaluate(payload, config)
        hb_state, hb_detail = record_heartbeat(
            config, payload, tool_name, "block" if hit else "allow",
            hit[0] if hit else None)
    except SystemExit:
        raise
    except BaseException as exc:
        internal_error(exc)

    if not hit:
        sys.exit(0)

    rule_id, explanation = hit
    log_state, log_detail = log_block(
        rule_id, tool_name, text, tier, config, tier_state)

    # Both empty in the normal case -- config found, parsed and fully
    # recognised; both records written -- so the normal message is unchanged.
    note = config_note(config)
    rec = recording_note(hb_state, hb_detail, log_state, log_detail)
    print(
        f"BLOCKED BY APPROVAL GATE [{rule_id}]\n\n"
        f"{explanation}\n\n"
        + (note + "\n\n" if note else "")
        + (rec + "\n\n" if rec else "")
        # Only claim the log when the write actually landed. Telling someone
        # their block is on file when it is not is a small sentence that makes
        # every other sentence here worth less.
        + (f"This block is logged to {config['blocked_log']}. "
           if log_state == REC_OK else
           f"This block is NOT logged -- see above; {config['blocked_log']} "
           f"could not be written. ") +
        f"Do not retry it, "
        f"do not work around it, and do not attempt to disable this hook. If "
        f"you genuinely need it, file a request with approve.py request so a "
        f"human sees it, then continue with unblocked work.",
        file=sys.stderr,
    )
    sys.exit(2)


if __name__ == "__main__":
    main()
