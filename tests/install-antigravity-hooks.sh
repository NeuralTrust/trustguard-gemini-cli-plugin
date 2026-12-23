#!/bin/sh
# The installer must add the trustguard key and leave every other hook in place.
set -eu

ROOT=$(cd -- "$(dirname "$0")/.." && pwd)
SCRIPT="$ROOT/scripts/install-antigravity-hooks.py"
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/trustguard-antigravity-hooks.XXXXXX")

cleanup() {
    rm -rf "$TEST_ROOT"
}
trap cleanup EXIT HUP INT TERM

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

USER_HOOKS="$TEST_ROOT/hooks.json"
mkdir -p "$(dirname "$USER_HOOKS")"
printf '%s\n' '{"existing":{"Stop":[{"command":"echo keep"}]}}' > "$USER_HOOKS"

env TRUSTGUARD_ANTIGRAVITY_HOOKS="$USER_HOOKS" python3 "$SCRIPT" --user --skip-smoke >/dev/null

python3 - "$USER_HOOKS" <<'PY' || fail "user hooks.json was not merged"
import json, sys
doc = json.load(open(sys.argv[1]))
if doc["existing"]["Stop"][0]["command"] != "echo keep":
    raise SystemExit("existing hook was overwritten")
block = doc["trustguard"]
pre = block["PreToolUse"][0]
if pre["matcher"] != "*" or "PreToolUse" not in pre["hooks"][0]["command"]:
    raise SystemExit(f"PreToolUse entry is wrong: {pre}")
if "trustguard-hook." not in pre["hooks"][0]["command"]:
    raise SystemExit("command does not point at a bootstrap")
for event in ("PostToolUse",):
    if event not in block:
        raise SystemExit(f"missing {event}")
for event in ("PreInvocation", "PostInvocation", "Stop"):
    cmd = block[event][0]["command"]
    if event not in cmd:
        raise SystemExit(f"{event} command missing event name: {cmd}")
print("merged")
PY

# A user install leaves the current directory alone.
mkdir "$TEST_ROOT/empty"
(cd "$TEST_ROOT/empty" && env TRUSTGUARD_ANTIGRAVITY_HOOKS="$TEST_ROOT/only-user.json" python3 "$SCRIPT" --user --skip-smoke >/dev/null 2>"$TEST_ROOT/only-user.err")
[ ! -s "$TEST_ROOT/only-user.err" ] || fail "a user install warned: $(cat "$TEST_ROOT/only-user.err")"
[ ! -e "$TEST_ROOT/empty/.agents" ] || fail "a user install wrote in the current directory"

# Without a target the hooks go to the user file.
(cd "$TEST_ROOT/empty" && env TRUSTGUARD_ANTIGRAVITY_HOOKS="$TEST_ROOT/default.json" python3 "$SCRIPT" --skip-smoke >/dev/null)
[ -f "$TEST_ROOT/default.json" ] || fail "an install without a target did not write the user file"

WORK="$TEST_ROOT/project"
env TRUSTGUARD_ANTIGRAVITY_HOOKS="$TEST_ROOT/unused.json" python3 "$SCRIPT" --workspace "$WORK" --skip-smoke >/dev/null 2>"$TEST_ROOT/alone.err"
[ -f "$WORK/.agents/hooks.json" ] || fail "workspace hooks.json was not written"
# --workspace must not also write the user file when --user is absent
[ ! -f "$TEST_ROOT/unused.json" ] || fail "workspace install also wrote the user file"
[ ! -s "$TEST_ROOT/alone.err" ] || fail "a workspace-only install warned: $(cat "$TEST_ROOT/alone.err")"

# With the hooks in the user file too, Antigravity evaluates every event twice.
env TRUSTGUARD_ANTIGRAVITY_HOOKS="$USER_HOOKS" python3 "$SCRIPT" --workspace "$WORK" --skip-smoke >/dev/null 2>"$TEST_ROOT/both.err"
grep -q 'evaluated twice' "$TEST_ROOT/both.err" || fail "no warning with the hooks in both files"
env TRUSTGUARD_ANTIGRAVITY_HOOKS="$TEST_ROOT/new-user.json" python3 "$SCRIPT" --user --workspace "$WORK" --skip-smoke >/dev/null 2>"$TEST_ROOT/new.err"
grep -q 'evaluated twice' "$TEST_ROOT/new.err" || fail "no warning when one run installs both"

(cd "$WORK" && env TRUSTGUARD_ANTIGRAVITY_HOOKS="$TEST_ROOT/later-user.json" python3 "$SCRIPT" --user --skip-smoke >/dev/null 2>"$TEST_ROOT/later.err")
grep -q 'evaluated twice' "$TEST_ROOT/later.err" || fail "no warning when the user install runs second, from the project"

# One file reached by two paths is one entry.
ln -s "$WORK/.agents/hooks.json" "$TEST_ROOT/linked.json"
env TRUSTGUARD_ANTIGRAVITY_HOOKS="$TEST_ROOT/linked.json" python3 "$SCRIPT" --workspace "$WORK" --skip-smoke >/dev/null 2>"$TEST_ROOT/linked.err"
[ ! -s "$TEST_ROOT/linked.err" ] || fail "warned about a single file: $(cat "$TEST_ROOT/linked.err")"

# Someone else's hooks in the user file are not a duplicate.
printf '%s\n' '{"existing":{}}' > "$TEST_ROOT/others.json"
env TRUSTGUARD_ANTIGRAVITY_HOOKS="$TEST_ROOT/others.json" python3 "$SCRIPT" --workspace "$WORK" --skip-smoke >/dev/null 2>"$TEST_ROOT/others.err"
[ ! -s "$TEST_ROOT/others.err" ] || fail "warned about hooks that are not TrustGuard's: $(cat "$TEST_ROOT/others.err")"

# An unreadable user file does not break a workspace install.
for broken in 'not json' 5; do
    printf '%s' "$broken" > "$TEST_ROOT/broken.json"
    env TRUSTGUARD_ANTIGRAVITY_HOOKS="$TEST_ROOT/broken.json" python3 "$SCRIPT" --workspace "$WORK" --skip-smoke >/dev/null \
        || fail "a user file with $broken stopped the workspace install"
done

# Smoke test, as on a clean machine: the only binary is the versioned one the
# bootstrap downloads into the bin dir.
VERSION=$(sed -n "s/^const VERSION = '\([^']*\)';/\1/p" "$ROOT/hooks/trustguard-hook.js")
BIN_DIR="$TEST_ROOT/bin"
mkdir -p "$BIN_DIR"
(cd "$ROOT" && go build -o "$BIN_DIR/trustguard-gemini-cli-$VERSION" ./cli)
CLEAN_PATH=$(printf '%s' "$PATH" | tr ':' '\n' | while read -r dir; do
    [ -x "$dir/trustguard-gemini-cli" ] || printf '%s:' "$dir"
done)
SMOKE_HOOKS="$TEST_ROOT/smoke-hooks.json"
env PATH="$CLEAN_PATH" TRUSTGUARD_GEMINI_CLI_BIN_DIR="$BIN_DIR" TRUSTGUARD_ANTIGRAVITY_HOOKS="$SMOKE_HOOKS" \
    python3 "$SCRIPT" --user >/dev/null || fail "installer did not accept the versioned binary"
[ -f "$SMOKE_HOOKS" ] || fail "installer passed the smoke test but did not write hooks.json"

# A binary without Antigravity support answers {}: the install must fail
# before hooks.json is written.
rm -f "$BIN_DIR/trustguard-gemini-cli-$VERSION"
printf '#!/bin/sh\ncat >/dev/null\necho {}\n' > "$BIN_DIR/trustguard-gemini-cli"
chmod 0755 "$BIN_DIR/trustguard-gemini-cli"
OLD_HOOKS="$TEST_ROOT/old-hooks.json"
if env PATH="$CLEAN_PATH" TRUSTGUARD_GEMINI_CLI_BIN_DIR="$BIN_DIR" TRUSTGUARD_ANTIGRAVITY_HOOKS="$OLD_HOOKS" \
    python3 "$SCRIPT" --user >/dev/null 2>&1; then
    fail "installer accepted a binary that answers {} for PreToolUse"
fi
[ ! -f "$OLD_HOOKS" ] || fail "installer wrote hooks.json although the smoke test failed"

printf 'antigravity installer tests passed\n'
