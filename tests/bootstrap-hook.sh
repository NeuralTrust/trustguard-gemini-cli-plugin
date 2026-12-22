#!/bin/sh
# Exercises the Node bootstrap: with a binary on the PATH, in the bin dir under
# the stable name, and under the versioned name, the hook payload must reach it
# unchanged; with nothing installed it must follow fail_mode.
set -eu

ROOT=$(cd -- "$(dirname "$0")/.." && pwd)
HOOK="$ROOT/hooks/trustguard-hook.js"
FIXTURE="$ROOT/tests/fixtures/fake-trustguard-gemini-cli.sh"
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/trustguard-bootstrap.XXXXXX")
BIN_DIR="$TEST_ROOT/bin"
PATH_DIR="$TEST_ROOT/path"
PAYLOAD='{"hook_event_name":"BeforeTool","tool_name":"run_shell_command"}'

cleanup() {
    rm -rf "$TEST_ROOT"
}
trap cleanup EXIT HUP INT TERM

fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}

VERSION=$(sed -n "s/^const VERSION = '\([^']*\)';/\1/p" "$HOOK")
[ -n "$VERSION" ] || fail 'bootstrap VERSION is missing'

run_case() {
    dir=$1
    binary_name=$2
    mkdir -p "$dir"
    cp "$FIXTURE" "$dir/$binary_name"
    chmod 0755 "$dir/$binary_name"

    actual=$(
        printf '%s\n' "$PAYLOAD" |
            env PATH="$PATH_DIR:$PATH" TRUSTGUARD_GEMINI_CLI_BIN_DIR="$BIN_DIR" node "$HOOK"
    )
    expected=$(printf 'binary=%s\nargs=hook\nstdin=%s' "$binary_name" "$PAYLOAD")

    [ "$actual" = "$expected" ] || fail "$binary_name in $dir was not executed with the hook payload"
    rm -f "$dir/$binary_name"
}

mkdir -p "$PATH_DIR" "$BIN_DIR"
run_case "$PATH_DIR" trustguard-gemini-cli
run_case "$BIN_DIR" trustguard-gemini-cli
run_case "$BIN_DIR" "trustguard-gemini-cli-$VERSION"

# Nothing installed: the bootstrap must answer {} on exit 0 and only warn.
actual=$(
    printf '%s\n' "$PAYLOAD" |
        env PATH="$PATH_DIR:$PATH" TRUSTGUARD_GEMINI_CLI_BIN_DIR="$BIN_DIR" \
            TRUSTGUARD_GEMINI_CLI_DOWNLOAD_BASE="http://127.0.0.1:9" node "$HOOK" 2>/dev/null
)
[ "$actual" = "{}" ] || fail "bootstrap without a binary must fail open, got: $actual"

# The cases below must not read this machine's own configuration.
USER_CONFIG="$TEST_ROOT/user.json"
SYSTEM_CONFIG="$TEST_ROOT/system.json"
LOCK="$BIN_DIR/install-gemini-cli-$VERSION.lock"
hook_without_binary() {
    printf '%s\n' "$PAYLOAD" |
        env PATH="$PATH_DIR:$PATH" TRUSTGUARD_GEMINI_CLI_BIN_DIR="$BIN_DIR" \
            TRUSTGUARD_GEMINI_CLI_CONFIG="$USER_CONFIG" \
            TRUSTGUARD_GEMINI_CLI_SYSTEM_CONFIG="$SYSTEM_CONFIG" \
            TRUSTGUARD_GEMINI_CLI_DOWNLOAD_BASE="https://127.0.0.1:9" "$@" node "$HOOK" 2>/dev/null
}
expect() {
    case "$2" in
        $3) ;;
        *) fail "$1, got: $2" ;;
    esac
}
DENY='{"decision":"deny","reason":*}'

rm -rf "$LOCK"
printf '{"fail_mode":"closed"}' > "$USER_CONFIG"
expect 'without a binary, closed must deny' "$(hook_without_binary)" "$DENY"
expect 'the environment wins over the user file' "$(hook_without_binary TRUSTGUARD_FAIL_MODE=open)" '{}'

printf '{"api_key":"tgk_test","fail_mode":"closed"}' > "$SYSTEM_CONFIG"
printf '{"fail_mode":"open"}' > "$USER_CONFIG"
expect 'a managed fail_mode must win' "$(hook_without_binary TRUSTGUARD_FAIL_MODE=open)" "$DENY"
rm -f "$SYSTEM_CONFIG" "$USER_CONFIG"

# An install under way: the event waits for the binary and runs it.
rm -rf "$LOCK"
mkdir -p "$LOCK"
(
    sleep 1
    cp "$FIXTURE" "$BIN_DIR/arriving"
    chmod 0755 "$BIN_DIR/arriving"
    mv "$BIN_DIR/arriving" "$BIN_DIR/trustguard-gemini-cli-$VERSION"
) &
expect 'the first event must wait for the binary' \
    "$(hook_without_binary TRUSTGUARD_FAIL_MODE=closed)" "binary=trustguard-gemini-cli-$VERSION*"
wait
rm -rf "$LOCK" "$BIN_DIR/trustguard-gemini-cli-$VERSION"

# Antigravity passes the event name; the binary must see it as `hook <Event>`.
mkdir -p "$PATH_DIR"
cp "$FIXTURE" "$PATH_DIR/trustguard-gemini-cli"
chmod 0755 "$PATH_DIR/trustguard-gemini-cli"
actual=$(
    printf '%s\n' "$PAYLOAD" |
        env PATH="$PATH_DIR:$PATH" TRUSTGUARD_GEMINI_CLI_BIN_DIR="$BIN_DIR" \
            node "$HOOK" PreToolUse
)
expected=$(printf 'binary=%s\nargs=hook PreToolUse\nstdin=%s' trustguard-gemini-cli "$PAYLOAD")
[ "$actual" = "$expected" ] || fail "event argument was not forwarded, got: $actual"

rm -f "$PATH_DIR/trustguard-gemini-cli"
NODE_BIN=$(dirname "$(command -v node)")
actual=$(
    printf '%s\n' "$PAYLOAD" |
        env PATH="$PATH_DIR:$NODE_BIN" TRUSTGUARD_GEMINI_CLI_BIN_DIR="$BIN_DIR" \
            TRUSTGUARD_GEMINI_CLI_DOWNLOAD_BASE="http://127.0.0.1:9" \
            node "$HOOK" PreToolUse 2>/dev/null
)
[ "$actual" = '{"decision":"allow"}' ] || fail "PreToolUse fail-open must allow, got: $actual"

# Without Node the shell launcher fails open itself, with an explicit allow on
# PreToolUse because Antigravity denies the tool on an empty decision.
case "$(command -v node)" in
    /usr/bin/* | /bin/*) ;; # node is on the minimal PATH below; nothing to hide
    *)
        LAUNCHER="$ROOT/hooks/trustguard-hook.sh"
        actual=$(printf '%s\n' "$PAYLOAD" | env PATH=/usr/bin:/bin /bin/sh "$LAUNCHER" PreToolUse 2>/dev/null)
        [ "$actual" = '{"decision":"allow"}' ] || fail "launcher without node must allow PreToolUse, got: $actual"
        actual=$(printf '%s\n' "$PAYLOAD" | env PATH=/usr/bin:/bin /bin/sh "$LAUNCHER" Stop 2>/dev/null)
        [ "$actual" = "{}" ] || fail "launcher without node must answer {} on Stop, got: $actual"
        # Antigravity hooks.json files written before the extension moved to
        # the repository root still call the old path.
        LEGACY="$ROOT/trustguard/hooks/trustguard-hook.sh"
        actual=$(printf '%s\n' "$PAYLOAD" | env PATH=/usr/bin:/bin /bin/sh "$LEGACY" PreToolUse 2>/dev/null)
        [ "$actual" = '{"decision":"allow"}' ] || fail "legacy launcher path must forward PreToolUse, got: $actual"
        ;;
esac

printf 'bootstrap hook tests passed\n'
