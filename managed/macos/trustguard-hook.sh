#!/bin/sh
# Install beside the verified binary in each client's versioned directory.
# Gemini CLI names the event in stdin. Antigravity passes it as an argument.
set -eu
exec "${0%/*}/trustguard-gemini-cli" hook "$@"
