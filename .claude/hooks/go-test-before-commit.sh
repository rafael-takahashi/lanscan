#!/usr/bin/env bash
# PreToolUse hook: refuse `git commit` while the Go test suite is failing.
#
# Matching happens here rather than in the hook's `if` filter so that a commit
# buried in a compound command - `git add -A && git commit -m x` - is still
# caught. Every other Bash call exits immediately at the grep.
#
# Exit 2 is the blocking contract for PreToolUse hooks: the tool call is
# denied and whatever we wrote to stderr is handed back as the reason.
set -uo pipefail

command_line=$(jq -r '.tool_input.command // ""')

# `git commit`, allowing for flags between the two words (git -C dir commit).
if ! grep -qE '(^|[;&|(]|\s)git(\s+-[^[:space:]]+|\s+-[^[:space:]]+\s+[^[:space:]-]+)*\s+commit(\s|$)' <<<"$command_line"; then
	exit 0
fi

# Hooks run from the project directory, but fall back to the script's own
# location so the hook still works if that ever changes.
project_dir="${CLAUDE_PROJECT_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
cd "$project_dir" || {
	echo "go-test-before-commit: cannot enter $project_dir" >&2
	exit 2
}

if ! command -v go >/dev/null 2>&1; then
	echo "go-test-before-commit: go is not on PATH; cannot verify tests" >&2
	exit 2
fi

if test_output=$(go test ./... 2>&1); then
	exit 0
fi

printf 'Commit blocked: `go test ./...` failed.\n\n%s\n' "$test_output" >&2
exit 2
