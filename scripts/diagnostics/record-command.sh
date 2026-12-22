#!/usr/bin/env bash
# Source this library after selecting a fresh EVIDENCE directory.
record_command() {
  local name="$1" cwd="$2" seconds="$3"
  shift 3
  [[ "$name" =~ ^[a-zA-Z0-9_-]+$ && "$seconds" =~ ^[1-9][0-9]*$ ]] || return 2
  local prefix="$EVIDENCE/$name"
  # Claim each command once; never truncate prior evidence on retry.
  if ! (set -o noclobber; : > "$prefix.claim") 2>/dev/null; then
    echo "Refusing to overwrite command evidence: $name" >&2
    return 2
  fi
  printf '%q ' "$@" > "$prefix.command"
  printf '\n' >> "$prefix.command"
  printf '%s\n' "$cwd" > "$prefix.cwd"
  local started ended status deadline
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if (cd -- "$cwd" && timeout --verbose --signal=TERM --kill-after=10s "${seconds}s" "$@") > "$prefix.stdout" 2> "$prefix.stderr"; then
    status=0
  else
    status=$?
  fi
  ended="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  deadline=no
  # 137 is ambiguous (timeout KILL or another SIGKILL); retain stderr and do not
  # label either code as a passing command or assume the deadline did not fire.
  [[ "$status" != 124 && "$status" != 137 ]] || deadline=timeout-or-kill
  printf '%s\n' "$status" > "$prefix.exit"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$started" "$ended" "$status" "$seconds" "$deadline" >> "$EVIDENCE/results.tsv"
  echo "$name: exit=$status deadline=$deadline"
  return "$status"
}