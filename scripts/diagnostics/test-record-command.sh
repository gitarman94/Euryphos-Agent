#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
source "$ROOT/record-command.sh"
# Retain self-test evidence too; no cleanup that could destroy failed records.
EVIDENCE="$(mktemp -d "${TMPDIR:-/tmp}/euryphos-recorder-selftest.XXXXXXXX")"
printf 'name\tstartedUTC\tendedUTC\texit\touterSeconds\tdeadline\n' > "$EVIDENCE/results.tsv"
record_command success "$ROOT" 5 bash -c 'printf "output\n"; printf "diagnostic\n" >&2'
grep -qx output "$EVIDENCE/success.stdout"
grep -qx diagnostic "$EVIDENCE/success.stderr"
[[ "$(cat "$EVIDENCE/success.exit")" == 0 ]]
if record_command failure "$ROOT" 5 bash -c 'echo retained-error >&2; exit 7'; then exit 1; else status=$?; fi
[[ "$status" == 7 && "$(cat "$EVIDENCE/failure.exit")" == 7 ]]
grep -qx retained-error "$EVIDENCE/failure.stderr"
if record_command deadline "$ROOT" 1 bash -c 'sleep 20'; then exit 1; else status=$?; fi
[[ "$status" == 124 && "$(cat "$EVIDENCE/deadline.exit")" == 124 ]]
before="$(sha256sum "$EVIDENCE/success.stdout")"
if record_command success "$ROOT" 5 bash -c 'echo overwritten'; then exit 1; else status=$?; fi
[[ "$status" == 2 && "$before" == "$(sha256sum "$EVIDENCE/success.stdout")" ]]
[[ "$(wc -l < "$EVIDENCE/results.tsv")" == 4 ]]
echo "PASS: stdout/stderr, explicit success/failure exits, outer timeout and no-overwrite ($EVIDENCE)"