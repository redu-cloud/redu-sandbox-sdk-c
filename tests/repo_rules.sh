#!/bin/sh
# The repository's rules, as the other redu SDKs check theirs: no em or en dashes in any tracked or new file, and
# nothing internal (internal process words, infrastructure names). Run: sh tests/repo_rules.sh <repo root>
cd "${1:-.}" || exit 2
fail=0
files=$( (git ls-files 2>/dev/null; git ls-files --others --exclude-standard 2>/dev/null) | sort -u)
for f in $files; do
  [ -f "$f" ] || continue
  case "$f" in tests/repo_rules.sh) continue ;; esac
  if grep -n "$(printf '\342\200\224')\|$(printf '\342\200\223')" "$f" > /dev/null 2>&1; then
    echo "an em or en dash in $f"; fail=1
  fi
  if grep -n -i -E 'openstack|\bnova\b|\bceph\b|\bheat\b|octavia|ROADMAP|RUNLOG' "$f" > /dev/null 2>&1; then
    echo "an internal name in $f: $(grep -n -i -o -E 'openstack|\bnova\b|\bceph\b|\bheat\b|octavia|ROADMAP|RUNLOG' "$f" | head -1)"; fail=1
  fi
done
[ $fail = 0 ] && echo "repo rules: ok"
exit $fail
