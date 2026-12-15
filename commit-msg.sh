#!/bin/sh
#
#
# Our "commit-msg" hook.
#
# Rejects AI attribution before the commit is written. The organization
# ruleset rejects the same thing when the commit is pushed, so checking here
# only saves the round trip to the server.

msg_file="$1"

# A vendor name counts only inside an attribution trailer, so prose that
# mentions a vendor or its noreply address is not a violation. grep is
# line oriented, which is what makes the leading anchor work.
pattern='^[[:space:]]*(co-authored-by|signed-off-by):.*(claude|copilot|anthropic|cursor|devin|openai|\[bot\]@users\.noreply\.github\.com)'
pattern="$pattern"'|^[[:space:]]*assisted-by:'
pattern="$pattern"'|generated with .*(claude|codex)'

# Comments are stripped first because git has not removed them yet, and the
# commented help text can legitimately quote a trailer.
hits=$(git stripspace --strip-comments < "$msg_file" | grep -inE "$pattern")

if test -n "$hits"; then
  echo "" >&2
  echo "commit-msg: disallowed AI attribution in the commit message:" >&2
  echo "$hits" | sed 's/^/    /' >&2
  echo "" >&2
  echo "Remove the trailer before committing." >&2
  exit 1
fi

# Attribution also appears in the author field, which a message check cannot
# see. The ruleset rejects these too.
author_email=$(git var GIT_AUTHOR_IDENT | sed -n 's/^.*<\([^>]*\)>.*$/\1/p')

case "$author_email" in
  *'[bot]@users.noreply.github.com')
    echo "" >&2
    echo "commit-msg: commit author is a bot account ($author_email)" >&2
    echo "" >&2
    exit 1
    ;;
esac

exit 0
