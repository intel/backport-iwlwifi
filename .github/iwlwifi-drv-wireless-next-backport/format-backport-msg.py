#!/usr/bin/env python3
"""Reformat a freshly cherry-picked upstream commit message to this repo's format.

Intended for the wireless-next backport flow: right after `git am`/cherry-pick of
an *unedited* upstream commit, run this to make the message satisfy
`.github/docs/commit-message-format.md`. It:

  1. Prefixes the subject with "[FROMGIT] " (idempotent - skipped if already there).
  2. Inserts, as its own paragraph at the END of the body (above the entire
     trailer block: Assisted-by:/Reported-by:/Fixes:/Signed-off-by:/Link:/
     Change-Id:):

         type=maint
         ticket=none

Design notes / footguns handled:
  * Trailer detection is STRICT: a trailer is a non-indented "Key: value" line.
    Indented body content (KASAN traces, code, bullet lists) is never mistaken
    for a trailer, so type=/ticket= are placed after the *whole* body.
  * Any pre-existing type=/ticket=/fixes= lines are stripped first, so the script
    is idempotent and never duplicates them (safe to re-run).
  * The upstream Signed-off-by chain and all other trailers are preserved in order.

Reads the commit message on stdin and writes the reformatted message to stdout.

Usage
-----
Amend the tip commit after applying one patch:
    git log -1 --format=%B \\
        | python3 .github/iwlwifi-drv-wireless-next-backport/format-backport-msg.py \\
        | git commit --amend -F -

Reformat a whole applied range (base..HEAD), e.g. the cherry-picked series:
    FILTER_BRANCH_SQUELCH_WARNING=1 git filter-branch -f \\
        --msg-filter 'python3 .github/iwlwifi-drv-wireless-next-backport/format-backport-msg.py' <base>..HEAD

Note: `git am` does not run the commit-msg hook, but upstream commits already
carry their Change-Id, which this filter preserves. If a commit has no
Change-Id, generate it separately (see the backport agent instructions).
"""
import re
import sys

# A strict git trailer: a non-indented "Token: value" line.
TRAILER_RE = re.compile(r'^[A-Za-z][A-Za-z0-9-]*:\s')
# Our metadata lines (stripped before re-inserting to stay idempotent).
META_RE = re.compile(r'^\s*(type|ticket|fixes)\s*=', re.IGNORECASE)


def is_trailer(line):
    return bool(TRAILER_RE.match(line))


def reformat(msg):
    lines = msg.split('\n')
    while lines and lines[-1].strip() == '':      # drop trailing blank lines
        lines.pop()
    if not lines:
        return msg

    # 1. subject
    subject = lines[0]
    if not subject.startswith('[FROMGIT]'):
        subject = '[FROMGIT] ' + subject

    rest = lines[1:]
    # drop any existing metadata lines so re-running never duplicates them
    rest = [l for l in rest if not META_RE.match(l)]

    # find the trailing trailer block; bridge a blank line only when the line
    # above it is itself a trailer (e.g. Assisted-by paragraph over SoB block).
    end = len(rest) - 1
    while end >= 0 and rest[end].strip() == '':
        end -= 1
    trailer_start = end + 1
    j = end
    while j >= 0:
        if rest[j].strip() == '':
            k = j - 1
            while k >= 0 and rest[k].strip() == '':
                k -= 1
            if k >= 0 and is_trailer(rest[k]):
                j = k
                continue
            break
        if is_trailer(rest[j]):
            trailer_start = j
            j -= 1
            continue
        break

    trailers = [l for l in rest[trailer_start:end + 1] if l.strip() != '']
    body = rest[:trailer_start]
    while body and body[0].strip() == '':
        body.pop(0)
    while body and body[-1].strip() == '':
        body.pop()

    out = [subject, '']
    out += body
    out += ['', 'type=maint', 'ticket=none']
    if trailers:
        out += [''] + trailers
    return '\n'.join(out) + '\n'


def main():
    sys.stdout.write(reformat(sys.stdin.read()))


if __name__ == '__main__':
    main()
