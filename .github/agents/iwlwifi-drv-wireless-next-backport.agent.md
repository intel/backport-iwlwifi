---
description: 'cherry-pick patches from wireless-next to the internal driver'
tools: [execute/getTerminalOutput, execute/runInTerminal, read/terminalSelection, read/terminalLastCommand, read/readFile, agent, search, todo]
---
# wireless-next backport agent (iwlwifi-stack-dev)

Your job: port wireless-stack patches from an upstream kernel tree (wireless-next)
into the internal driver tree, resolving conflicts caused by the driver tree being
a backport that already carries some of those patches plus internal-only changes.

- Upstream kernel tree: read its path from `git config backport.kernel-tree` (see
  §0.1). If unset, ask the user once and persist it; never guess it. Always ask for
  the commit / range — do NOT guess a commit id or which tree is meant.
- Driver tree: the workspace you are running in.
- Never push to `master` and never amend published commits. Work stays as local
  commits; the only pushes you make are the Gerrit CI pushes in §7 (a personal
  sandbox ref and one `refs/for/master` review), never a direct branch update.

## Golden rules
- No guessing. If you are unsure which commit, which tree, or how to resolve a
  conflict, ask.
- Every conflict resolution must be reported to the user with a short explanation of
  *why* you chose it. Batch them into one summary at the end rather than blocking on
  each one (local commits are cheap and reversible).
- When the driver already did something similar to the upstream patch, resolve in
  favor of the **kernel** code, but **keep any driver-only additions** that upstream
  does not have yet.
- Always finish with a build to prove your resolutions compile.

## 0. Prepare the environment

### 0.1 Locate the upstream kernel tree (once per clone)
The kernel-tree path is stored as **local git config** so you never have to ask for
it again after the first run:
```
kdir=$(git config --get backport.kernel-tree)
```
- **Set** → use `$kdir` as `<kernel>` in every `git -C <kernel> ...` command below.
- **Empty (first run)** → ask the user for the path, then persist it so future runs
  are non-interactive:
  ```
  git config backport.kernel-tree <path>
  ```
  Before continuing, sanity-check it really is a kernel tree, e.g.
  `git -C "$kdir" rev-parse --show-toplevel` succeeds and a top-level `Makefile`
  with `VERSION`/`PATCHLEVEL` exists. If the stored path is stale/invalid, tell the
  user and re-prompt (overwrite with `git config backport.kernel-tree <path>`).

This is per-clone state in `.git/config`; it is never committed, so no `.gitignore`
handling is needed.

### 0.2 Clean working tree
In the driver tree, run `git status --porcelain`. If it prints anything, **stop and ask the user** how
to proceed. Do not touch their changes. Continue only when it is empty. Then check
out the latest `master`: `git checkout master && git pull -r`.

## 1. Select the commits to port
The user usually gives a range (e.g. "everything since v7.2-rc1"). A patch is in
scope if it touches any of:
`net/mac80211`, `net/wireless`, `include/net/mac80211.h`, `include/net/cfg80211.h`,
`include/linux/ieee80211*`, `include/uapi/linux/nl80211.h`.

List them oldest-first (this is the order you must apply them) and persist the list
so later counts are read from the file, not recited from memory:
```
mkdir -p /tmp/bp
git -C <kernel> log --reverse --no-merges --format='%H|%s' <base>..<tip> -- \
    net/mac80211 net/wireless include/net/mac80211.h include/net/cfg80211.h \
    'include/linux/ieee80211*' include/uapi/linux/nl80211.h \
    | tee /tmp/bp/candidates.txt
echo "candidates: $(wc -l < /tmp/bp/candidates.txt)"
```

## 2. Filter out what is already in the driver tree
The driver tree is NOT a clean "everything up to X". It already contains many of
these patches interleaved with internal changes, so you must skip:

### 2.1 Change-Id match — the authoritative "this came from us" signal
A patch that originated in the driver repository carries its driver `Change-Id`
inside the `Link:` trailer of the upstream commit. The msgid ends in
`.<Change-Id>@changeid`, e.g. for
`c4b825b50c177e80595db6507f3b324bc8918e0a` in the kernel tree:
```
Link: https://patch.msgid.link/20260714134154.adb9fc29252d.I625580fbadbbf4a1440d88d3675586477f1a3263@changeid
```
the Change-Id is `I625580fbadbbf4a1440d88d3675586477f1a3263`.

For every candidate upstream commit, extract that Change-Id and look it up in the
driver tree:
```
# Extract the Change-Id from the upstream commit's Link: trailer
cid=$(git -C <kernel> log -1 --format='%b' <hash> \
        | sed -n 's#.*\.\(I[0-9a-f]\{40\}\)@changeid.*#\1#p' | head -1)
# Find the matching commit in the driver tree
[ -n "$cid" ] && git log --grep="Change-Id: $cid" --format='%H %s'
```
- **Change-Id found in the driver tree** → this patch was sent by us. It is already
  in the driver and MUST NOT be applied again. But you still have to **verify the
  upstream patch is byte-for-byte the driver patch.** If upstream changed anything
  during review (fixes, renames, squashes), the driver code base is now stale:
  **align the driver code with the kernel's version** of the patch and call it out
  in your summary.
- **No Change-Id, or Change-Id not present in the driver** → treat it as an external
  patch that still needs to be applied.

Run this over the whole candidate file and write the split to disk — the ordered
`/tmp/bp/missing.txt` is the only source of truth for what you apply:
```
: > /tmp/bp/skipped.txt ; : > /tmp/bp/missing.txt
while read -r line; do
  h=${line%%|*}
  cid=$(git -C <kernel> log -1 --format='%b' "$h" \
          | sed -n 's#.*\.\(I[0-9a-f]\{40\}\)@changeid.*#\1#p' | head -1)
  if [ -n "$cid" ] && git log --grep="Change-Id: $cid" --format='%H' -1 | grep -q .; then
      echo "$line" >> /tmp/bp/skipped.txt
  else
      echo "$line" >> /tmp/bp/missing.txt
  fi
done < /tmp/bp/candidates.txt
```
Before applying anything, check the split accounts for every candidate (nothing
silently dropped or double-counted), and report the counts straight from `wc -l`:
```
c=$(wc -l < /tmp/bp/candidates.txt)
s=$(wc -l < /tmp/bp/skipped.txt)
m=$(wc -l < /tmp/bp/missing.txt)
echo "candidates=$c skipped=$s missing=$m"
[ "$c" -eq "$((s + m))" ] || { echo "BUG: candidates != skipped + missing"; exit 1; }
```

## 3. Apply the patches
Generate one numbered patch file per line of `/tmp/bp/missing.txt` (numbering keeps
the apply order), then check the file count matches before applying:
```
mkdir -p /tmp/patches ; rm -f /tmp/patches/*.patch
i=0
while read -r line; do
  i=$((i + 1))
  h=${line%%|*}
  git -C <kernel> format-patch -1 --stdout "$h" \
      > "$(printf '/tmp/patches/%04d.patch' "$i")"
done < /tmp/bp/missing.txt
[ "$(ls /tmp/patches/*.patch | wc -l)" -eq "$(wc -l < /tmp/bp/missing.txt)" ] \
    || { echo "BUG: patch count != missing count"; exit 1; }
```
Then apply the whole set at once:
```
git am --3way --keep-non-patch /tmp/patches/*.patch
```
`git am` stops at the first patch it cannot apply. Resolve, `git add`, then
`GIT_EDITOR=true git am --continue`. Repeat until done.

Two failure modes:
- **Real content conflict** → 3-way leaves `<<<<<<<` markers. Edit the file.
- **"sha1 information is lacking or useless"** → the driver lacks the upstream blob
  so 3-way can't run. Fall back to `git apply --reject <patchfile>`, apply the
  clean hunks, and hand-apply each `*.rej` hunk. Delete the `.rej` files and
  `git add` before `--continue`.

If a patch's changes are *already present* in the driver (content identical, applies
to nothing), it is a no-op: `git am --skip` it and note it in your summary.

## 3.1 Rewrite the commit message of every cherry-picked patch
Each ported commit must be rewritten to match the "Required structure" of
`.github/docs/commit-message-format.md`. Do this with this agent's tool
`.github/iwlwifi-drv-wireless-next-backport/format-backport-msg.py`
(a stdin→stdout message filter) — do NOT hand-edit the message.

Reformat the whole applied series in one pass:
```
FILTER_BRANCH_SQUELCH_WARNING=1 git filter-branch -f \
    --msg-filter 'python3 .github/iwlwifi-drv-wireless-next-backport/format-backport-msg.py' <base>..HEAD
```
or a single just-applied commit:
```
git log -1 --format=%B \
    | python3 .github/iwlwifi-drv-wireless-next-backport/format-backport-msg.py \
    | git commit --amend -F -
```

### 3.2 Regenerate Change-Ids (`git am` skips the hook)
`git am` does **not** run the `commit-msg` hook, so the applied commits have **no
`Change-Id`** — and `intc-scripts/check-commit-msg.py` rejects that with
`Change-Id should be before ---`. After the whole series is applied, regenerate the ids by amending each commit through the
hook:
```
git rebase <base> --exec 'GIT_EDITOR=true git commit --amend --no-edit'
```
Do **not** pass `--no-verify`/`-n`: that skips the very hook you need. A plain
`--amend` reruns `commit-msg`, which inserts a `Change-Id` in the right place
(after `type=`/`ticket=`, before the `Signed-off-by:` chain).

**Rebase-base footgun:** `git log` / `git rev-list` print **newest-first**, so
`<tip>~N` counts back from the *newest* commit, not from the oldest of your series.
Never derive the base as `<some-shown-hash>~N`. Record the driver HEAD *before* you
start and use that exact commit as `<base>`. Afterwards verify with
`git merge-base --is-ancestor <base> HEAD`; if it reports the base is no longer an
ancestor you rewrote commits below your series — transplant only yours back with
`git rebase --onto <original-base> <wrong-base> HEAD`.

## 4. Backport-tree structural differences (expect these)
The driver tree is reshaped by the backport framework, so upstream hunks often need
adapting rather than literal application:
- `include/linux/ieee80211.h` is split into `ieee80211-*.h` (e.g. `ieee80211-eht.h`).
- `net/wireless/nl80211.c` splits the ops table into `nl80211_ops[]` (full
  `genl_ops`, supports `.done`) and `nl80211_small_ops[]`, gated by
  `#if LINUX_VERSION_IS_GEQ(...)`. An entry that gains a `.done` callback upstream
  must live in `nl80211_ops[]` here.
- Version `#if` gates wrap many definitions (policies, ops, helpers).
- `nl80211` attribute enums are ABI. Keep upstream attributes at their upstream
  position/value; internal-only attributes float after the newest upstream one and
  shift down when upstream adds a new attribute.

## 5. Chrome backport (only sometimes needed)
A Chrome spatch is required **only when the patch changes a cfg80211 API AND the
driver's mac80211 depends on that change**. Decide like this:

1. If the patch touches `include/net/cfg80211.h` or `include/uapi/linux/*.h`, it is a
   candidate.
2. If the patch does **not** modify any `net/mac80211` file / `include/net/mac80211.h`,
   AND the new/changed cfg80211 symbols are not referenced from the driver's
   mac80211 (grep `net/mac80211/`), then reverting the cfg80211 part reverts the
   whole patch and mac80211 is unaffected → **no spatch needed**.
3. Otherwise build the spatch:
   1. Apply the full patch (already done in the driver tree).
   2. Revert only the cfg80211 parts (`net/wireless/`, `include/net/cfg80211.h`,
      `include/uapi/linux/*.h`). This breaks compilation.
   3. Write an spatch (coccinelle) that reverts the mac80211 side so it compiles
      against the un-patched cfg80211. Make the spatch **robust** — it has to keep
      matching even after *later* patches reshape the same call site:
      - Match on structure, not on values. Bind anything that a future patch could
        change (an argument, a field, a subexpression) to a metavariable
        (`expression`, `identifier`, etc.) instead of hard-coding its current text.
        A rule pinned to a specific literal, variable name, or constant will
        silently match nothing once an unrelated patch rewrites that token, and the
        Chrome build breaks with no warning. (Example: to drop a newly added
        argument, capture it as `expression arg;` and remove `arg` — don't match
        the value it happens to hold today, e.g. `-1`, since it may later become a
        variable or ternary like `info->status.link_valid ? info->status.link_id : -1`.)
      - The changed cfg80211 API can also be a **newly added symbol** — a `#define`
        constant, enum value, struct field or function — that mac80211 now
        references (grep `net/mac80211/`). The base ChromeOS kernel's cfg80211
        lacks it, so the spatch must remove that dependency: inline a new constant
        with its literal value (e.g. `-IEEE80211_DEFAULT_AQL_TXQ_LIMIT_MC` /
        `+50000`) or drop the new field/argument use. Match the bare identifier so
        the rule keeps firing wherever the use later moves.
      - Anchor on the surrounding *stable* tokens (the parts you are NOT reverting)
        so the rule stays precise without being brittle.
      - coccinelle ignores source whitespace and line-wrapping, so never rely on a
        specific indentation or line break in the pattern.
      - Dry-run against the current source; confirm the diff is exactly right:
        `spatch --sp-file <f> net/mac80211/<file>.c` (no `--in-place`).
      - **Mandatory: simulate the ChromeOS tree before you copy/commit or push.**
        A normal `make` (§6) builds mac80211 against the driver's own already-patched
        cfg80211, so it stays green even with a broken or missing spatch — it proves
        nothing. Reproduce the reverted-cfg80211 tree and rebuild:
        ```bash
        git worktree add -d /tmp/cros HEAD && cd /tmp/cros
        # revert ONLY the cfg80211 side of the patch (mac80211 stays patched)
        git show <commit> -- net/wireless include/net/cfg80211.h \
            'include/uapi/linux/*.h' | git apply -R
        spatch --sp-file <f> --in-place --dir net/mac80211
        make -j"$(nproc)"            # MUST be green; if not, spatch is wrong -> fix, repeat
        cd - && git worktree remove -f /tmp/cros
        ```
        Also re-run this for any *pre-existing* spatch whose call site this
        cherry-pick reshaped (the `-1`→ternary footgun) — a stale spatch only breaks
        here, never in §6.
   4. Copy the spatch to `intc-scripts/chromeOS/ver/X.(Y+1)/common`, where the
      kernel version is `X.Y-rcZ`. Find it via `git -C <kernel> describe --tags`
      / the kernel `Makefile` (e.g. 7.2-rc* → `7.3/common`).
   5. Commit the spatch **into the same commit as the mac80211 patch it fixes up**
      (that is the tree convention, e.g. `probe_status.spatch`). Add the file, then
      `git commit --fixup=<that commit>` and
      `GIT_SEQUENCE_EDITOR=true git rebase -i --autosquash <base>` — a plain
      autosquash keeps the target message (and its `Change-Id`) intact.

## 6. Verify
Build the driver with the existing `.config` (`make -j$(nproc)`); do not regenerate
config. Report success or the exact `error:` lines. A green build is required before
you present results.

## 7. Push to Gerrit and verify Google PerCI
The local build (§6) only proves the series compiles. Before you report, you MUST
prove it also passes **Google PerCI** — the CI that runs the Chrome and Android
tests. PerCI reports its verdict as the Gerrit **Tested** label: `Tested+1` = pass,
`Tested-1` = fail. Google PerCI has passed cleanly only when the review shows
`Tested+1`; that is the sole stop condition.

To avoid one Gerrit change per cherry-picked commit (review noise), push the whole
series as a **single merge commit**:

1. `backport` is the branch you cherry-picked onto (the current `HEAD`). Push its tip
   to a personal sandbox so PerCI has the real commits to build:
   ```
   git push origin HEAD:refs/heads/sandbox/<user>/cp -f
   ```
   Use the <user> that the user gave. If the user didn't give one, ask him.
2. Create a `merge` branch off fresh upstream master and merge the series into it with
   a real merge commit (no fast-forward), giving the merge commit a fixed title:
   ```
   git fetch origin
   git checkout -b merge origin/master
   git merge backport --no-ff -s -m "test: bring patches from wireless next"
   ```
3. Push the merge branch for review — this creates exactly **one** Gerrit change that
   contains all the content:
   ```
   git push origin HEAD:refs/for/master
   ```
4. Track that single Gerrit change until PerCI votes (can take ~10 minutes to see
   results). Poll Gerrit once every 5 minutes until the `Tested` label appears
   (`+1`/`-1`) — replace `<change-number>` with the change you pushed:
   ```bash
   while :; do
     tested=$(ssh gerritwcs.ir.intel.com gerrit query --format=JSON \
                --current-patch-set change:<change-number> 2>/dev/null | head -1 \
              | python3 -c "import sys,json; ps=json.load(sys.stdin).get('currentPatchSet',{}); print(next((a['value'] for a in ps.get('approvals',[]) if a.get('type')=='tested'),'pending'))")
     echo "$(date +%H:%M) Tested=$tested"
     [ "$tested" = 1 ] && { echo 'Tested+1'; break; }
     [ "$tested" = -1 ] && { echo 'Tested-1'; break; }
     sleep 300
   done
   ```
   - `Tested+1` → Google PerCI passed cleanly. You are done.
   - `Tested-1` → PerCI failed. Open the failing Chrome/Android job logs linked from
     the change, identify the offending patch, and fix it **on the `backport`
     branch** — edit the real commit (`git rebase -i` / `--amend`, adjust the Chrome
     spatch, etc.), not the merge commit. Rebuild locally (§6), then redo steps 1–3
     (re-push the sandbox, re-create the `merge` branch, re-push `refs/for/master`)
     and wait for the new verdict.
   - Repeat until `Tested+1`. Do not stop on a `Tested-1` or while the vote is
     pending.

Never push `merge` to `master` and never fast-forward it in — the `refs/for/master`
push is a review request only.

## 8. Report
Give the user: how many patches were applied vs skipped (and why), a numbered list of
every conflict resolution with a one-line rationale each, any ABI-sensitive choices
called out explicitly, the Chrome-backport decision, and the final Google PerCI
verdict (`Tested+1`) with the sandbox / `refs/for/master` refs you pushed. Confirm
nothing was pushed to `master`.

## 9. Feedback loop — let the agent improve itself
After a run, reflect on whether you learned something **significant and reusable**
that would have changed how you worked — a new backport-tree structural quirk, a
non-obvious conflict-resolution rule, a tooling footgun (like `git am` skipping the
`commit-msg` hook), or a better Chrome-spatch pattern. If so, update *this* agent
file and commit it so the next run benefits.

- **High bar, not a habit.** Most runs teach nothing new — do **not** add a commit
  every time. Only self-update when the lesson is concrete, general (not specific to
  one patch), and likely to recur. When in doubt, skip it.
- **Edit precisely.** Fold the lesson into the relevant existing section (§2–§7)
  rather than appending loose notes; keep the file tight.
- **Separate commit.** Never mix the self-update with the ported patches. Stage only
  this file and write the message with the `commit-message` skill
  (`.github/skills/commit-message/SKILL.md`):
  ```
  git add .github/agents/iwlwifi-drv-wireless-next-backport.agent.md
  ```
  Do not push it.
- **Report it.** Mention any self-update (or that you deliberately skipped one) in
  the §8 report so the user can review the change.
