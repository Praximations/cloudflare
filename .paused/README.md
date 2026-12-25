# Paused work

Unfinished code, kept here only so that it is not lost. Nothing in this folder
is built, tested or used by the platform. Do not apply it to a running
installation. The folder goes away when the work is finished.

## 2026-12-25

Eleven packages are being built in separate copies of the code. Their patches
do not apply to the current tree. There are two groups, each with its own
starting point.

Group 1 starts from commit d7ab43e plus `base.patch`:

    git worktree add --detach ../paused d7ab43e
    cd ../paused
    git apply --index "$OLDPWD/.paused/2026-12-25/base.patch"
    git apply --index "$OLDPWD/.paused/2026-12-25/<package>.patch"

| Package | State |
|---|---|
| request-guard | finished; part of `join.patch` |
| fixer-a | finished; part of `join.patch` |
| store-safety | built, reviewed, fixed, checked again; last fixes under way |
| fixer-b | built, reviewed, fixed, checked again; last fixes under way |
| rollout-gate-fair | built, reviewed; fixes under way |
| rollout-says-why | built, reviewed; fixes under way |
| dns-import-export | built, reviewed; fixes under way |

Group 2 starts from commit cdb6be7 plus `join.patch`:

| Package | State |
|---|---|
| edge-answers | built; review not finished |
| edge-isolation | built; review not finished |
| tunnel-websocket | built, reviewed; fixes only begun |
| cache-fill | built, reviewed; fixes only begun |

`base.patch` holds an early state of the config signature check, which the
current tree has in a later form, and small pieces the packages share.
`join.patch` holds those small pieces, request-guard and fixer-a on top of the
later form.

`request-body-end.patch` applies to the current tree. It keeps the end of a
request body stable once the response has started. It is not reviewed yet.
