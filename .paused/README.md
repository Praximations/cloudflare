# Paused work

Unfinished work, kept here only so that it is not lost. Nothing in this folder
is built, tested or used by the platform. Do not apply it to a running
installation. The folder goes away when the work is finished.

## 2026-12-25

Two patches, one after the other, on commit b69b39f:

    git worktree add --detach ../paused b69b39f
    cd ../paused
    git apply --index "$OLDPWD/.paused/2026-12-25-merged/code.patch"
    git apply --index "$OLDPWD/.paused/2026-12-25-merged/docs.patch"

| Patch | What it holds | State |
|---|---|---|
| `code.patch` | fourteen packages, merged, with the fixes of a first joint review | passes the full test suite, the race tests, the replays and the ACME tests; second joint review not done; uploads over HTTP/2 are slower than in b69b39f, fix begun |
| `docs.patch` | a short README, a guide with one page per topic, ARCHITECTURE and DECISIONS for the new code | draft; its commands have not been run yet |

The packages: path comparison of rules, privacy of customers, store lock with
snapshots and restore, fairer rollout checks, reasons for held rollouts, import
and export of DNS records, zone activation, redirects and fixed answers, limits
per site, WebSockets through tunnels, shared downloads of large files, sites
with one command, listener certificates without a restart, and small fixes.
