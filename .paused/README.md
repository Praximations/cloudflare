# Paused work

Unfinished code, kept here only so that it is not lost. Nothing in this folder
is built, tested or used by the platform. Do not apply it to a running
installation. The folder goes away when the work is finished.

## 2026-12-24

Seven packages were being built in separate copies of the code. Each patch
applies to commit d7ab43e plus `base.patch`, not to the current tree:

    git worktree add --detach ../paused d7ab43e
    cd ../paused
    git apply --index "$OLDPWD/.paused/2026-12-24/base.patch"
    git apply --index "$OLDPWD/.paused/2026-12-24/<package>.patch"

| Package | State |
|---|---|
| request-guard | built, reviewed twice, findings fixed; not merged |
| fixer-a | built, reviewed twice, findings fixed; not merged |
| store-safety | built, reviewed twice; findings not fixed yet |
| rollout-gate-fair | built, one of two reviews done; findings not fixed yet |
| fixer-b | built; not reviewed |
| rollout-says-why | partly built |
| dns-import-export | not started, no patch |

`base.patch` holds an early state of the config signature check, which the
current tree has in a later form, and small pieces the packages share.
