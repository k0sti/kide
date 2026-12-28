# Worker checks share one locked, size-capped target across Linux worktrees.
# Release and browser packaging keep their existing separate entry points.
default:
    @just --list

check:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ "$(uname -s)" == Linux ]]; then
        exec kota-build --shared-targets --role worker --snapshot -- just _check
    fi
    exec just _check

test:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ "$(uname -s)" == Linux ]]; then
        exec kota-build --shared-targets --role worker --snapshot -- just _test
    fi
    exec just _test

_check:
    cargo fmt --all --check
    cargo clippy -p kide -p kide-cli -p kide-spaces --all-targets -- -D warnings
    cargo test -p kide -p kide-cli -p kide-spaces

_test:
    cargo test -p kide -p kide-cli -p kide-spaces
