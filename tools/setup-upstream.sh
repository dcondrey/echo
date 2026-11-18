#!/usr/bin/env bash
# Fetch the unmodified Binius64 checkout that experiments/wave61-native-prover
# and the spec/ietf checks read from build/upstream-binius64-ca91c46.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/build/upstream-binius64-ca91c46"
commit=ca91c46c24d88bc08db48046554cf83e608f94e5
if [ -d "$dest/.git" ] || [ -f "$dest/.git" ]; then
    [ "$(git -C "$dest" rev-parse HEAD)" = "$commit" ] || { echo "existing $dest is not at $commit" >&2; exit 1; }
    exit 0
fi
mkdir -p "$root/build"
git clone --no-checkout https://github.com/binius-zk/binius64 "$dest"
git -C "$dest" checkout --detach "$commit"
