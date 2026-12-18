#!/usr/bin/env bash
# Host unit test of the next-letter jump logic (no cross compiler, no device, no image).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-letter-jump.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
CC=${CC:-clang}
"$CC" -std=c99 -Wall -Wextra -Werror -o "$WORK/test_jump" \
  "$ROOT/tools/letter_jump/test_jump.c" "$ROOT/tools/letter_jump/jump.c"
"$WORK/test_jump"
