#!/usr/bin/env bash
# Fetch or verify the original pinned minishlab/potion-base-2M revision through
# the admitted runtime. All mutable model output is outside signed source.
set -euo pipefail
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
: "${ANNEX_ADMITTED_NODE:?An independently admitted SDK Node is required}"
case "${1:-}" in
  -h|--help) printf 'Usage: setup-embedding-model.sh [--verify]\n'; exit 0 ;;
esac
exec "$ANNEX_ADMITTED_NODE" "$SCRIPT_DIR/prepare-embedding-model.mjs" "$@"
