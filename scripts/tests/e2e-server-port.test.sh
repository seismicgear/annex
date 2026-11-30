#!/usr/bin/env bash
# Exercise actual lifecycle with dynamically allocated, owned fixture processes.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
exec python3 "$REPO_ROOT/scripts/tests/e2e_server_ownership_test.py"
