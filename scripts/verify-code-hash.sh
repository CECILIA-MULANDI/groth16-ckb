#!/usr/bin/env bash
# Verify that the pinned Docker build reproduces the canonical on-chain
# identity recorded in script/CODE_HASH.
#
# This is the cross-machine check: the Docker image fixes the base OS, the
# Rust toolchain, and the RISC-V C toolchain, so anyone running this should
# get the same bytes. A native build (scripts/verify-reproducible.sh) proves
# only same-machine determinism and may differ from these values.
#
# Pass a path to check an already-built binary instead of building in Docker:
#   ./scripts/verify-code-hash.sh path/to/ckb-script

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CODE_HASH_FILE="${REPO_ROOT}/script/CODE_HASH"

expected() { grep -E "^$1=" "${CODE_HASH_FILE}" | head -1 | cut -d= -f2; }

ckb_code_hash() {
    python3 - "$1" <<'PY'
import hashlib, sys
d = open(sys.argv[1], "rb").read()
h = hashlib.blake2b(digest_size=32, person=b"ckb-default-hash")
h.update(d)
print("0x" + h.hexdigest())
PY
}

BIN="${1:-}"
CLEANUP=""
if [[ -z "${BIN}" ]]; then
    OUTDIR="$(mktemp -d)"
    CLEANUP="${OUTDIR}"
    echo "building artifact in Docker..."
    DOCKER_BUILDKIT=1 docker build --target artifact \
        --output "type=local,dest=${OUTDIR}" "${REPO_ROOT}" >/dev/null
    BIN="${OUTDIR}/ckb-script"
fi

GOT_HASH="$(ckb_code_hash "${BIN}")"
GOT_SHA="$(sha256sum "${BIN}" | awk '{print $1}')"
GOT_SIZE="$(wc -c < "${BIN}")"

EXP_HASH="$(expected code_hash)"
EXP_SHA="$(expected sha256)"
EXP_SIZE="$(expected size)"

[[ -n "${CLEANUP}" ]] && rm -rf "${CLEANUP}"

echo
echo "code_hash: ${GOT_HASH}"
echo "sha256:    ${GOT_SHA}"
echo "size:      ${GOT_SIZE} bytes"

drift=0
[[ "${GOT_HASH}" != "${EXP_HASH}" ]] && { echo "DRIFT: code_hash != committed ${EXP_HASH}" >&2; drift=1; }
[[ "${GOT_SHA}"  != "${EXP_SHA}"  ]] && { echo "DRIFT: sha256 != committed ${EXP_SHA}"    >&2; drift=1; }
[[ "${GOT_SIZE}" != "${EXP_SIZE}" ]] && { echo "DRIFT: size != committed ${EXP_SIZE}"     >&2; drift=1; }

if [[ "${drift}" -ne 0 ]]; then
    echo >&2
    echo "FAIL: build does not match script/CODE_HASH. If intentional, update" >&2
    echo "script/CODE_HASH deliberately -- it changes the on-chain code_hash" >&2
    echo "and breaks existing bindings." >&2
    exit 1
fi

echo
echo "matches committed canonical code_hash."
