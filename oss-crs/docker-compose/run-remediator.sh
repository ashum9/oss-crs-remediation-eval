#!/usr/bin/env bash
set -euo pipefail

# Defensive Remediation CRS runtime entrypoint adhering to the OSS-CRS libCRS contract.
# Speaks real libCRS primitives:
#   - register-log-dir
#   - download-source target-source
#   - fetch pov / report / diff
#   - mcp list / call (optional verify_mcp when REMEDIATOR_MODE=formal-cbmc-lldb)
#   - apply-patch-build / run-pov / apply-patch-test (via framework-injected sidecars)
#   - submit patch / submit report

WORK_ROOT="${REMEDIATOR_WORK_ROOT:-/tmp/remediator-work}"
SRC_DIR="${WORK_ROOT}/src"
POV_DIR="${WORK_ROOT}/povs"
REPORT_DIR="${WORK_ROOT}/reports"
DIFF_DIR="${WORK_ROOT}/diffs"
OUT_DIR="${WORK_ROOT}/out"
LOG_DIR="${WORK_ROOT}/logs"

mkdir -p "${SRC_DIR}" "${POV_DIR}" "${REPORT_DIR}" "${DIFF_DIR}" "${OUT_DIR}"

# Persist structured remediation trace logs to host via OSS_CRS_LOG_DIR.
# Note: LOG_DIR is intentionally not pre-created so `libCRS register-log-dir` can symlink it.
if command -v libCRS >/dev/null 2>&1; then
    libCRS register-log-dir "${LOG_DIR}"
    libCRS download-source target-source "${SRC_DIR}"
    libCRS fetch pov "${POV_DIR}" || true
    libCRS fetch report "${REPORT_DIR}" || true
    libCRS fetch diff "${DIFF_DIR}" || true
else
    mkdir -p "${LOG_DIR}"
fi

exec python3 -m oss_crs_eval.cli run-container-remediator \
    --source-dir "${SRC_DIR}" \
    --pov-dir "${POV_DIR}" \
    --report-dir "${REPORT_DIR}" \
    --diff-dir "${DIFF_DIR}" \
    --output-dir "${OUT_DIR}" \
    --log-dir "${LOG_DIR}" \
    --harness "${OSS_CRS_TARGET_HARNESS:-}" \
    --max-iterations "${REMEDIATOR_MAX_ITERATIONS:-3}"
