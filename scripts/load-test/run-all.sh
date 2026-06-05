#!/usr/bin/env bash
# AgentIAM — Full NFR Load Test Suite
# Sprint 24 Task 24.5 — Performance Load Testing
#
# Runs all load test scenarios and produces a consolidated NFR benchmark report.
# Acceptance criteria: all NFR targets must be met at 2x projected production load.
#
# Usage:
#   export AGENTIAM_BASE_URL=https://agentiam.example.com
#   export AGENTIAM_TOKEN=<admin-token>
#   export TEST_AGENT_ID=<pre-registered-agent-id>
#   export TEST_WPT=<pre-generated-wpt>
#   ./run-all.sh
#
# Requirements:
#   - k6 (https://k6.io/docs/getting-started/installation/)
#   - jq
#   - curl
#
# Output:
#   ./reports/nfr-benchmark-$(date +%Y%m%d-%H%M%S).json

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT_DIR="${SCRIPT_DIR}/reports"
TIMESTAMP=$(date +%Y%m%d-%H%M%S)
REPORT_FILE="${REPORT_DIR}/nfr-benchmark-${TIMESTAMP}.json"

mkdir -p "${REPORT_DIR}"

echo "=================================================="
echo "AgentIAM NFR Load Test Suite"
echo "Sprint 24 — Production Readiness Verification"
echo "Target: 2x projected production load"
echo "=================================================="
echo ""
echo "Base URL: ${AGENTIAM_BASE_URL:-http://localhost:3000}"
echo "Report:   ${REPORT_FILE}"
echo ""

# Verify k6 is installed
if ! command -v k6 &>/dev/null; then
  echo "ERROR: k6 is not installed. Install from https://k6.io/docs/getting-started/installation/"
  exit 1
fi

# Function to run a k6 test and capture results
run_test() {
  local test_name="$1"
  local test_file="$2"
  local output_file="${REPORT_DIR}/${test_name}-${TIMESTAMP}.json"

  echo "Running: ${test_name}"
  echo "--------------------------------------------------"

  k6 run \
    --out "json=${output_file}" \
    --env AGENTIAM_BASE_URL="${AGENTIAM_BASE_URL:-http://localhost:3000}" \
    --env AGENTIAM_TOKEN="${AGENTIAM_TOKEN:-test-token}" \
    --env TEST_AGENT_ID="${TEST_AGENT_ID:-agent-test-01}" \
    --env TEST_WPT="${TEST_WPT:-test-wpt}" \
    "${test_file}" 2>&1

  echo ""
}

# Track overall pass/fail
PASS_COUNT=0
FAIL_COUNT=0

# Run all load tests
run_test "auth-latency" "${SCRIPT_DIR}/auth-latency.js"
if [ -f "${REPORT_DIR}/auth-latency-report.json" ]; then
  NFR_MET=$(jq -r '.nfrMet' "${REPORT_DIR}/auth-latency-report.json" 2>/dev/null || echo "false")
  [ "$NFR_MET" = "true" ] && PASS_COUNT=$((PASS_COUNT + 1)) || FAIL_COUNT=$((FAIL_COUNT + 1))
fi

run_test "txn-token-latency" "${SCRIPT_DIR}/txn-token-latency.js"
if [ -f "${REPORT_DIR}/txn-token-latency-report.json" ]; then
  NFR_MET=$(jq -r '.nfrMet' "${REPORT_DIR}/txn-token-latency-report.json" 2>/dev/null || echo "false")
  [ "$NFR_MET" = "true" ] && PASS_COUNT=$((PASS_COUNT + 1)) || FAIL_COUNT=$((FAIL_COUNT + 1))
fi

run_test "throughput" "${SCRIPT_DIR}/throughput.js"
if [ -f "${REPORT_DIR}/throughput-report.json" ]; then
  NFR_MET=$(jq -r '.nfrMet' "${REPORT_DIR}/throughput-report.json" 2>/dev/null || echo "false")
  [ "$NFR_MET" = "true" ] && PASS_COUNT=$((PASS_COUNT + 1)) || FAIL_COUNT=$((FAIL_COUNT + 1))
fi

# Consolidate into a single report
echo "=================================================="
echo "Consolidating NFR Benchmark Report"
echo "=================================================="

AUTH_REPORT=$(cat "${REPORT_DIR}/auth-latency-report.json" 2>/dev/null || echo '{}')
TXN_REPORT=$(cat "${REPORT_DIR}/txn-token-latency-report.json" 2>/dev/null || echo '{}')
THROUGHPUT_REPORT=$(cat "${REPORT_DIR}/throughput-report.json" 2>/dev/null || echo '{}')

cat > "${REPORT_FILE}" <<EOF
{
  "reportType": "AgentIAM NFR Benchmark Report",
  "sprint": 24,
  "generatedAt": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "loadProfile": "2x projected production load",
  "overallStatus": "$([ $FAIL_COUNT -eq 0 ] && echo 'ALL_NFR_MET' || echo 'NFR_BREACH')",
  "summary": {
    "totalTests": $((PASS_COUNT + FAIL_COUNT)),
    "passed": $PASS_COUNT,
    "failed": $FAIL_COUNT
  },
  "nfrResults": {
    "NFR-PERF-01": $AUTH_REPORT,
    "NFR-PERF-02": $TXN_REPORT,
    "NFR-PERF-03": $THROUGHPUT_REPORT
  }
}
EOF

echo ""
echo "=================================================="
echo "NFR Benchmark Summary"
echo "=================================================="
echo "Tests Passed: ${PASS_COUNT}"
echo "Tests Failed: ${FAIL_COUNT}"
echo ""
if [ $FAIL_COUNT -eq 0 ]; then
  echo "✅ ALL NFR TARGETS MET — Platform is PRODUCTION READY"
else
  echo "❌ ${FAIL_COUNT} NFR TARGET(S) NOT MET — INVESTIGATION REQUIRED"
fi
echo ""
echo "Full report: ${REPORT_FILE}"
