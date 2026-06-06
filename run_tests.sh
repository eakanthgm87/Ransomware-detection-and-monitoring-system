#!/usr/bin/env bash
##############################################################################
# VaultShield — Automated Test Runner
# Runs ALL test suites against a live server. No human intervention.
# Usage: ./run_tests.sh
#
# If the backend is already running, tests run immediately.
# If not, it starts the backend, runs tests, then stops it.
##############################################################################

set -e

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$PROJECT_DIR"

# Colors
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

STARTED_SERVER=false
BACKEND_PID=""
TOTAL_PASS=0
TOTAL_FAIL=0

cleanup() {
    if [ "$STARTED_SERVER" = true ] && [ -n "$BACKEND_PID" ]; then
        kill $BACKEND_PID 2>/dev/null || true
        echo -e "${CYAN}[VaultShield]${NC} Stopped temporary backend server"
    fi
}
trap cleanup EXIT

# ═══════════════════════════════════════════════════════════════
# 1. ACTIVATE VENV
# ═══════════════════════════════════════════════════════════════
source venv/bin/activate 2>/dev/null || {
    echo -e "${RED}[✗] Virtual environment not found. Run: python3 -m venv venv && pip install -r requirements.txt${NC}"
    exit 1
}

# ═══════════════════════════════════════════════════════════════
# 2. ENSURE BACKEND IS RUNNING
# ═══════════════════════════════════════════════════════════════
if curl -sf http://localhost:8000/api/v1/health/ > /dev/null 2>&1; then
    echo -e "${GREEN}[✓]${NC} Backend already running"
else
    echo -e "${CYAN}[VaultShield]${NC} Starting backend for testing..."
    mkdir -p protected data/chunks data/dag data/keys logs
    python manage.py migrate --noinput --verbosity 0 2>/dev/null
    python manage.py runserver 0.0.0.0:8000 > logs/test_backend.log 2>&1 &
    BACKEND_PID=$!
    STARTED_SERVER=true

    # Wait for health
    for i in $(seq 1 30); do
        if curl -sf http://localhost:8000/api/v1/health/ > /dev/null 2>&1; then
            echo -e "${GREEN}[✓]${NC} Backend started (PID: $BACKEND_PID)"
            break
        fi
        [ $i -eq 30 ] && { echo -e "${RED}[✗] Backend failed to start${NC}"; exit 1; }
        sleep 2
    done
    # Wait for Guardian bootstrap
    sleep 5
fi

# ═══════════════════════════════════════════════════════════════
# 3. RUN ALL TEST SUITES
# ═══════════════════════════════════════════════════════════════
echo ""
echo -e "${BOLD}══════════════════════════════════════════════════════${NC}"
echo -e "${BOLD}  VAULTSHIELD — AUTOMATED TEST SUITE${NC}"
echo -e "${BOLD}══════════════════════════════════════════════════════${NC}"
echo ""

run_suite() {
    local NAME="$1"
    local CMD="$2"

    echo -e "${CYAN}━━━ $NAME ━━━${NC}"
    if eval "$CMD"; then
        echo -e "${GREEN}[✓] $NAME — PASSED${NC}"
        TOTAL_PASS=$((TOTAL_PASS + 1))
    else
        echo -e "${RED}[✗] $NAME — FAILED${NC}"
        TOTAL_FAIL=$((TOTAL_FAIL + 1))
    fi
    echo ""
}

# Suite 1: Detection Unit Tests (28 tests)
run_suite "Detection Unit Tests" \
    "python -m pytest tests/test_detection.py -v --tb=short 2>&1"

# Suite 2: Recovery Unit Tests (39 tests)
run_suite "Recovery Unit Tests" \
    "python -m pytest tests/test_recovery.py -v --tb=short 2>&1"

# Suite 3: Comprehensive E2E (103 tests)
run_suite "Comprehensive E2E Tests" \
    "python test_all.py 2>&1"

# Suite 4: Hardcore Ransomware Detection (444 tests)
run_suite "Hardcore Ransomware Detection" \
    "python test_hardcore.py 2>&1"

# ═══════════════════════════════════════════════════════════════
# 4. FINAL REPORT
# ═══════════════════════════════════════════════════════════════
TOTAL=$((TOTAL_PASS + TOTAL_FAIL))
echo -e "${BOLD}══════════════════════════════════════════════════════${NC}"
echo -e "${BOLD}  RESULTS: $TOTAL_PASS/$TOTAL suites passed, $TOTAL_FAIL failed${NC}"
echo -e "${BOLD}══════════════════════════════════════════════════════${NC}"

if [ $TOTAL_FAIL -eq 0 ]; then
    echo -e "\n  ${GREEN}🎯 ALL TEST SUITES PASSED — VaultShield is fully operational.${NC}\n"
    exit 0
else
    echo -e "\n  ${RED}⚠ $TOTAL_FAIL SUITE(S) FAILED — review output above.${NC}\n"
    exit 1
fi
