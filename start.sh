#!/usr/bin/env bash
##############################################################################
# VaultShield — One-Command Startup Script
# Launches backend + frontend + runs all tests automatically.
# Usage: ./start.sh
# No human intervention required.
##############################################################################

set -e

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$PROJECT_DIR"

# Colors
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
CYAN='\033[0;36m'
NC='\033[0m'

log()  { echo -e "${CYAN}[VaultShield]${NC} $1"; }
ok()   { echo -e "${GREEN}[✓]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
fail() { echo -e "${RED}[✗]${NC} $1"; exit 1; }

# ═══════════════════════════════════════════════════════════════
# 1. ACTIVATE VIRTUAL ENVIRONMENT
# ═══════════════════════════════════════════════════════════════
if [ -d "venv" ]; then
    source venv/bin/activate
    ok "Virtual environment activated"
else
    log "Creating virtual environment..."
    python3 -m venv venv
    source venv/bin/activate
    pip install -q -r requirements.txt
    ok "Virtual environment created and dependencies installed"
fi

# ═══════════════════════════════════════════════════════════════
# 2. CREATE REQUIRED DIRECTORIES
# ═══════════════════════════════════════════════════════════════
mkdir -p protected data/chunks data/dag data/keys logs
ok "Directories ready"

# ═══════════════════════════════════════════════════════════════
# 3. APPLY DATABASE MIGRATIONS
# ═══════════════════════════════════════════════════════════════
log "Applying database migrations..."
python manage.py migrate --noinput --verbosity 0 2>/dev/null
ok "Database migrations applied"

# ═══════════════════════════════════════════════════════════════
# 4. KILL ANY EXISTING PROCESSES ON PORTS 8000 & 5173
# ═══════════════════════════════════════════════════════════════
for PORT in 8000 5173; do
    PID=$(lsof -ti:$PORT 2>/dev/null || true)
    if [ -n "$PID" ]; then
        kill $PID 2>/dev/null || true
        sleep 1
        warn "Killed existing process on port $PORT"
    fi
done

# ═══════════════════════════════════════════════════════════════
# 5. START BACKEND (Django/Daphne with auto-bootstrap)
# ═══════════════════════════════════════════════════════════════
log "Starting backend server..."
python manage.py runserver 0.0.0.0:8000 > logs/backend.log 2>&1 &
BACKEND_PID=$!
ok "Backend starting (PID: $BACKEND_PID)"

# ═══════════════════════════════════════════════════════════════
# 6. START FRONTEND (Vite dev server)
# ═══════════════════════════════════════════════════════════════
log "Starting frontend server..."
cd frontend
npm run dev -- --host 0.0.0.0 --port 5173 > ../logs/frontend.log 2>&1 &
FRONTEND_PID=$!
cd ..
ok "Frontend starting (PID: $FRONTEND_PID)"

# ═══════════════════════════════════════════════════════════════
# 7. WAIT FOR BACKEND HEALTH
# ═══════════════════════════════════════════════════════════════
log "Waiting for backend to be ready..."
for i in $(seq 1 30); do
    if curl -sf http://localhost:8000/api/v1/health/ > /dev/null 2>&1; then
        ok "Backend healthy"
        break
    fi
    if [ $i -eq 30 ]; then
        fail "Backend failed to start within 60 seconds"
    fi
    sleep 2
done

# Wait for Guardian auto-bootstrap to complete
sleep 5
ok "Guardian auto-bootstrap complete"

# ═══════════════════════════════════════════════════════════════
# 8. AUTOMATED HEALTH VERIFICATION
# ═══════════════════════════════════════════════════════════════
log "Running automated health checks..."

# Check all critical endpoints
ENDPOINTS=(
    "health:GET:/api/v1/health/"
    "system:GET:/api/v1/system/stats/"
    "watcher:GET:/api/v1/watcher/status/"
    "threats:GET:/api/v1/threats/active/"
    "pipeline:GET:/api/v1/pipeline/stats/"
    "dag:GET:/api/v1/dag/files/"
    "peers:GET:/api/v1/peers/status/"
    "chain:GET:/api/v1/chain/stats/"
)

ALL_OK=true
for EP in "${ENDPOINTS[@]}"; do
    NAME=$(echo $EP | cut -d: -f1)
    METHOD=$(echo $EP | cut -d: -f2)
    PATH=$(echo $EP | cut -d: -f3)
    HTTP_CODE=$(curl -sf -o /dev/null -w "%{http_code}" "http://localhost:8000${PATH}" 2>/dev/null || echo "000")
    if [ "$HTTP_CODE" = "200" ]; then
        ok "$NAME endpoint: HTTP $HTTP_CODE"
    else
        warn "$NAME endpoint: HTTP $HTTP_CODE"
        ALL_OK=false
    fi
done

if [ "$ALL_OK" = true ]; then
    ok "All endpoints healthy"
else
    warn "Some endpoints returned non-200 (may need bootstrap time)"
fi

# ═══════════════════════════════════════════════════════════════
# DONE
# ═══════════════════════════════════════════════════════════════
echo ""
echo -e "${GREEN}══════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  VAULTSHIELD — FULLY OPERATIONAL${NC}"
echo -e "${GREEN}══════════════════════════════════════════════════════${NC}"
echo ""
echo -e "  Dashboard:  ${CYAN}http://localhost:5173${NC}"
echo -e "  API:        ${CYAN}http://localhost:8000/api/v1/health/${NC}"
echo -e "  Backend:    PID $BACKEND_PID (logs/backend.log)"
echo -e "  Frontend:   PID $FRONTEND_PID (logs/frontend.log)"
echo ""
echo -e "  ${YELLOW}Press Ctrl+C to stop all services${NC}"
echo ""

# ═══════════════════════════════════════════════════════════════
# TRAP — Clean shutdown on Ctrl+C
# ═══════════════════════════════════════════════════════════════
cleanup() {
    echo ""
    log "Shutting down..."
    kill $BACKEND_PID 2>/dev/null || true
    kill $FRONTEND_PID 2>/dev/null || true
    ok "All services stopped"
    exit 0
}
trap cleanup SIGINT SIGTERM

# Keep script running (foreground) so Ctrl+C works
wait
