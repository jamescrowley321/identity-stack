#!/usr/bin/env bash
#
# Integration tests for the gateway compose profile.
# Manages its own compose lifecycle: up → test → down.
#
# ACs covered:
#   AC2: GET http://localhost:8080/api/health → 200 through Tyk (or 401 if auth required)
#   AC3: Expired JWT through Tyk → 401
#   AC5: Gateway profile starts exactly the expected number of containers
#
# Usage:
#   ./scripts/test-integration-gateway.sh
#
set -euo pipefail

cd "$(dirname "$0")/.."

TYK_URL="${TYK_URL:-http://localhost:8080}"
BACKEND_URL="${BACKEND_URL:-http://localhost:8000}"
MAX_WAIT="${MAX_WAIT:-90}"
PASS=0
FAIL=0
SKIP=0

pass() { echo "  PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); }
skip() { echo "  SKIP: $1"; SKIP=$((SKIP + 1)); }

header() { echo -e "\n=== $1 ==="; }

cleanup() {
    local exit_code=$?
    header "Teardown"
    if [ "$exit_code" -ne 0 ] || [ "${FAIL:-0}" -gt 0 ]; then
        echo "Test run failed — dumping container logs before teardown:"
        docker compose ${COMPOSE_GATEWAY_OVERRIDE:-} --profile gateway logs --tail=200 2>&1 || true
    fi
    echo "Stopping gateway profile..."
    docker compose ${COMPOSE_GATEWAY_OVERRIDE:-} --profile gateway down -v --timeout 10 2>&1 || true
    echo "Teardown complete."
}
trap cleanup EXIT

# ── Pre-flight: check required env vars ──
header "Pre-flight"
MISSING_VARS=()
[ -z "${DESCOPE_PROJECT_ID:-}" ] && MISSING_VARS+=("DESCOPE_PROJECT_ID")
[ -z "${TYK_GATEWAY_SECRET:-}" ] && MISSING_VARS+=("TYK_GATEWAY_SECRET")
[ -z "${POSTGRES_PASSWORD:-}" ] && MISSING_VARS+=("POSTGRES_PASSWORD")

if [ ${#MISSING_VARS[@]} -gt 0 ]; then
    echo "Missing required env vars: ${MISSING_VARS[*]}"
    echo "Source your .env file: set -a && source .env && set +a"
    exit 1
fi
echo "All required env vars present."

# ── Startup ──
header "Starting gateway profile"
if ! docker compose ${COMPOSE_GATEWAY_OVERRIDE:-} --profile gateway up -d --build --wait --wait-timeout "$MAX_WAIT"; then
    echo "ERROR: Compose up failed. Container logs:"
    docker compose ${COMPOSE_GATEWAY_OVERRIDE:-} --profile gateway logs --tail=50 || true
    exit 1
fi
echo "Compose up complete."

# ── AC: Backend DEPLOYMENT_MODE is gateway (story 3.2 wiring) ──
header "AC: Backend DEPLOYMENT_MODE is gateway"
set +e
ACTUAL_MODE=$(docker compose ${COMPOSE_GATEWAY_OVERRIDE:-} --profile gateway exec -T backend printenv DEPLOYMENT_MODE 2>/dev/null | tr -d '\r\n')
set -e
if [ "$ACTUAL_MODE" = "gateway" ]; then
    pass "Backend container has DEPLOYMENT_MODE=gateway"
else
    fail "Backend container has DEPLOYMENT_MODE='${ACTUAL_MODE}', expected 'gateway' — override file not loaded?"
fi

# ── AC5: Container count ──
header "AC5: Gateway container count"
# Count all containers compose started (including successfully-exited init
# sidecars like tyk-init, which use service_completed_successfully and are
# therefore not in "running" state once they finish their substitution work).
EXPECTED_COUNT=$(docker compose ${COMPOSE_GATEWAY_OVERRIDE:-} --profile gateway config --services | wc -l | tr -d ' ')
ACTUAL_COUNT=$(docker compose ${COMPOSE_GATEWAY_OVERRIDE:-} --profile gateway ps --all -q | wc -l | tr -d ' ')
if [ "$ACTUAL_COUNT" -eq "$EXPECTED_COUNT" ]; then
    pass "Container count (${ACTUAL_COUNT}) matches expected (${EXPECTED_COUNT})"
else
    fail "Container count (${ACTUAL_COUNT}) does not match expected (${EXPECTED_COUNT})"
fi

# ── AC2: Health check through Tyk ──
header "AC2: Gateway health check through Tyk"
HEALTH_TMPFILE=$(mktemp)
HEALTH_CODE=""
HEALTH_BODY=""
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    set +e
    HEALTH_CODE=$(curl -s -o "$HEALTH_TMPFILE" -w '%{http_code}' --connect-timeout 5 --max-time 10 "${TYK_URL}/api/health" 2>/dev/null)
    set -e
    HEALTH_CODE="${HEALTH_CODE:-000}"
    HEALTH_BODY=$(cat "$HEALTH_TMPFILE" 2>/dev/null || true)
    if [ "$HEALTH_CODE" = "200" ] || [ "$HEALTH_CODE" = "401" ]; then
        break
    fi
    echo "  attempt ${attempt}: HTTP ${HEALTH_CODE} — retrying in 2s..."
    sleep 2
done
rm -f "$HEALTH_TMPFILE"

if [ "$HEALTH_CODE" = "200" ]; then
    if echo "$HEALTH_BODY" | grep -q '"status"'; then
        pass "GET /api/health through Tyk returns 200 with status field"
    else
        fail "GET /api/health through Tyk returned 200 but unexpected body: ${HEALTH_BODY}"
    fi
elif [ "$HEALTH_CODE" = "401" ]; then
    # Tyk OpenID policy covers all /api/ paths — auth required is expected behavior
    echo "  INFO: Tyk requires auth for /api/health (OpenID policy covers /api/)"
    # Verify backend is reachable directly to confirm the stack is healthy
    set +e
    DIRECT_CODE=$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 10 "${BACKEND_URL}/api/health" 2>/dev/null)
    set -e
    DIRECT_CODE="${DIRECT_CODE:-000}"
    if [ "$DIRECT_CODE" = "200" ]; then
        pass "Tyk proxy is active (401 for unauthenticated /api/health); backend healthy directly"
    else
        fail "Tyk returned 401 but backend not reachable directly (HTTP ${DIRECT_CODE})"
    fi
else
    fail "GET /api/health through Tyk returned HTTP ${HEALTH_CODE} (expected 200 or 401)"
fi

# ── AC3: Expired JWT rejection ──
header "AC3: Expired JWT rejection through Tyk"
# Build the token at run time rather than committing a JWT literal: an RS256
# header, {"sub":"test","exp":1000000000} (expired in 2001), and a bogus signature.
b64url() { printf '%s' "$1" | base64 | tr -d '=\n' | tr '/+' '_-'; }
EXPIRED_JWT="$(b64url '{"alg":"RS256","typ":"JWT"}').$(b64url '{"sub":"test","exp":1000000000}').invalid-signature"
set +e
EXPIRED_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    --connect-timeout 5 --max-time 10 \
    -H "Authorization: Bearer ${EXPIRED_JWT}" \
    "${TYK_URL}/api/tenants" 2>/dev/null)
set -e
EXPIRED_CODE="${EXPIRED_CODE:-000}"

if [ "$EXPIRED_CODE" = "401" ] || [ "$EXPIRED_CODE" = "403" ]; then
    pass "Expired/invalid JWT rejected by Tyk with HTTP ${EXPIRED_CODE} — not reaching FastAPI"
else
    fail "Expired/invalid JWT got HTTP ${EXPIRED_CODE} (expected 401 or 403)"
fi

# ── Summary ──
header "Results"
echo "  ${PASS} passed, ${FAIL} failed, ${SKIP} skipped"
echo ""

if [ "$FAIL" -gt 0 ]; then
    echo "GATEWAY INTEGRATION TESTS FAILED"
    exit 1
else
    echo "GATEWAY INTEGRATION TESTS PASSED"
    exit 0
fi
