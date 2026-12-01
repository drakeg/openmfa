#!/usr/bin/env bash
# End-to-end test: real FreeRADIUS (rlm_rest) -> OpenMFA API, exercised with radclient.
# Requires: freeradius freeradius-rest freeradius-utils (apt), python deps from backend/requirements.txt.
# Run as root from the repo root:  sudo deploy/test/e2e_radius.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
R=/etc/freeradius/3.0
WORK=$(mktemp -d)
export OPENMFA_DATABASE_URL="sqlite:///$WORK/e2e.db" OPENMFA_SECRET_KEY="ci-secret-key-0123456789abcdef0123" \
       OPENMFA_RADIUS_API_KEY="ci-radius-key" OPENMFA_ADMIN_PASSWORD='Ci!AdminPass123' \
       OPENMFA_API_URL="http://127.0.0.1:8000" OPENMFA_LOCAL_RADIUS_SECRET="testing123"
fail() { echo "FAIL: $*"; echo "$LAST"; tail -50 "$WORK/radius.log" || true; tail -30 "$WORK/api.log" || true; exit 1; }
cleanup() { kill "${API_PID:-0}" "${RAD_PID:-0}" 2>/dev/null || true; }
trap cleanup EXIT

# FreeRADIUS config
rm -f $R/sites-enabled/* $R/mods-enabled/eap
cp "$ROOT/deploy/freeradius/sites-available/openmfa" $R/sites-available/openmfa
cp "$ROOT/deploy/freeradius/mods-available/openmfa" $R/mods-available/openmfa
cp "$ROOT/deploy/freeradius/clients.conf" $R/clients.conf
ln -sf ../sites-available/openmfa $R/sites-enabled/openmfa
ln -sf ../mods-available/openmfa $R/mods-enabled/openmfa
echo "# none" > $R/openmfa-clients.conf
freeradius -C >/dev/null || { freeradius -XC | tail -20; fail "freeradius config check"; }

# API
(cd "$ROOT/backend" && exec python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000 > "$WORK/api.log" 2>&1) & API_PID=$!
for _ in $(seq 30); do curl -fs http://127.0.0.1:8000/api/health >/dev/null && break; sleep 0.5; done
freeradius -X > "$WORK/radius.log" 2>&1 & RAD_PID=$!
sleep 2

SECRET=$(cd "$ROOT/backend" && python3 - <<'PY'
import httpx
c = httpx.Client(base_url="http://127.0.0.1:8000")
import pyotp
r = c.post("/api/staff/login", json={"username": "admin", "password": "Ci!AdminPass123"}).json()
t = c.post("/api/staff/login/verify", json={"ticket": r["ticket"], "code": pyotp.TOTP(r["secret"]).now()}).json()["token"]
H = {"Authorization": "Bearer " + t}
assert c.post("/api/admin/users", json={"username": "alice", "password": "Alice!Pass1"}, headers=H).status_code == 200
d = c.post("/api/portal/login", json={"username": "alice", "password": "Alice!Pass1"}).json()
UH = {"Authorization": "Bearer " + d["token"]}
e = c.post("/api/portal/credentials", json={"type": "totp"}, headers=UH).json()
assert c.post(f"/api/portal/credentials/{e['credential']['id']}/confirm", json={"code": pyotp.TOTP(e["secret"]).now()}, headers=UH).status_code == 200
print(e["secret"])
PY
)
rc() { LAST=$(radclient -r 1 -t 10 -x 127.0.0.1 auth testing123 2>&1); echo "$LAST"; }
code_at() { python3 -c "import pyotp,time;print(pyotp.TOTP('$SECRET').at(time.time()+$1))"; }

echo "1. wrong password is rejected"
echo 'User-Name=alice,User-Password=wrong' | rc | grep -q "Access-Reject" || fail "wrong password not rejected"
echo "2. right password gets Access-Challenge"
OUT=$(echo 'User-Name=alice,User-Password=Alice!Pass1' | rc)
echo "$OUT" | grep -q "Access-Challenge" || fail "no challenge"
STATE=$(echo "$OUT" | grep -oP 'State = \K0x[0-9a-f]+')
echo "3. wrong code re-challenges"
echo "User-Name=alice,User-Password=000000,State=$STATE" | rc | grep -q "Access-Challenge" || fail "no re-challenge"
echo "4. valid TOTP is accepted"
echo "User-Name=alice,User-Password=$(code_at 30),State=$STATE" | rc | grep -q "Access-Accept" || fail "valid TOTP not accepted"
echo "5. replayed code is rejected"
echo "User-Name=alice,User-Password=Alice!Pass1$(code_at 30)" | rc | grep -q "Access-Reject" || fail "replay accepted"
echo "6. accounting is acknowledged"
echo 'User-Name=alice,Acct-Status-Type=Start,Acct-Session-Id=ci1' | radclient 127.0.0.1 acct testing123 2>&1 | grep -q "Accounting-Response" || fail "accounting"
echo "7. API down -> fail closed"
kill $API_PID; sleep 1
echo 'User-Name=alice,User-Password=Alice!Pass1' | rc | grep -q "Access-Reject" || fail "did not fail closed"
echo "ALL RADIUS E2E CHECKS PASSED"
