#!/usr/bin/env bash
# End-to-end test: real FreeRADIUS (rlm_rest) -> OpenMFA API, exercised with radclient.
# Requires: freeradius freeradius-rest freeradius-utils (apt), python deps from backend/requirements.txt.
# Run as root from the repo root:  sudo deploy/test/e2e_radius.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
R=/etc/freeradius/3.0
WORK=$(mktemp -d); export WORK
export OPENMFA_DATABASE_URL="sqlite:///$WORK/e2e.db" OPENMFA_SECRET_KEY="ci-secret-key-0123456789abcdef0123" \
       OPENMFA_RADIUS_API_KEY="ci-radius-key" OPENMFA_ADMIN_PASSWORD='Ci!AdminPass123' \
       OPENMFA_API_URL="http://127.0.0.1:8000" OPENMFA_LOCAL_RADIUS_SECRET="testing123"
fail() { echo "FAIL: $*"; echo "${LAST:-${OUT:-}}"; tail -50 "$WORK/radius.log" || true; tail -30 "$WORK/api.log" || true; exit 1; }
cleanup() { for p in ${API_PID:-} ${RAD_PID:-}; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done; }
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
# as in the container. Not -X: that handles one request at a time. For a full trace set FREERADIUS_ARGS=-xx
freeradius -f -l stdout ${FREERADIUS_ARGS:-} > "$WORK/radius.log" 2>&1 & RAD_PID=$!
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
# user "uma": no sign-in method, so the refusal tells whether the password was right
assert c.post("/api/admin/users", json={"username": "uma", "password": "Pässwört-€-1"}, headers=H).status_code == 200
# user "bob": group with reply attributes, policy with number-matching push, paired device
g = c.post("/api/admin/groups", json={"name": "vpn-admins", "reply_attributes": {"Class": "vpn-admins", "Filter-Id": "full-access"}}, headers=H).json()
p = c.post("/api/admin/policies", json={"name": "nm", "push_number_match": True}, headers=H).json()
assert c.post("/api/admin/users", json={"username": "bob", "password": "Bob!Pass12", "group_id": g["id"], "policy_id": p["id"]}, headers=H).status_code == 200
import base64, json
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
d = c.post("/api/portal/login", json={"username": "bob", "password": "Bob!Pass12"}).json()
BH = {"Authorization": "Bearer " + d["token"]}
e2 = c.post("/api/portal/credentials", json={"type": "totp"}, headers=BH).json()
c.post(f"/api/portal/credentials/{e2['credential']['id']}/confirm", json={"code": pyotp.TOTP(e2["secret"]).now()}, headers=BH)
tok = c.post("/api/portal/credentials", json={"type": "push"}, headers=BH).json()["pair_token"]
key = ec.generate_private_key(ec.SECP256R1())
pub = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
cid = c.post("/api/device/pair", json={"token": tok, "public_key": pub, "device_name": "ci"}).json()["credential_id"]
import os
open(os.environ["WORK"] + "/bob.json", "w").write(json.dumps({"cid": cid, "totp": e2["secret"], "key": key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()}))
print(e["secret"])
PY
)
# radclient also prints what it expected ("Expected Access-Accept got Access-Reject"), so look for "^Received Access-..."
rc() { LAST=$(radclient -r 1 -t 10 -x 127.0.0.1 auth testing123 2>&1); echo "$LAST"; }
code_at() { python3 -c "import pyotp,time;print(pyotp.TOTP('$SECRET').at(time.time()+$1))"; }

echo "1. wrong password is rejected"
echo 'User-Name=alice,User-Password=wrong' | rc | grep -q "^Received Access-Reject" || fail "wrong password not rejected"
echo "2. right password gets Access-Challenge"
OUT=$(echo 'User-Name=alice,User-Password=Alice!Pass1' | rc)
echo "$OUT" | grep -q "^Received Access-Challenge" || fail "no challenge"
STATE=$(echo "$OUT" | grep -oP 'State = \K0x[0-9a-f]+' | tail -1)
echo "3. wrong code re-challenges"
echo "User-Name=alice,User-Password=000000,State=$STATE" | rc | grep -q "^Received Access-Challenge" || fail "no re-challenge"
echo "4. valid TOTP is accepted"
echo "User-Name=alice,User-Password=$(code_at 30),State=$STATE" | rc | grep -q "^Received Access-Accept" || fail "valid TOTP not accepted"
echo "5. replayed code is rejected"
echo "User-Name=alice,User-Password=Alice!Pass1$(code_at 30)" | rc | grep -q "^Received Access-Reject" || fail "replay accepted"
echo "6. accounting is acknowledged"
echo 'User-Name=alice,Acct-Status-Type=Start,Acct-Session-Id=ci1' | radclient 127.0.0.1 acct testing123 2>&1 | grep -q "Accounting-Response" || fail "accounting"
echo "7. group reply attributes reach the NAS"
BOBTOTP=$(python3 -c "import json;print(json.load(open('$WORK/bob.json'))['totp'])")
BC=$(python3 -c "import pyotp,time;print(pyotp.TOTP('$BOBTOTP').at(time.time()+30))")
OUT=$(echo "User-Name=bob,User-Password=Bob!Pass12$BC" | rc)
echo "$OUT" | grep -q "^Received Access-Accept" || fail "bob not accepted"
echo "$OUT" | grep -q 'Class = 0x76706e2d61646d696e73\|Class = "vpn-admins"' || fail "Class attribute missing"
echo "$OUT" | grep -q 'Filter-Id = "full-access"' || fail "Filter-Id missing"
echo "8. number-matching push: challenge shows number, phone taps it, Enter -> Accept"
OUT=$(echo 'User-Name=bob,User-Password=Bob!Pass12' | rc); STATE=$(echo "$OUT" | grep -oP 'State = \K0x[0-9a-f]+' | tail -1)
OUT=$(echo "User-Name=bob,User-Password=1,State=$STATE" | rc)
NUM=$(echo "$OUT" | grep -oP 'tap \K[0-9]+') || fail "no number in challenge"
STATE=$(echo "$OUT" | grep -oP 'State = \K0x[0-9a-f]+' | tail -1)
(cd "$ROOT/backend" && python3 - "$NUM" <<'PY'
import base64, json, os, sys, time, httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
b = json.load(open(os.environ["WORK"] + "/bob.json")); key = serialization.load_pem_private_key(b["key"].encode(), None); cid = b["cid"]
def sign(m):
    r, s = decode_dss_signature(key.sign(m.encode(), ec.ECDSA(hashes.SHA256()))); return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()
c = httpx.Client(base_url="http://127.0.0.1:8000"); ts = int(time.time())
req = c.post("/api/device/pending", json={"credential_id": cid, "ts": ts, "signature": sign(f"pending|{cid}|{ts}")}).json()["requests"][0]
n = int(sys.argv[1]); assert n in req["choices"]
ts = int(time.time())
r = c.post("/api/device/respond", json={"credential_id": cid, "ts": ts, "push_id": req["id"], "decision": "approve", "choice": n, "signature": sign(f"{req['id']}|approve|{n}|{ts}")}).json()
assert r["status"] == "approved", r
PY
) || fail "device approval"
echo "User-Name=bob,State=$STATE,Message-Authenticator=0x00" | rc | grep -q "^Received Access-Accept" || fail "number-match push not accepted"
echo "9. accented letters in a password, and binary attributes from the NAS"
OUT=$(printf 'User-Name="uma",User-Password="Pässwört-€-1",Message-Authenticator=0x00\n' | rc)
echo "$OUT" | grep -q "No sign-in method enrolled" || fail "accented password not understood"
echo "10. too many guesses at made-up usernames shut out that caller, and only that one"
for i in $(seq 20); do
  echo "User-Name=ghost$i,User-Password=x,Calling-Station-Id=\"203.0.113.9:$((40000 + i))\"" | rc | grep -q "Authentication failed" || fail "guess $i not refused the usual way"
done
echo 'User-Name=alice,User-Password=Alice!Pass1,Calling-Station-Id="203.0.113.9"' | rc | grep -q "Too many failed sign-ins" || fail "caller not limited"
echo 'User-Name=alice,User-Password=Alice!Pass1,Calling-Station-Id="203.0.113.10"' | rc | grep -q "^Received Access-Challenge" || fail "another caller was limited too"
echo 'User-Name=alice,User-Password=Alice!Pass1' | rc | grep -q "^Received Access-Challenge" || fail "a device that sends no caller was limited"
echo "11. a device that does not use PAP is refused, and the report says why"
echo 'User-Name=alice,MS-CHAP-Challenge=0x00112233445566778899aabbccddeeff,MS-CHAP2-Response=0x0100' | rc | grep -q "^Received Access-Reject" || fail "MS-CHAPv2 not refused"
echo 'User-Name=alice,CHAP-Password=secret' | rc | grep -q "^Received Access-Reject" || fail "CHAP not refused"
REPORT=$(cd "$ROOT/backend" && python3 - <<'PY'
from app.db import SessionLocal
from app.services import radius_trace as t
with SessionLocal() as db:
    for f in t.findings(db, "localhost"):
        print(f["key"], f["detail"])
PY
)
grep -q "^pap .*CHAP and MS-CHAPv2" <<<"$REPORT" || { echo "$REPORT"; fail "report does not name the protocol"; }
echo "12. a device that repeats its request while a push waits shows in FreeRADIUS's log"
OUT=$(echo 'User-Name=bob,User-Password=Bob!Pass12' | rc); STATE=$(echo "$OUT" | grep -oP 'State = \K0x[0-9a-f]+' | tail -1)
OUT=$(echo "User-Name=bob,User-Password=1,State=$STATE" | rc); STATE=$(echo "$OUT" | grep -oP 'State = \K0x[0-9a-f]+' | tail -1)
echo "User-Name=bob,State=$STATE,Message-Authenticator=0x00" | radclient -r 3 -t 1 127.0.0.1 auth testing123 >/dev/null 2>&1 || true
# the function the container uses to read the log
export UNKNOWN="$WORK/unknown" REPEATS="$WORK/repeats"
eval "$(sed -n '/^watch_log()/,/^}/p' "$ROOT/deploy/freeradius/docker-entrypoint.sh")"
watch_log < "$WORK/radius.log" > /dev/null
[ "$(sort -u "$REPEATS" 2>/dev/null)" = localhost ] || { fail "repeated request not found in the log"; }
echo "13. API down -> fail closed"
kill $API_PID; sleep 1
echo 'User-Name=alice,User-Password=Alice!Pass1' | rc | grep -q "^Received Access-Reject" || fail "did not fail closed"
echo "ALL RADIUS E2E CHECKS PASSED"
