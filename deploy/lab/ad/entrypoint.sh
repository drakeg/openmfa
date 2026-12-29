#!/usr/bin/env bash
# Creates the domain and its users on first start, then runs the domain controller.
set -euo pipefail
export LC_ALL=C.UTF-8
: "${LAB_AD_ADMIN_PASSWORD:?}" "${LAB_AD_BIND_PASSWORD:?}"
READY=/run/lab-ad-ready
DONE=/var/lib/samba/.lab-provisioned
BASE="DC=lab,DC=openmfa,DC=test"
USER_PASSWORD='Lab-Pass-2026!'
rm -f "$READY"

if [ ! -f "$DONE" ]; then
  rm -rf /etc/samba/smb.conf /var/lib/samba/private/* /var/lib/samba/sysvol
  # posix:eadb keeps Windows file permissions in a database, so the container needs no extra privileges
  samba-tool domain provision --realm=LAB.OPENMFA.TEST --domain=LAB --server-role=dc --dns-backend=SAMBA_INTERNAL \
    --adminpass="$LAB_AD_ADMIN_PASSWORD" --host-name=dc1 --option="posix:eadb = /var/lib/samba/private/eadb.tdb" >/tmp/provision.log 2>&1 \
    || { cat /tmp/provision.log; exit 1; }
  # The lab locks accounts in OpenMFA; the directory's own lockout and password expiry would only get in the way
  samba-tool domain passwordsettings set --max-pwd-age=0 --account-lockout-threshold=0 >/dev/null

  samba-tool user create svc-openmfa "$LAB_AD_BIND_PASSWORD" --description="OpenMFA service account" >/dev/null
  samba-tool group add "VPN Admins" >/dev/null
  add() { # username, given name, surname, mobile
    samba-tool user create "$1" "$USER_PASSWORD" --given-name="$2" --surname="$3" --mail-address="$1@lab.openmfa.test" >/dev/null
    printf 'dn: CN=%s %s,CN=Users,%s\nchangetype: modify\nreplace: mobile\nmobile: %s\n' "$2" "$3" "$BASE" "$4" \
      | ldbmodify -H /var/lib/samba/private/sam.ldb >/dev/null
  }
  # For people
  add alice Alice Anders +15550100001
  add bob Bob Brown +15550100002
  add carol Carol Clark +15550100003
  add dave Dave Dunn +15550100004
  samba-tool user disable carol >/dev/null
  # For check.py, which resets them on every run
  i=10
  for u in radius group ldap oidc saml push sms lock none nested; do
    i=$((i + 1))
    add "chk-$u" Check "$u" "+155501000$i"
  done
  samba-tool user create chk-accent 'Pässwört-€-2026' --given-name=Check --surname=accent --mail-address=chk-accent@lab.openmfa.test >/dev/null
  samba-tool group addmembers "VPN Admins" alice,chk-group >/dev/null
  # VPN Admins contains IT, which contains IT Support: chk-nested is a VPN admin only through both
  samba-tool group add "IT" >/dev/null
  samba-tool group add "IT Support" >/dev/null
  samba-tool group addmembers "VPN Admins" "IT" >/dev/null
  samba-tool group addmembers "IT" "IT Support" >/dev/null
  samba-tool group addmembers "IT Support" "IT" >/dev/null  # a loop, which Active Directory allows
  samba-tool group addmembers "IT Support" chk-nested >/dev/null
  touch "$DONE"
fi

samba --foreground --no-process-group --debug-stdout &
PID=$!
trap 'kill $PID 2>/dev/null; wait $PID; exit 0' TERM INT
for _ in $(seq 60); do
  if (exec 3<>/dev/tcp/127.0.0.1/636) 2>/dev/null; then touch "$READY"; break; fi
  sleep 1
done
wait $PID
