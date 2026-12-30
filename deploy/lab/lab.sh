#!/usr/bin/env bash
# OpenMFA test lab. See docs/TEST_LAB.md.
set -euo pipefail
START=$PWD
cd "$(dirname "$0")/../.."
ENV=deploy/lab/.env

usage() {
  cat <<'TXT'
Usage: deploy/lab/lab.sh <command>
  up             build and start the lab
  up --lan       the same, and let other devices on your network reach it (remembered)
  up --local     the same, reachable from this computer only (the default)
  check          run real sign-ins against every part and print PASS or FAIL
  backup [dir]   run deploy/backup.sh on the lab
  restore ...    run deploy/restore.sh on the lab
  pilot          which pilot steps each VPN has been through (docs/PILOT.md)
  status         show the containers
  logs [name]    follow the logs (openmfa, freeradius, ad, ldap-proxy, lab-apps, mailpit)
  down           stop the lab, keep its data
  reset          stop the lab and delete its data
TXT
}

command -v docker >/dev/null || { echo "Docker is required: https://docs.docker.com/get-docker/"; exit 1; }
rnd() { openssl rand -hex 24; }
make_env() {
  [ -f "$ENV" ] && return
  (umask 077; cat > "$ENV" <<TXT
# Created by lab.sh. Delete this file and run "lab.sh reset" for new secrets.
POSTGRES_PASSWORD=$(rnd)
OPENMFA_SECRET_KEY=$(rnd)
OPENMFA_RADIUS_API_KEY=$(rnd)
OPENMFA_LOCAL_RADIUS_SECRET=$(rnd)
LAB_RADIUS_SECRET=$(rnd)
LAB_OIDC_SECRET=$(rnd)
LAB_HOOK_TOKEN=$(rnd)
LAB_AD_BIND_PASSWORD=Aa1-$(rnd)
LAB_AD_ADMIN_PASSWORD=Aa1-$(rnd)
# Who can reach the lab: 127.0.0.1 = this computer only
LAB_BIND=127.0.0.1
# Ports on this computer. After changing one, run "lab.sh up --local" (or --lan) to update the addresses below.
LAB_HTTP_PORT=18080
LAB_APPS_PORT=18081
LAB_MAIL_PORT=18082
LAB_RADIUS_PORT=11812
LAB_ACCT_PORT=11813
LAB_LDAP_PORT=10389
LAB_LDAPS_PORT=10636
# Addresses your browser uses. For push on a real phone, put an https address that forwards to LAB_HTTP_PORT in LAB_PUBLIC_URL.
LAB_PUBLIC_URL=http://localhost:18080
LAB_APPS_URL=http://localhost:18081
LAB_MAIL_URL=http://localhost:18082
TXT
  )
}
dc() { docker compose -p openmfa-lab --env-file "$ENV" --profile ldap -f docker-compose.yml -f deploy/lab/compose.yml "$@"; }
# backup.sh and restore.sh are the ones a real installation uses; this points them at the lab
export OPENMFA_COMPOSE="docker compose -p openmfa-lab --env-file $ENV --profile ldap -f docker-compose.yml -f deploy/lab/compose.yml"
result() { # exit code, title, output to show when it failed
  if [ "$1" = 0 ]; then echo "PASS  $2"; else echo "FAIL  $2"; tail -5 <<<"$3"; rc=1; fi
}
need_env() { [ -f "$ENV" ] || { echo "The lab is not set up yet. Run: deploy/lab/lab.sh up"; exit 1; }; }
set_val() { sed -i.bak "s|^$1=.*|$1=$2|" "$ENV" && rm -f "$ENV.bak"; }
set_urls() { # host name or address that browsers use
  case "$(val LAB_PUBLIC_URL)" in
    https://*) ;;  # set by hand, for push on a real phone
    *) set_val LAB_PUBLIC_URL "http://$1:$(val LAB_HTTP_PORT)" ;;
  esac
  set_val LAB_APPS_URL "http://$1:$(val LAB_APPS_PORT)"
  set_val LAB_MAIL_URL "http://$1:$(val LAB_MAIL_PORT)"
}
lan_ip() {
  if command -v ipconfig >/dev/null; then ipconfig getifaddr "$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')"
  else ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p'; fi
}
val() { sed -n "s/^$1=//p" "$ENV" | tail -1; }

case "${1:-}" in
  up)
    make_env
    case "${2:-}" in
      --lan)
        addr=$(lan_ip) || true
        [ -n "${addr:-}" ] || { echo "Could not find this computer's network address."; exit 1; }
        set_val LAB_BIND 0.0.0.0; set_urls "$addr"
        echo "The lab will be reachable at $addr with published demo passwords. Use this only on a network you trust." ;;
      --local) set_val LAB_BIND 127.0.0.1; set_urls localhost ;;
      "") ;;
      *) usage; exit 2 ;;
    esac
    dc build
    dc up -d --wait --wait-timeout 300 db openmfa ad mailpit lab-apps ldap-proxy
    dc exec -T openmfa python /lab/seed.py
    dc up -d freeradius  # after seeding, so it starts with the lab's RADIUS client
    for _ in $(seq 40); do
      dc exec -T freeradius grep -q "client lab-vpn" /etc/freeradius/3.0/openmfa-clients.conf 2>/dev/null && break
      sleep 1
    done
    sleep 3
    echo
    echo "Ready. Start here: $(val LAB_APPS_URL)"
    echo "Test everything:   deploy/lab/lab.sh check" ;;
  check)
    need_env; shift
    rc=0
    dc exec -T openmfa python /lab/check.py "$@" || rc=1
    # A device nobody registered: FreeRADIUS ignores it, and the admin console shows its address. The answer never comes, so radclient fails.
    forget() { dc exec -T db psql -q -U openmfa -c "delete from unknown_radius_clients where address = '127.0.0.9'" openmfa >/dev/null 2>&1 || true; }
    forget
    # shellcheck disable=SC2016
    dc exec -T freeradius sh -c 'echo "User-Name=x,User-Password=x,Packet-Src-IP-Address=127.0.0.9" | radclient -r 1 -t 1 127.0.0.1 auth x' >/dev/null 2>&1 || true
    ok=1 out=
    for _ in $(seq 15); do
      out=$(dc exec -T db psql -U openmfa -At -c "select address from unknown_radius_clients" openmfa 2>&1 || true)
      grep -qx "127.0.0.9" <<<"$out" && { ok=0; break; }
      sleep 1
    done
    result $ok "Unknown device: its address is reported to the admin console" "$out"
    forget
    tmp=$(mktemp -d)
    ok=0
    out=$(deploy/backup.sh "$tmp" 2>&1 && deploy/restore.sh --test "$tmp"/openmfa-*.sql.gz 2>&1) || ok=1
    rm -rf "$tmp"
    result $ok "Backup: a backup is made and can be restored" "$out"
    # With OpenMFA down, FreeRADIUS must refuse everybody
    dc stop -t 5 openmfa >/dev/null 2>&1
    # shellcheck disable=SC2016
    out=$(dc exec -T freeradius sh -c 'echo "User-Name=bob,User-Password=Lab-Pass-2026!" | radclient -r 1 -t 20 -x 127.0.0.1 auth "$OPENMFA_LOCAL_RADIUS_SECRET"' 2>&1 || true)
    dc up -d --wait openmfa >/dev/null 2>&1
    ok=1; ! grep -q "Received Access-Reject" <<<"$out" || ok=0
    result $ok "Outage: with OpenMFA stopped, the VPN refuses sign-ins" "$out"
    exit $rc ;;
  backup) need_env; shift; ROOT=$PWD; cd "$START"; "$ROOT/deploy/backup.sh" "${@:-$ROOT/backups/lab}" ;;
  restore) need_env; shift; ROOT=$PWD; cd "$START"; "$ROOT/deploy/restore.sh" "$@" ;;
  pilot) need_env; dc exec -T openmfa python -m app.cli pilot ;;
  status) need_env; dc ps ;;
  logs) need_env; shift; dc logs -f --tail 100 "$@" ;;
  down) need_env; dc down ;;
  reset) need_env; dc down -v ;;
  *) usage; [ "${1:-}" = "" ] || exit 2 ;;
esac
