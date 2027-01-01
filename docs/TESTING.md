# Testing

Four layers, and [PILOT.md](PILOT.md) for a real VPN device. Run the first two before every PR, the third when you touch RADIUS code, and the fourth when you touch containers, directories or sign-in flows.

## 1. Backend unit and integration tests

```
cd backend
pip install -r requirements-dev.txt
ruff check app tests scripts
pytest -q
```

They use a scratch SQLite database and need no network, except for loopback sockets on `127.0.0.1`:

- `tests/test_ldap_proxy.py` runs the LDAP proxy in a thread against an in-process fake directory (`tests/ldap_fake.py`) and talks to it with a real `ldap3` client, over plain LDAP, StartTLS and LDAPS. The throwaway certificates come from `tests/certs.py` and are created in a temporary directory for each run.
- `tests/test_ldap_openldap.py` runs the proxy as its own process between the stock `ldapwhoami`/`ldapsearch` clients and a real OpenLDAP server, with verified TLS on both sides. It needs `sudo apt install slapd ldap-utils` and is skipped without them (`OPENMFA_REQUIRE_SLAPD=1` makes that a failure). slapd runs as your user from a temporary directory; the system's own slapd is not touched.
- `tests/test_ldap_hardening.py` covers parallel guesses, slow clients, failures half way through a bind and secret attributes.
- The CI job `ldap-e2e` runs the proxy tests against OpenLDAP and PostgreSQL. To use PostgreSQL locally, point `OPENMFA_TEST_DATABASE_URL` at an empty database.
- `tests/test_ldap_ber.py` covers the wire format and DN helpers; `tests/test_ldap_admin.py` the admin API.
- `tests/test_backchannel_tls.py` delivers OIDC back-channel logout over real TLS to a loopback HTTPS server, with and without a trusted CA.
- `tests/test_migration_0010.py` runs the Alembic upgrade, downgrade and re-upgrade in a subprocess.
- `tests/test_sprint11.py` covers nested groups, unknown RADIUS devices, the go-live rules and the server commands; `tests/test_sprint12.py` the limit per RADIUS caller and the pilot report; `tests/test_sprint13.py` the recorded RADIUS requests and what the report concludes from them.

There is no test against Microsoft's Active Directory; the test lab uses Samba as a compatible domain controller. The fake directory implements only what the proxy sends (bind, search with filters and paging).

## 2. Browser tests (Playwright)

```
cd frontend
npm ci
npm run test:e2e:install     # once: downloads headless Chromium and its system libraries
npm run test:e2e
```

Playwright starts two servers itself and fails fast if port 8765 or 4173 is already in use:

- `backend/scripts/e2e_server.py` on port 8765: the real API with a fresh SQLite database, random secrets, throwaway certificates and seed data under `frontend/e2e/.run/` (recreated on every run, never committed). It also starts the LDAP proxy and a local HTTPS receiver for back-channel logout. It refuses to run unless `OPENMFA_E2E_DIR` is set and ends in `.run`, and it never uses a real database.
- `vite preview` on port 4173: the built web app, forwarding `/api` to the API.

Use `PYTHON=python npm run test:e2e` if your Python is called `python` (default `python3`).

Every scenario runs four times: light and dark at 1280 px, and light and dark at 390 px (phone). Each run checks the theme, that a phone screen never scrolls sideways, and attaches full-page screenshots. Failures keep a trace; open it with `npx playwright show-trace`. In CI the HTML report is uploaded as an artifact when a run fails.

| Spec | Covers |
|---|---|
| `first-run.spec.ts` | Creating the first administrator (setup answers are simulated; the test lab covers the real ones) |
| `saml-encryption.spec.ts` | SAML encrypted assertions: admin form behaviour, certificate errors, metadata import, an encrypted sign-in and the fail-closed page |
| `oidc-backchannel.spec.ts` | Back-channel logout URI form and errors, audit of delivered and failed notices, disabling an app |
| `go-live.spec.ts` | Go-live check, adding or dismissing an unknown device, the nested groups option, the limit per RADIUS caller |
| `pilot.spec.ts` | VPN pilot page: steps, what to change, sign-ins with details, report download |
| `portal-apps.spec.ts` | Portal Connected apps: list, sign out of all apps, disconnect |
| `ldap-apps.spec.ts` | LDAP apps admin page: status card, create, validation, TLS warning, delete |

Test names carry the project and a timestamp so the four runs never collide in the shared database. Back-channel delivery is asynchronous, so those tests poll the audit log for up to 20 seconds. The harness limits delivery to one attempt and resolves `*.e2e.test` host names to 127.0.0.1 (the address checks still run for every other host).

## 3. Real FreeRADIUS test

```
sudo -E deploy/test/e2e_radius.sh
```

Needs Ubuntu with `freeradius`, `freeradius-rest` and `freeradius-utils`. Run it when you change `radius.py`, `authflow.py`, `otp.py` or `deploy/freeradius`. CI runs it in the `radius-e2e` job.

## 4. Test lab (everything together)

```
./deploy/lab/lab.sh up && ./deploy/lab/lab.sh check
```

The real containers with a directory, sample apps and an inbox, see [TEST_LAB.md](TEST_LAB.md). CI runs it in the `test-lab` job on an ARM machine, while the other jobs use Intel: FreeRADIUS writes binary and accented values differently on the two.

## Continuous integration

`.github/workflows/ci.yml` runs: backend lint and tests, web build, **browser tests**, the FreeRADIUS end-to-end test, the Docker image builds, ShellCheck, and the test lab, where it also restores a backup over the running installation.
