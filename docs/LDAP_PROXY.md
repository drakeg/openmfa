# LDAP proxy

Some apps (older web apps, network gear, Linux PAM modules, mail and wiki servers) can only sign users in with an LDAP simple bind. They cannot do RADIUS, OpenID Connect or SAML. The OpenMFA LDAP proxy lets those apps use OpenMFA as if it were their LDAP server:

1. The app sends a bind with the user's name and password.
2. OpenMFA checks the password with your real Active Directory or LDAP server (the **upstream**).
3. OpenMFA checks the second factor: a code appended to the password, or a push approval.
4. Only if both pass does the app get "success".

It is a validation server, not a directory replacement. It is read-only and answers only what an app needs to sign a user in.

## How it works

The proxy is a separate process (`python -m app.ldap_proxy`) in the same image as OpenMFA. It uses the same database, policies, lockout, audit log and push flow as the portal and RADIUS, so one set of rules protects every way in. It is not part of the web process, so a busy LDAP client cannot slow the portal down.

```
app ──LDAP/LDAPS──▶ ldap-proxy ──▶ OpenMFA policy, lockout, audit, push
                         └──────▶ your AD / LDAP (upstream, bound with the user's own password)
```

Supported: Bind (simple), Unbind, Search, Abandon, StartTLS and the WhoAmI extended operation. Everything that writes (add, modify, delete, rename, compare) is refused with `unwillingToPerform`. SASL binds are refused with `authMethodNotSupported`. Anonymous binds are refused.

## Turn it on (Docker Compose)

```
docker compose --profile ldap up -d
```

This starts the `ldap-proxy` service next to `openmfa`. It needs a TLS certificate, see below. Then open **Admin console → LDAP apps** and add each app. The page shows whether the proxy is online and which ports it listens on. If it is not running it says so.

## TLS certificate

Passwords and codes cross the network in a bind, so the proxy wants TLS. Create a certificate and key for the name your apps will use, and put them in `deploy/ldap-proxy/tls/` (not committed to git; it is in `.gitignore` and `.dockerignore`):

```
mkdir -p deploy/ldap-proxy/tls
openssl req -x509 -newkey rsa:3072 -nodes -days 365 \
  -keyout deploy/ldap-proxy/tls/tls.key -out deploy/ldap-proxy/tls/tls.crt \
  -subj "/CN=ldap.example.com" -addext "subjectAltName=DNS:ldap.example.com"
chmod 600 deploy/ldap-proxy/tls/tls.key
```

For production use a certificate from your own certificate authority and make the apps trust that CA. Use another directory with `OPENMFA_LDAP_TLS_DIR`. The files are mounted read-only into the container as `/tls/tls.crt` and `/tls/tls.key`. The key must match the certificate; the proxy refuses to start if it does not, if only one of the two is set, or if LDAPS is on and there is no certificate. Restart the proxy after renewing the certificate. The status card shows when it expires.

With a certificate, the proxy offers **LDAPS** on the LDAPS port and **StartTLS** on the plain LDAP port. Without one (set `OPENMFA_LDAPS_PORT=0`), neither is offered, and apps that require TLS (the default) can never sign in. That is deliberate: it fails closed.

## Ports and firewall

| Setting | Default in the container | Published on the host |
|---|---|---|
| `OPENMFA_LDAP_PORT` | 1389 (plain LDAP, StartTLS) | `OPENMFA_LDAP_HOST_PORT`, default 389 |
| `OPENMFA_LDAPS_PORT` | 1636 (LDAPS), `0` turns it off | `OPENMFA_LDAPS_HOST_PORT`, default 636 |

Allow only your app servers to reach these ports. The proxy also refuses clients that do not match a registered app (below), but a firewall is the first line of defence. Other settings (all `OPENMFA_`): `LDAP_LISTEN`, `LDAP_MAX_CONNECTIONS` (200), `LDAP_MAX_CONNECTIONS_PER_IP` (20), `LDAP_IDLE_TIMEOUT` (120 seconds to send the next complete request, so sending it slowly does not extend it), `LDAP_WRITE_TIMEOUT` (60 seconds that one response may spend waiting for a client that reads slowly), `LDAP_MAX_MESSAGE_BYTES` (262144), `LDAP_MAX_FAILURES_PER_IP` (20).

## Which app is calling: source address matching

The proxy identifies an app by the **IP address it connects from**, matched against the app's **Allowed client networks**. The most specific network wins; a tie goes to the app created first. A connection from an address that matches no enabled app is told "unwilling to perform" and closed, and a `ldap_connection_refused` audit row is written (at most one per address per minute, so a scan cannot flood the log).

Docker NAT note: with Docker's default port publishing, the proxy may see the Docker bridge address instead of the app's real address, and every app then looks alike. Run the proxy where it sees the real client address (for example with `network_mode: host`, or published on a routed interface), and check with the audit log, which records the address the proxy saw. If a reverse proxy or load balancer sits in front, it must be transparent (it does not speak PROXY protocol; the connecting address is what is matched).

## App settings, field by field

| Field | Meaning |
|---|---|
| Name | Shown in the audit log as the client. Unique. |
| Description | Optional note. |
| Allowed client networks | One IP address or CIDR range per line, up to 50. |
| Directory | The Active Directory or LDAP directory to check passwords against. A RADIUS directory cannot be used. |
| Policy | Which policy applies (allowed methods, lockout, grace, push timeout). Blank uses the user's own, their group's, or the default. |
| Second factor | **Code appended to password, or push** (recommended), **Code appended to password only**, or **Push only**. |
| Who can sign in | Limit to groups. None checked means every user. |
| Service accounts | DNs or user principal names that skip the second factor, for directory lookups. |
| Require TLS | Refuse binds on plain connections until StartTLS. On by default. Turning it off shows a warning. |
| Allow service accounts to search | Service accounts may run searches. |
| Allow signed-in users to search | Users who passed MFA may search too. Off by default. |
| Search base DN | Searches must stay inside this subtree. Blank uses the directory's base DN. |
| Max search results | 1 to 10000. The proxy returns at most this many entries and then `sizeLimitExceeded`. |
| Enabled | A disabled app is refused. Connections that are already open are closed on their next request. |

The list shows badges: **disabled**, **TLS not required**, and **upstream not encrypted** (the directory URL is `ldap://` without StartTLS, so the proxy talks to it in clear text; use `ldaps://` or StartTLS on the directory).

## How users sign in

The app's LDAP timeout must be at least the policy's **push timeout plus 5 seconds**, or the app gives up before the push is answered.

- **Password and code:** the user types their password followed by the current 6-digit code, for example `Sunrise!42` plus `123456` gives `Sunrise!42123456`. Authenticator apps, hardware tokens and temporary codes work this way. Backup codes work when the policy allows them.
- **Push:** the user types their password alone. The proxy sends a push request and waits for approval. This needs a push device, a policy that allows push, and no number matching.
- **Not usable over LDAP:** SMS and voice codes (the user would need a second prompt) and number-matching push. These fail closed rather than falling back to a weaker check.

Emergency mode does not apply to the LDAP proxy: it never lets anyone in without the second factor.

If the user has no sign-in method, the policy decides, just as for RADIUS: reject, or allow during a grace period (audited with method `grace`). Grace never applies to a user who has enrolled a method that LDAP cannot use, such as a text message, a passkey or push with number matching: that sign-in is refused.

## Service accounts

Many apps first bind as a read-only account to look up the user, then bind as the user. List that account under **Service accounts** (as a DN or a user principal name). Its bind is checked against the directory and skips the second factor. Use it only for lookups: it is audited with method `service_account`, and it can search only if **Allow service accounts to search** is on. Never list a human's account here.

## Search rules

- Searches are allowed only after a successful bind, and only for a service account, or for a user when **Allow signed-in users to search** is on.
- The base must be inside the app's search base (a whole-name comparison, so `dc=example,dc=com-evil` is not inside `dc=example,dc=com`). Otherwise the answer is `noSuchObject`.
- The proxy forwards the filter and the requested attributes, bound to the directory as the account that signed in.
- It never returns password and secret attributes, whether they are named or given as an OID: `userPassword`, `authPassword`, `pwdHistory`, `unicodePwd`, `dBCSPwd`, `ntPwdHistory`, `lmPwdHistory`, `supplementalCredentials`, `msDS-ManagedPassword`, `sambaNTPassword`, `sambaLMPassword`, `sambaPasswordHistory`, and the LAPS attributes (`ms-Mcs-AdmPwd`, `msLAPS-Password`, `msLAPS-EncryptedPassword`, `msLAPS-EncryptedDSRMPassword` and their histories).
- A filter that tests one of those attributes is refused with `insufficientAccessRights` and audited, because the matches would reveal the value. So is an extensible match that names no attribute.
- The list covers standard attributes only. If your directory keeps secrets in attributes of its own, deny the service account read access to them in the directory.
- It returns at most **Max search results** entries, and drops referrals (search result references are never followed or returned).
- Paged results controls are supported. Other controls are ignored unless they are marked critical, in which case the search fails with `unavailableCriticalExtension`.
- The root DSE (an empty base, base scope) can be read before binding. It advertises LDAP version 3 and StartTLS where available.

## Lockout and rate limits

- Wrong passwords and wrong codes count toward the user's lockout, exactly as in the portal and RADIUS. After the policy's threshold the account is locked (audited as `user_locked`). A locked user cannot sign in, and the proxy does not contact the directory for them.
- A connection that fails 5 binds is closed. Binds refused because TLS is required count here too.
- An address with 20 failed LDAP binds in 10 minutes is refused with `unwillingToPerform` before any directory call. Directory outages and binds refused because TLS is required do not count. An app server is one address for all of its users, so raise `OPENMFA_LDAP_MAX_FAILURES_PER_IP` for a busy app; per-user lockout still applies.
- Parallel sign-ins cannot get around these limits. When the attempts being checked at that moment could reach a limit, the next one waits up to 5 seconds and is then answered `busy`. Waiting for a push approval does not count. This is tracked inside one proxy process: with several proxies on the same database, each can let through its own parallel attempts before the shared count catches up.
- A user who is locked or disabled while a push is waiting is refused, even if the push is approved.
- Per-address and total connection limits answer with a notice of disconnection.

## Audit events

| Action | When |
|---|---|
| `ldap_bind` | Every user and service-account bind, success or failure. The actor type is `ldap`, the client is the app name, the source is the client address, and the detail says why a bind failed (for example "invalid password", "invalid code", "locked", "not in an allowed group"). |
| `ldap_search` | A search the proxy refused (outside the base, not allowed). |
| `ldap_connection_refused` | A connection from an address that matches no enabled app. |
| `ldap-apps_created`, `ldap-apps_updated`, `ldap-apps_deleted` | Changes made in the admin console, with the staff member as the actor. |

Failed binds always answer with the same generic `invalidCredentials` message, so an app cannot tell a wrong password from an unknown user or a locked account. The reason is only in the audit log.

## Fail closed

Success is returned only on the one path that has proven both the password and the second factor. Everything else, including an upstream that is down, a database error, an unexpected exception, a malformed message or a disabled app, ends in a failure or a closed connection, never a success. An unreachable directory answers `unavailable` and does not count as a failed attempt against the user. A disabled app, or one deleted while connected, is refused on the next request.

## Troubleshooting

Check the status card on **Admin console → LDAP apps**, then try from the app's host:

```
# Plain connection with StartTLS: password followed by the code
ldapwhoami -H ldap://ldap.example.com:389 -ZZ -x -D "alice@example.com" -w 'Sunrise!42123456'

# LDAPS (add LDAPTLS_CACERT=/path/to/ca.crt if the certificate is from a private CA)
ldapwhoami -H ldaps://ldap.example.com:636 -x -D "alice@example.com" -w 'Sunrise!42123456'

# A service account lookup
ldapsearch -H ldaps://ldap.example.com:636 -x -D "svc-lookup@example.com" -w 'service-password' \
  -b "dc=example,dc=com" "(sAMAccountName=alice)" cn mail
```

Common causes when a bind fails:
- `Confidentiality required (13)`: the app requires TLS and the connection is plain. Use LDAPS or StartTLS.
- `Unwilling to perform (53)` straight away: the address matches no enabled app (see `ldap_connection_refused` in the audit log), or the address has too many recent failures.
- `Invalid credentials (49)`: look at the `ldap_bind` row in the audit log for the real reason.
- `Unavailable (52)`: the directory could not be reached, or the app is disabled. Use the directory's **Test** button.
- A push bind times out in the app: raise the app's LDAP timeout to the push timeout plus 5 seconds.
