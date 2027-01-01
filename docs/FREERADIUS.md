# FreeRADIUS integration

OpenMFA ships a FreeRADIUS 3.2 image (`deploy/freeradius`) that uses `rlm_rest` to ask the OpenMFA API for every decision.

## Files

* `mods-available/openmfa` — the `rest openmfa` module: POSTs the request as JSON to `/api/radius/authenticate` and `/api/radius/accounting`. Timeout 60 s so pushes can complete.
* `sites-available/openmfa` — virtual server. `authorize` sets `Auth-Type := openmfa` and adds `FreeRADIUS-Client-Shortname`, `FreeRADIUS-Client-IP-Address` and the API key (`Tmp-String-9`, because rlm_rest 3.2 can't send custom headers). A request without a `User-Password` gets a placeholder and the mark `Tmp-String-8`, because rlm_rest refuses it otherwise: it is an empty answer to a challenge, or a device that does not use PAP. `authenticate` maps the API decision to `handled` (challenge), `ok` or `reject`, and **fails closed**.
* `clients.conf` — a localhost client plus `$INCLUDE openmfa-clients.conf`, which the entrypoint fills from `GET /api/radius/clients.conf` every 30 s. FreeRADIUS 3 reads clients only at startup, so a change triggers a validated restart (about 1 s).

## Number matching over RADIUS

With **Number matching** on in the policy, typing `1` (or with auto-push) returns a second challenge such as *"Push sent. In the Authenticator tap 47, then press Enter here."* The user taps 47 on the phone, then presses Enter (an empty response, which the virtual server allows when a `State` is present). Your device must support multi-round challenges; most VPNs do.

## Reply attributes

Set **Groups → RADIUS reply attributes** (for example `Class = vpn-admins`, `Filter-Id = full-access`, `Tunnel-Private-Group-Id = 20`) to send them on Access-Accept for group members. Names must exist in the FreeRADIUS dictionary.

## Using your own FreeRADIUS server

1. `apt install freeradius freeradius-rest`
2. Copy the module and site into `/etc/freeradius/3.0/…-available/` and symlink them into `…-enabled/`. Disable `eap` and the `default`/`inner-tunnel` sites if you don't use them.
3. Set `OPENMFA_API_URL` and `OPENMFA_RADIUS_API_KEY` in the service environment (`systemctl edit freeradius`), or replace the `$ENV{…}` references with literal values.
4. Keep the API on localhost or a private network, or use `https://` (passwords travel in the JSON body).
   **Update the site file together with OpenMFA**: before Sprint 13 it refused an empty answer ("press Enter") without a password attribute.
5. Run `freeradius -XC` to validate, then restart.

For several RADIUS servers, create one API key per server under **Admin → API keys** (scope `radius`).

## NAS / VPN settings

| Setting | Value |
|---|---|
| Protocol | PAP |
| Ports | 1812 auth, 1813 accounting |
| Timeout | 30–60 s (must exceed the policy push timeout) |
| Retries | 1 |
| Calling-Station-Id | The user's address, if the device can send it. Wrong guesses are limited per caller (see OPERATIONS.md), and it is in the audit log |
| Challenge support | Required for challenge mode; otherwise use an `append` policy |

Examples:

* **Palo Alto GlobalProtect** — RADIUS server profile, timeout 60, retries 1, authentication protocol PAP. Challenge is supported.
* **Fortinet FortiGate** — `config user radius`, `set auth-type pap`, `set timeout 60` (global `remoteauthtimeout`).
* **Cisco ASA / AnyConnect** — AAA server group protocol RADIUS, timeout 60. Challenge is supported.
* **Citrix NetScaler** — RADIUS policy, timeout 60, password encoding PAP.
* **Wi-Fi WPA2-Enterprise (PEAP/MSCHAPv2)** — not supported by OTP challenge flows; use a captive portal or certificates.

## Testing

```bash
echo 'User-Name=alice,User-Password=Passw0rd' | radclient -x <host> auth <secret>
# -> Access-Challenge with State; then:
echo 'User-Name=alice,User-Password=123456,State=0x…' | radclient -x <host> auth <secret>
```

`deploy/test/e2e_radius.sh` runs the full suite against a real FreeRADIUS server (also in CI).
