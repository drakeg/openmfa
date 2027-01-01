# Test lab

A complete OpenMFA setup on one computer, with everything around it that a real one needs. Use it to see that sign-ins work the way you expect before you connect your own VPN or directory.

You need Docker with Compose 2.24 or newer. The lab has its own containers and data (project `openmfa-lab`), so it does not touch another OpenMFA on the same machine.

```
./deploy/lab/lab.sh up       # first run builds the images and takes a few minutes
./deploy/lab/lab.sh check    # real sign-ins against every part, PASS or FAIL for each
```

Then open **http://localhost:18081**. That page links to everything below.

| Part | What it is | Address |
|---|---|---|
| Lab home | Links, demo users, sample apps | http://localhost:18081 |
| OpenMFA | Portal, `/admin`, `/helpdesk`, `/authenticator` | http://localhost:18080 |
| Inbox | Every email, text message, voice call and alert OpenMFA sends (Mailpit) | http://localhost:18082 |
| Directory | Samba as an Active Directory-compatible domain controller, `lab.openmfa.test` | inside the lab |
| FreeRADIUS | The same image as a real installation | UDP 11812, 11813 |
| LDAP proxy | The same as a real installation, with a throwaway certificate | 10389 (StartTLS), 10636 (LDAPS) |

Demo users, all with the password `Lab-Pass-2026!`:

| User | For testing |
|---|---|
| `alice` | Member of the directory group VPN Admins: the VPN gets `Class` and `Filter-Id` for her |
| `bob` | A regular user |
| `carol` | Disabled in the directory: must be refused everywhere |
| `chk-nested` | In VPN Admins only through two other groups, to try nested groups |
| `dave` | Give him no sign-in method: the VPN must refuse him |

**The lab is not for real use.** The passwords are published here. It listens on this computer only, unless you start it with `--lan`.

## Try it by hand

About 15 minutes. Tick them off:

1. **First run.** Open `/admin`. With no administrator yet, it asks you to create one, then to scan a code with an authenticator app. Reload: it now asks you to sign in.
2. **Enroll a phone.** Open the portal in a private window, sign in as `alice`, and add an authenticator app by scanning the QR code with your phone. This works without HTTPS.
3. **VPN.** On the lab home page open **VPN**, sign in as `alice`, and enter the code from your phone. You should see *Connected* with `Class: vpn-admins`.
4. **The same code again** must be refused. So must a wrong password, and `carol` and `dave`.
5. **Web apps.** Try **OIDC** and **SAML**. Both send you to OpenMFA and back, and show what the app received.
6. **Intranet (LDAP).** Type the password followed directly by the code.
7. **Text message.** In the portal add a phone number for `bob`. The code arrives in the inbox. At the VPN, answer `2` to get a code by text.
8. **Push.** In the portal choose the push option. On a computer, copy the pairing link into another browser window, which then acts as the phone. At the VPN, answer `1` and approve it there. For a real phone, see below.
9. **Lockout.** Enter five wrong passwords for `bob`. The right one is now refused, and an alert is in the inbox. Unlock him in `/helpdesk`.
10. **Lost phone.** In `/helpdesk` give `alice` a temporary code and sign in with it.
11. **Audit log.** In `/admin`, everything you just did is listed.

## What `check` covers

Directory sign-in, sync and group mapping, also through nested groups and the primary group; RADIUS with a challenge, with password and code together, attributes, accounting, code reuse, users who are disabled or have no method; push approve and deny; a text message from sending to sign-in; the LDAP proxy with and without TLS and code; OIDC and SAML including forged and repeated answers; lockout and its alert; the limit per VPN caller; the audit log; an unknown device showing up in the admin console; a backup that can be restored; and that the VPN refuses everybody while OpenMFA is down (it stops OpenMFA for a few seconds).

It uses its own users (`chk-…`) and resets them each time, so your own test accounts stay as they are. Wait 10 minutes if you run it many times in a row: the LDAP proxy stops answering an address after 20 failed sign-ins, and each run makes one or two on purpose.

It does **not** cover passkeys (test them by hand, on `http://localhost` they work without HTTPS), a real text-message provider, Microsoft's own Active Directory, or your VPN product.

## Push on a real phone

Phones only allow the Authenticator page over HTTPS with a certificate they trust. Put any HTTPS address you control in front of port 18080 (a reverse proxy, or a private tunnel such as Tailscale Serve), then:

1. Set `LAB_PUBLIC_URL=https://…` in `deploy/lab/.env`
2. Run `./deploy/lab/lab.sh up` again
3. Pair the phone from the portal at that address

Do not put the lab on a public address: anybody could sign in with the demo passwords.

## Your own VPN or firewall

`./deploy/lab/lab.sh up --lan` lets other devices on your network reach the lab (`up --local` turns that off again).

1. In `/admin` → **RADIUS clients**, add your device's address and a new shared secret
2. On the device, set the RADIUS server to this computer, port **11812** (accounting 11813), protocol **PAP**, timeout **60 seconds**
3. Sign in as `alice`, and look at the audit log if it is refused

If the device gets no answer at all, look at **Unknown devices** at the top of that page: it shows the address FreeRADIUS saw, with a button to add it. **Docker Desktop (Mac, Windows) replaces the device's address with another one**, so the client you registered does not match. Use a Linux machine for this test. For a quick try on a Mac you can add that address, but it can change.

## Your own Active Directory

Add it in `/admin` → **Directories** next to the lab's, with a read-only service account, and press **Test**. Give the lab's directory a lower priority or disable it if usernames overlap. Start with a test user: failed sign-ins count toward the directory's own lockout.

## Commands

| Command | What it does |
|---|---|
| `lab.sh up` | Build and start. Run it again after changing the code or `deploy/lab/.env` |
| `lab.sh check` | Automatic check |
| `lab.sh backup`, `lab.sh restore FILE` | The backup and restore commands of a real installation, on the lab |
| `lab.sh pilot` | How the [pilot](PILOT.md) goes for each VPN: steps, what to change on it, failed sign-ins |
| `lab.sh status`, `lab.sh logs [name]` | Containers and logs |
| `lab.sh down` | Stop, keep the data |
| `lab.sh reset` | Stop and delete the data, for a new first run |

Ports and addresses are in `deploy/lab/.env`, which `up` creates with random secrets.

## First live pilot

[PILOT.md](PILOT.md) is the step-by-step version of this with a real VPN device and real phones.

## Before you go live

The lab shows that OpenMFA works. For your own installation open **Admin → Go-live check** and work through it. (In the lab it finds fault with HTTPS, on purpose.) Then try what it cannot see: a sign-in through the real VPN by a pilot group, and what the VPN does when OpenMFA is stopped (it must refuse).
