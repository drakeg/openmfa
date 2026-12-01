# Migrating from Symantec VIP

VIP credentials (VIP Access app IDs and their seeds) can't be exported from Symantec's cloud, so users enroll again. Hardware tokens can move over **if** you have the vendor seed file for them. The plan below avoids a hard cut-over.

## 1. Stand up OpenMFA alongside VIP
* Deploy with Docker Compose behind HTTPS.
* **Directories**: add your AD (same service account and base DN as VIP Enterprise Gateway's user store). Test with a known user. Run **Sync now** to import users, or let them be created at first sign-in.
* **Settings**: branding, help desk contact, Twilio (if you used VIP SMS/voice), SMTP for enrollment emails.
* **Hardware tokens**: import seed CSVs for tokens you own (`serial,secret,format,type,digits,period`).

## 2. Policies that match VIP
| VIP Enterprise Gateway setting | OpenMFA policy |
|---|---|
| Validation server with "LDAP + VIP" | `first_factor = directory` |
| "VIP only" (OTP-only) | `first_factor = none` |
| Access-Challenge enabled | `radius_mode = challenge` or `both` |
| Concatenated password+security code | `radius_mode = append` or `both` |
| Push enabled, "auto push" | `auto_push = on` |
| Users without credentials allowed (grace) | `no_credential_action = allow_until` + date |

## 3. Enroll users before cut-over
* Send enrollment links from the help desk console, or announce the portal URL.
* Watch the **Enrolled** percentage on the dashboard; use **Credential report** to chase stragglers.

## 4. Cut over one RADIUS client at a time
* Add the NAS under **RADIUS clients**, point it at OpenMFA (same shared secret or a new one), set timeout ≥ 60 s.
* Start with a grace policy (`allow_until`) so un-enrolled users can still connect and see the "please enroll" message.
* After the grace date, switch the policy to `reject`.

## 5. Decommission VIP
* Remove VIP Enterprise Gateway validation servers once all clients are moved.
* Keep the OpenMFA audit export for your records.
