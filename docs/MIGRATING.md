# Migrating from another MFA provider

Most hosted MFA services don't export the secrets behind their mobile-app credentials, so plan for users to enroll again. Hardware tokens can move over **if** you have the vendor seed file for them. This plan avoids a hard cut-over.

## 1. Stand up OpenMFA alongside your current system
* Deploy with Docker Compose behind HTTPS.
* **Directories**: add your Active Directory / LDAP (service account and base DN). Test with a known user, then **Sync now** to import users or let them be created at first sign-in.
* **Settings**: branding, help desk contact, Twilio for SMS/voice, SMTP for enrollment emails.
* **Hardware tokens**: import seed CSVs for tokens you own (`serial,secret,format,type,digits,period`).

## 2. Choose policies
| If your current setup… | OpenMFA policy |
|---|---|
| Checks the directory password, then a second factor | `first_factor = directory` |
| Checks only the one-time code (password checked elsewhere) | `first_factor = none` |
| Prompts for the code after the password | `radius_mode = challenge` or `both` |
| Expects password and code typed together | `radius_mode = append` or `both` |
| Sends a push automatically | `auto_push = on` |
| Lets un-enrolled users in during rollout | `no_credential_action = allow_until` + date |

## 3. Enroll users before cut-over
* Send enrollment links from the help desk console, or announce the portal URL.
* Watch **Enrolled** on the dashboard; use **Credential report** to follow up.

## 4. Move one RADIUS client at a time
* Add the device under **RADIUS clients**, point it at OpenMFA, set timeout ≥ 60 s.
* Start with a grace policy (`allow_until`) so un-enrolled users can still connect and see the "please enroll" message.
* After the grace date, switch the policy to `reject`.

## 5. Retire the old system
* Remove the old RADIUS servers from each device once everything is moved.
* Keep an OpenMFA audit export for your records.
