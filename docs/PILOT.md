# First live pilot

One real VPN device, two or three people, real phones, about an hour. Everything here was tried in the [test lab](TEST_LAB.md) with a simulated VPN; the pilot shows whether **your** device does the same.

## Before you start

- A Linux server with OpenMFA. Docker Desktop (Mac, Windows) hides the device's address, so it does not work for this. To use the lab instead of an installation: `./deploy/lab/lab.sh up --lan`, port **11812** instead of 1812, and `LAB_PUBLIC_URL` for the phones.
- An HTTPS address the phones trust. Push does not work without it.
- A way into the VPN device that does **not** go through OpenMFA: its console, or a local administrator account.
- A **second** sign-in profile or group on the device for the pilot. Leave the one your users have as it is.
- `docker compose exec openmfa python -m app.cli check` shows nothing to fix, and `deploy/backup.sh` has run.

## Set up

1. **Admin → RADIUS clients → Add**: the device's address and a generated secret.
2. On the device: RADIUS server = the OpenMFA server, port 1812, accounting 1813, **PAP**, timeout **60 seconds**, 1 retry. If it can choose what to send, turn on **Calling-Station-Id** with the user's address.
3. **No answer at all?** Look at **Unknown devices** on the RADIUS clients page.
4. Enroll the pilot users in the portal: an authenticator app and push, on a real phone.

## Try it

With the real VPN client, for each kind of phone and computer you have:

| # | Do this | It must |
|---|---|---|
| 1 | Right password, code from the app | connect |
| 2 | Right password, answer `1`, approve on the phone with its screen locked before | notify the phone, then connect |
| 3 | Answer `1`, deny on the phone | refuse |
| 4 | Answer `1`, do nothing | refuse after the push timeout, not before, and the device must not give up earlier |
| 5 | Wrong password | refuse |
| 6 | Right password, wrong code | ask again or refuse |
| 7 | The code from step 1 again within 30 seconds | refuse |
| 8 | Disconnect | end the session; with accounting, it is in the audit log |
| 9 | `docker compose stop openmfa`, then sign in | **refuse everybody**. Then `docker compose start openmfa`. (In the lab: `docker compose -p openmfa-lab stop openmfa`, and `start`) |

Then look at what arrived:

```bash
docker compose exec openmfa python -m app.cli pilot
```

It lists for each device which of these steps the audit log has seen in the last 30 days, and whether the device sends the caller's address. In the lab: `./deploy/lab/lab.sh pilot`.

## The device never asks for a code

Some devices cannot show a challenge. Give that RADIUS client a policy with **Appended code only**: users type the password followed directly by the code. For push, turn on **auto-push** in the policy.

## Write down

- Device model and firmware, VPN client and version
- Steps that did not do what the table says, with the time, so the audit log and `docker compose logs freeradius` can be matched
- What the user saw in the prompt: some clients cut it off
- The output of `pilot` and `check`. Neither contains secrets, but both contain names and addresses

## Going back

Point the device's pilot profile at its old sign-in method, or delete the profile. Nothing else changed. When all steps pass, move one department at a time to the new profile.
