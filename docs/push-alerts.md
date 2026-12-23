# Phone Alerts (W3C Web Push)

Fleet can send native notifications straight to your iPhone **even when Fleet Deck is closed**, using pure-stdlib W3C Web Push (RFC 8030, RFC 8291 `aes128gcm`, RFC 8292 VAPID ES256) with zero third-party dependencies and zero Fleet cloud servers.

---

## What Triggers a Phone Alert

- **One Tap checkpoints:** an immediate alert when a browser tab needs your tap or typing, plus a reminder 60 seconds before the 3-minute request expires.
- **Claude login expiry & automatic session moves:** alerts when a Claude OAuth login is nearing expiry or when Fleet automatically moves sessions off an ending/signed-out account.

Tapping the alert opens Fleet Deck straight to the right place.

---

## Turn On Alerts on Your iPhone

Apple only delivers Web Push notifications on iPhone/iPad (**iOS 16.4+**) when the site is opened as a **Home Screen app** over HTTPS:

1. Open Fleet Deck in Safari over your private Tailscale HTTPS URL (`https://<your-mac>.<your-tailnet>.ts.net`).
2. Tap **Share → Add to Home Screen** (if you haven't already).
3. Launch Fleet Deck **from its Home Screen icon** (not inside Safari).
4. Open **Settings → Alerts on this phone** and turn alerts on.
5. Press **Send me a test alert**, close Fleet Deck, and tap the alert when it arrives a minute later.

Fleet intentionally marks delivery **Not proven** until you actually open a test alert on that device, then updates it to **Proven** with the timestamp. On your Mac's Settings view you can also see which enrolled phones have proven delivery.

---

## VAPID Keys & Privacy

- **Zero Mac setup required:** on daemon startup, `fleetd` automatically creates a local P-256 VAPID keypair (`~/.ip-fleet/webpush-vapid-private.json`, mode `0600`) and public metadata (`~/.ip-fleet/webpush-public.json`).
- **Optional Vault storage:** with Vault installed, you can keep the private key in Vault instead of in a file. See [Store the key in Vault](#store-the-key-in-vault-optional).
- **Contact address:** VAPID requires a contact URI (`sub`). By default Fleet derives one only from a repo-local `@users.noreply.github.com` git email (never your personal `~/.gitconfig` email), or falls back to a placeholder and notes in Settings if no real contact address is set yet.
- **Strict privacy:** push subscription endpoints, `p256dh` keys, `auth` secrets, and VAPID private keys stay in mode `0600` files under `~/.ip-fleet/` (the private key in Vault instead, if you move it there) and are **never** returned on `/api/state`, API responses, or logs.
- **Revocation:** removing a device in **Settings** immediately removes its push subscription so it stops receiving alerts at once.

---

## Store the Key in Vault (Optional)

Fleet signs every alert with a private key. By default that key is a file only your Mac user can read. With Vault installed, you can move it into Vault. Fleet keeps the same key, so your phones don't have to do anything.

**Before you start**

- Vault is installed and set up: `vault status --json` prints `"ok" : true`.
- Fleet is up to date and has been restarted since. Your sessions keep running through the restart. In your Fleet folder:

  ```sh
  git pull
  launchctl kickstart -k "gui/$(id -u)/com.imaginativeprompting.fleetd"
  ```

- Your Fleet folder isn't inside `~/Documents`, `~/Desktop` or `~/Downloads`. macOS can keep background jobs from reading those, and we haven't tested setup from there.

**Set it up**

1. In Terminal on your Mac, run this yourself. Fleet refuses it from an agent:

   ```sh
   fleet push setup
   ```

2. Approve it in Vault. The command waits up to 5 minutes for you, then finishes by itself. Vault usually asks once, or twice if a different key is already stored there. If the command says *not approved within 5 minutes*, run it again. Until it's done, alerts keep working with the local key.
3. It's done when you see these two lines:

   ```text
   VAPID private key stored in Vault (fleet/VAPID_PRIVATE_KEY; existing key pair kept).
   LaunchAgent installed and verified (…/com.imaginativeprompting.fleet-vapid-signer.plist).
   ```

   Fleet deletes the local key only after the new job has signed once and the signature checked out.
4. In Fleet Deck on your phone, send a test alert and tap it when it arrives.

**If setup fails,** it names the step that failed and puts everything back, so alerts work as before. It also tells you if something stayed in Vault. Fix the cause and run it again.

**If alerts stop later,** run `fleet doctor`. Vault lets the signing job run only as you approved it. After a Python update, or a Fleet update that changes the job, it refuses until you approve again, and alerts stop within 12 hours. The `Web push` line then says *Vault refused signer*. Run this and approve it:

```sh
vault service add fleet-webpush --label com.imaginativeprompting.fleet-vapid-signer
```

Then send a test alert. If it doesn't arrive, send another one a minute later.

### Go Back to the Local File

1. On your Mac:

   ```sh
   fleet push setup --local
   ```

   Vault never gives a key back, so Fleet makes a new one. Vault also asks whether to remove Fleet's signing job. If you decline, going back still works.
2. On each phone, open **Settings → Alerts on this phone** and turn alerts **off, then on again**, even if they show as on.
3. Send a test alert and tap it when it arrives.
4. *(Optional)* Delete the old key from Vault and approve it there. Nothing uses it any more:

   ```sh
   vault rm fleet/VAPID_PRIVATE_KEY
   ```

---

## If You Ran an Earlier Version of `fleet push setup`

In the first public version, this command stopped phone alerts. It put a new key in Vault and deleted the local one, but never installed the job that signs with it, and still reported success.

**How to tell:** test alerts don't arrive. To be sure, run this on the Mac:

```sh
grep -o '"key_storage": "[a-z_]*"' ~/.ip-fleet/webpush-public.json
ls ~/Library/LaunchAgents/com.imaginativeprompting.fleet-vapid-signer.plist
```

You're affected if the first line prints `"vault"` and the second says *No such file or directory*. If the first prints `"state_file"`, you aren't.

**How to fix it:** sessions, paired devices and Face ID stay as they are.

1. Update Fleet and restart it, as under [Before you start](#store-the-key-in-vault-optional).
2. Choose where the key should live:
   - **In Vault:** run `fleet push setup` again. It finishes the job with the key that's already there.
   - **In the local file:** run `fleet push setup --local`.
3. On each phone, open **Settings → Alerts on this phone** and turn alerts **off, then on again**, even if they show as on. The earlier version had replaced the key your phones knew.
4. Send a test alert and tap it when it arrives.

---

## Troubleshooting Phone Alerts

- **No switch / "Add to Home Screen" message:** you opened Fleet Deck in Safari rather than from its Home Screen icon, or iOS is below 16.4.
- **"Blocked" status:** open the iPhone's **Settings → Notifications → Fleet Deck** and allow notifications.
- **Stays "Not proven":** send a test alert, close Fleet Deck completely, wait ~60 seconds, and **tap** the notification banner when it appears (dismissing without tapping does not confirm delivery).
- **Alerts stopped after `fleet push setup`:** see [If you ran an earlier version](#if-you-ran-an-earlier-version-of-fleet-push-setup).
- **Check from your Mac:** run `fleet doctor` and inspect the `Web push` line, or `fleet push status`.
