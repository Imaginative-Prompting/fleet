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
- **Optional Vault storage:** if you want the VAPID private key kept in macOS Keychain via Vault instead of a `0600` file, run:

```sh
fleet push setup
fleet push status
```

- **Contact address:** VAPID requires a contact URI (`sub`). By default Fleet derives one only from a repo-local `@users.noreply.github.com` git email (never your personal `~/.gitconfig` email), or falls back to a placeholder and notes in Settings if no real contact address is set yet.
- **Strict privacy:** push subscription endpoints, `p256dh` keys, `auth` secrets, and VAPID private keys stay in mode `0600` files under `~/.ip-fleet/` and are **never** returned on `/api/state`, API responses, or logs.
- **Revocation:** removing a device in **Settings** immediately removes its push subscription so it stops receiving alerts at once.

---

## Troubleshooting Phone Alerts

- **No switch / "Add to Home Screen" message:** you opened Fleet Deck in Safari rather than from its Home Screen icon, or iOS is below 16.4.
- **"Blocked" status:** open the iPhone's **Settings → Notifications → Fleet Deck** and allow notifications.
- **Stays "Not proven":** send a test alert, close Fleet Deck completely, wait ~60 seconds, and **tap** the notification banner when it appears (dismissing without tapping does not confirm delivery).
- **Check from your Mac:** run `fleet doctor` and inspect the `Web push` line, or `fleet push status`.
