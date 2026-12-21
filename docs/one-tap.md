# One Tap (Browser Checkpoints from Your Phone)

When an autonomous session hits a captcha, 2FA prompt, or sign-in box in its separate shared browser on your Mac, **One Tap** lets you resolve that single tab from your iPhone — without screen-sharing your Mac or handing the browser over to remote desktop software.

---

## How It Works

1. The One Tap relay runs as its own isolated LaunchAgent (`com.imaginativeprompting.fleet-one-tap`) listening strictly on **`127.0.0.1:7401`**. It has no session-spawning routes, no shell access, and no browser lifecycle controls.
2. When an agent hits a human checkpoint in the Agent Browser, it requests a tap:

```sh
fleet browser tap-request <pageId|unique-URL-substring> "Short reason"
```

*(Keep page text and sensitive data out of the reason — it is written to the browser audit log.)*

3. Fleet sends an immediate **phone alert** (if [Web Push](push-alerts.md) is enabled) plus a reminder 60 seconds before expiry, and surfaces the checkpoint in Fleet Deck's **One Tap** tab.
4. Open the **One Tap** tab on your iPhone and unlock the checkpoint with **Face ID**:
   - **Zoom & pan:** switch between **Fit**, **2×**, and **3×** and drag to pan around the viewport.
   - **Tap:** tap the live image to forward a mouse click to that exact point on the tab.
   - **Type:** tap an editable input box in the page, then use the **Type here** field to send short text (**up to 200 characters**) or press **Backspace**, **Enter**, or **Tab**.
   - **Finish:** tap **Done** to close access immediately. Every request also auto-expires after **3 minutes (180 seconds)**.

---

## Containment & Security Invariants

One Tap is built so a compromised agent or local page can never hijack your Mac or exfiltrate what you type:

- **Fail-closed without Face ID:** while zero passkeys are registered, One Tap refuses to open (`403 passkey_setup_required`). Once passkeys exist, `open`, `frame`, `input`, and `type` all require a browser `Origin` and a fresh WebAuthn passkey assertion on **both loopback and remote**.
- **Kernel-verified relay:** `fleetd.server` proxies One Tap into Fleet Deck only after verifying the `:7401` listener PID via macOS XNU `proc_pidinfo`, and `tap_server` only accepts relay calls from the verified `fleetd.server` process.
- **Same-page & editable-focus checks:** before inserting text (`Input.insertText`) or dispatching `Backspace`/`Enter`/`Tab`, One Tap verifies over CDP that the tab is still on the exact same `loaderId` (`409` refresh if the page navigated) and that an editable element actually has focus (`Accessibility.getFullAXTree`).
- **Zero-text / zero-hash logging:** typed text goes straight to the page once and is **never** stored on disk, echoed back in API responses, hashed, or written to any log.
- **In-memory frames only:** JPEG previews stay strictly in memory and are discarded on **Done**, expiry, error, or shutdown.
- **No window-focus stealing:** One Tap **never** calls `Target.activateTarget`, `Page.bringToFront`, or `Emulation.setFocusEmulationEnabled(false)`, and exposes no scroll or drag commands.

---

## Setup & Verification

`./install.sh` installs and starts `com.imaginativeprompting.fleet-one-tap` automatically. To install or inspect it manually:

```sh
python3 tools/launchd/install-one-tap.py
python3 tools/launchd/install-one-tap.py --install
launchctl print "gui/$(id -u)/com.imaginativeprompting.fleet-one-tap"
```

See [`docs/security.md`](security.md#8-one-tap-containment-fleetdbrowser_tappy-fleetdtap_serverpy-fleetdserverpy) for full threat-model details.
