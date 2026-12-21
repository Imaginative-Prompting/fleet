# Vault's socket protocol

For programs that talk to Vault directly. Most should run `vault … --json` instead: it is the reference client, and it
checks, before sending anything, that the process on the socket is the signed Vault.app it came with.

**Socket:** `~/Library/Application Support/Vault/vault.sock` (0600, in a 0700 folder; same macOS user only). One request per
connection, newline-delimited JSON.

```
→ {"op": "<name>", "args": {…}}
← {"ok": bool, "error"?: str, "message"?: str, "data"?: any, "pending"?: "<approval id>"}
```

`pending` means the request is queued for the owner. The plain CLI then exits 3; with `--json` it exits 0.

`run` and `http` answer with frames: `{"t":"out"|"err","b64":…}`, `{"t":"status","status":N,"headers":{…}}` (http), and last
`{"t":"end","resp":{…}}`. The client may send `{"t":"in","b64":…}`, `{"t":"eof"}` and `{"t":"signal","sig":N}` (run).

No op returns a value. Copy, view, the recovery code and restore exist only in the Vault menu, behind Touch ID.

## Who is calling

Vault asks the kernel for the caller's process id and walks up its parents. Nothing in the request matters.

A caller is the **session** `X` when both hold:

1. its nearest ancestor that looks like a session host was started as `python -m fleetd.pty_host --name X` (an optional
   `--role` is shown, never trusted);
2. `~/.ip-fleet/sessions/X.json` has a `host_pid` equal to that ancestor's process id (and, if it has a `name`, the name `X`).

Vault pins the host it first saw for a name by process id and start time. A second live host under the same name gets both refused, and
the owner is alerted. A session host other than Fleet's can use the same contract.

A caller is a **background job** when launchd says that process is an approved LaunchAgent, its arguments are exactly the
approved ones and none of the pinned files changed. Everything else is **outside**.

## Ops

| op | args | who |
|---|---|---|
| ping, status, whoami, ls, show, providers, policy, approvals, audit, due, capture, dest-ls, service-ls, passkey-ls, release-ls, rotation-report, digest, alerts | project?, name?, n?, verify?, days?, hours?, all? | everyone (names and facts only) |
| add | name?, project?, provider?, source=clipboard\|stdin, value? (stdin), encoding?, kind?, purpose?, agentUse?, replace?, expiresDays?, rotateEveryDays?, notes? | anyone for a new name; replacing needs the project's director or the owner |
| set | name, purpose?, notes?, rotateEveryDays?, expiresDays?, noPush? / agentUse?, allowedHosts?, httpAuth? | director / the owner for the last three and for lifting noPush |
| mv | from, to | director of both projects, or the owner |
| rm | name | the owner |
| dest-add / dest-rm / dest-check | id, kind, project, params{}, auth? | director of the project |
| push | names[] or project, to, as{name: remote} | rights on the key and the destination; a new place waits for the owner |
| repush | from, to | the same |
| run (frames) | keys[{name, env?, file?}], argv[], cwd, env{}, stdin? | the right to use the key |
| http (frames) | name, method, url (https), headers{}, bodyB64?, timeout? | the right to use the key, and a host the key allows |
| mint | provider, project?, name?, api?, account?, permissions[]?, ttlDays?, limitUSD?, minter? | director (opens the page and waits for the copy); `api` minting: the owner |
| rotate | name, api?, provider? | director |
| disarm | none | anyone |
| expect / expect-ls / expect-cancel | name, kind?, minutes? / none / name | director |
| grant / revoke | session, scope, actions[], hours?, standing? / id | director for its project (up to 7 days), an all-keys session, the owner |
| directors, directors-map, all-keys | project, sessions[] / map{} / sessions[] | the owner |
| service-add / service-rm | name, label / name | the owner |
| approval-challenge | id, action=approve\|deny | anyone (the challenge is useless without the passkey) |
| approve / deny | id, via?, proof? | the owner; a delegate while agent mode is on; the asker may withdraw its own |
| undo-replace | name, to | the owner |
| policy-set / policy-apply / passkey-trust / passkey-rm | … | the owner; trusting a passkey only at the Mac |
| agent-mode-on / agent-mode-off | delegates{session: [project…]}?, cap? / none | the owner / anyone |
| freeze / unfreeze | reason? / none | anyone / the owner |
| release-request / release-check / release-rm | path / path / cdhash | anyone may ask, the owner approves / anyone / the owner |
| sweep | roots[]? | any session (paths and fingerprints only) |
| import / delete-copies | items[] | the owner |

`agent-mode-on` without `delegates` uses the ones from last time. It and `unfreeze` always queue, whoever asks, and return the same
id while that request is waiting. If agent mode is on already, it answers `ok` with no `pending`.

## Approvals

`approvals` (with `all` for decided ones too) returns, for each:

| field | |
|---|---|
| id, kind, status, createdAt | `status`: pending, done, failed, denied, expired |
| requestedBy | a session's name, or `outside-fleet[<program> pid <n>]` |
| summary | **the text the owner approves**, one line per request. Always show it whole. |
| details | the same facts as fields, one object per line of `summary` (`null` on approvals from before this existed) |
| phoneOK, delegable | may be decided on the phone; by a delegate |
| decidedBy, decidedAt, result | |

A `details` object always has `op`. The rest depends on it:

| op | fields |
|---|---|
| all | `keys` (full names), `project` when it covers a whole project |
| push, repush | `destination`; `from` (repush) |
| grant | `session`, `actions` (`use`, `push`), `hours` or `standing: true` |
| revoke | `grantId`, `session`, `actions` |
| service-add, service-rm | `job`, `label`, `command` |
| agent-mode-on | `delegates`, `capPerHour` |
| unfreeze | `frozenBy`, `reason` |
| release-request | `commit`, `build`, `codeHash` |

### Answering from a phone

1. The phone's browser registers a passkey with Fleet Deck. The owner trusts it in Vault, at the Mac.
2. `approval-challenge` with the id and `approve` or `deny` returns `nonce`, `summarySha256` and `challenge`, good for 120 seconds and one use:

   ```
   challenge = SHA256("vault-" + action + "-v1\n" + id + "\n" + summarySha256 + "\n" + nonce)
   ```

3. The phone signs it as a WebAuthn assertion, user verification required, for the trusted relying-party id.
4. `approve` or `deny` with `via: "deck"` and the assertion as `proof` (the CLI takes it on stdin: `--via deck --proof-stdin`).

Vault recomputes the challenge from the text as it is *now* and checks the signature. If the text changed, the challenge expired or the proof was used before, it refuses.

`ok: true` means the decision was recorded. For `approve`, `data.carriedOut` says whether the approved action worked, and `message`
says what happened in words. `error` means the decision itself was refused.

## Files

In `~/Library/Application Support/Vault/` (0700):

| | |
|---|---|
| `store.vault`, `history/` | the sealed store and its last 40 versions |
| `audit.jsonl` | the log: `seq, ts, actor, action, result, keys, destination, detail, prev, mac` |
| `approved-builds.json` | the sealed list of builds that may open the keys |
| `keyholder/vault-keyholder` | the program the Keychain item trusts |
| `backups/` (or iCloud Drive → Vault Backups) | `store-<day>-<mark>.vault`, the sealed store once a day; the mark tells apart Vaults with different keys |
| `running.json`, `run/` | commands running now (process id and start time), and documents handed to them |
| `previous/Vault.app` | the build before this one |

### Results in the log

`result` is a word for what happened, and most are normal (`ok`, `queued`, `started`, `exit 0`, `first-use`, `approve`, …). Show
these as trouble, and treat a word you don't know as normal:

| | |
|---|---|
| refused by Vault | `refused`, `refused (frozen)`, `blocked`, `rate-limited`, `tripwire` |
| denied by a rule, a delegate or the owner | `denied`, `delegate-denied`, `touch-id-declined` |
| went wrong | `failed`, `exit <n>` other than 0, and a web status of 400 or more (the result of `vault http` is its status) |

## Keyholder

Vault.app starts `vault-keyholder` with one end of a socketpair as file descriptor 3; one line goes each way.

```
→ {"op":"get"} | {"op":"create"} | {"op":"save","key":"<base64>"} | {"op":"replace","key":"<base64>"}
← {"ok":true,"key":"<base64>"} | {"ok":true,"none":true} | {"ok":false,"error":"…","note"?:"…"}
```

The caller is identified by the socketpair's audit token, never by anything it sends. `get` and `replace` need an approved build;
`create` and `save` work only while the Keychain has no key. `save` and `replace` (restoring with the recovery code) take only a key
that opens the store in place.
