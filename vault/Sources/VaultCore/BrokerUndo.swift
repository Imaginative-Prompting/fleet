import Foundation

/// Undo a save that replaced the wrong key (one project's new Stripe key, saved over another
/// project's STRIPE_SECRET_KEY). One approval moves the value saved there to the
/// name it was meant for and puts the key back exactly as it was before: its record and its
/// value, from Vault's own sealed store history (falling back to the kept previous value).
extension Broker {
    func undoReplace(_ req: Request, _ ctx: inout RequestContext) throws -> Response {
        guard let name = req.string("name"), let toRaw = req.string("to") else {
            throw VaultError.message("usage: vault undo-replace <project/NAME> --to <project/NAME it was meant for>")
        }
        guard let (tp, te) = Naming.split(toRaw, defaultProject: nil) else { throw VaultError.message("\(toRaw) is not a valid name") }
        let to = "\(tp)/\(te)"
        guard let meta = store.read({ $0.key(named: name) }), let entry = store.read({ $0.secrets[meta.id] }) else {
            throw VaultError.notFound(name)
        }
        guard meta.version > 1, let prev = entry.previous.last, prev.version == meta.version - 1 else {
            throw VaultError.message("\(name) has no earlier value kept, so there is nothing to undo")
        }
        guard store.read({ $0.key(named: to) }) == nil else { throw VaultError.message("\(to) already exists; pick another name") }
        if let pushed = meta.deployments.first(where: { $0.version == meta.version }) {
            throw VaultError.message("the value saved on \(name) was already pushed to \(pushed.destination) as \(pushed.remoteName); fix that destination first")
        }
        // What the owner approves is pinned: the replace must still be the latest change to the key.
        if ctx.ownerConfirmed, let v = req.args["expectVersion"]?.number, Int(v) != meta.version || req.string("expectFingerprint") != meta.fingerprint {
            throw VaultError.message("\(name) changed after you were asked; nothing was done")
        }
        let before = recordBefore(meta: meta, previousValue: prev.value)
        let prevHint = before?.meta.hint ?? Providers.hint(for: prev.value, kind: meta.provider.flatMap(Providers.kind))
        let when = DateFormatter.localizedString(from: meta.rotatedAt ?? Date(), dateStyle: .none, timeStyle: .short)
        let summary = "Undo the save on \(name) at \(when): move the value saved there (\(meta.hint ?? "?")) to \(to), and put back \(name)'s previous value (\(prevHint ?? "?"))"
        if !ctx.ownerConfirmed {
            var r = req
            r.args["expectVersion"] = .number(Double(meta.version))
            r.args["expectFingerprint"] = .string(meta.fingerprint)
            if let blocked = ownerGate(r, &ctx, summary: summary, kind: "undo-replace") { return blocked }
        }
        // 1. The value saved by mistake becomes the key it was meant to be (no history carried over).
        let moved = try save(SaveSpec(name: to, value: entry.current, docKind: meta.kind, encoding: meta.encoding,
                                      source: "moved from \(name), where it was saved by mistake", addedBy: "owner"))
        // 2. The original key, exactly as it was.
        try store.mutate { d in
            guard let i = d.keys.firstIndex(where: { $0.id == meta.id }), d.keys[i].version == meta.version,
                  d.keys[i].fingerprint == meta.fingerprint else { throw VaultError.message("\(name) changed meanwhile; \(to) was saved, \(name) left as is") }
            if let b = before {
                var m = b.meta
                m.deployments = d.keys[i].deployments
                d.keys[i] = m
                d.secrets[meta.id] = b.entry
            } else {
                var m = d.keys[i]
                m.version = prev.version
                m.fingerprint = store.cipher.fingerprint(prev.value)
                m.hint = Providers.hint(for: prev.value, kind: m.provider.flatMap(Providers.kind))
                if m.version == 1 { m.rotatedAt = nil }
                d.keys[i] = m
                var e = d.secrets[meta.id]!
                e.current = prev.value
                e.previous.removeLast()
                d.secrets[meta.id] = e
            }
        }
        let how = before == nil ? "from the kept previous value" : "from Vault's store history"
        audit.record(actor: ctx.approvedVia == nil ? ctx.caller.label : "owner", action: "undo-replace", result: "ok", keys: [name, to],
                     detail: "moved \(meta.hint ?? "?") to \(to) (\(moved.outcome)); restored \(name) v\(prev.version) \(how)")
        return .ok("Done: \(to) now holds \(meta.hint ?? "the value") and \(name) is back to \(prevHint ?? "its previous value") (version \(prev.version), \(how)).")
    }

    /// The key's record and value just before the replace, from the sealed store snapshots in
    /// history (one is written before every change).
    func recordBefore(meta: KeyMeta, previousValue: String) -> (meta: KeyMeta, entry: SecretEntry)? {
        let fp = store.cipher.fingerprint(previousValue)
        let fm = FileManager.default
        guard let files = try? fm.contentsOfDirectory(atPath: VaultPaths.history.path) else { return nil }
        for f in files.filter({ $0.hasPrefix("store-") && $0.hasSuffix(".vault") }).sorted(by: >).prefix(200) {
            guard let d = try? VaultStore.openBackup(VaultPaths.history.appendingPathComponent(f), cipher: store.cipher),
                  let m = d.keys.first(where: { $0.id == meta.id }) else { continue }
            if m.version >= meta.version { continue }             // a snapshot from after the replace
            guard m.version == meta.version - 1, m.fingerprint == fp, let e = d.secrets[meta.id] else { return nil }
            return (m, e)
        }
        return nil
    }
}
