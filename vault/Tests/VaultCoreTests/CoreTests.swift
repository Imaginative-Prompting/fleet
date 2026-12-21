import CryptoKit
import XCTest
@testable import VaultCore

/// Random test values, made at run time (never fixtures).
func hex(_ n: Int) -> String { Random.bytes((n + 1) / 2).map { String(format: "%02x", $0) }.joined().prefix(n).description }
func alnum(_ n: Int) -> String {
    let chars = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
    var out = (0..<n).map { _ in chars[Int.random(in: 0..<chars.count)] }
    // Random keys always mix letters and digits; make sure a short test value does too.
    if n >= 2 { out[0] = "Q"; out[n - 1] = "7" }
    return String(out)
}

func tempDir() -> URL {
    let u = FileManager.default.temporaryDirectory.appendingPathComponent("vt-\(hex(8))", isDirectory: true)
    try! FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
    return u
}

final class CryptoTests: XCTestCase {
    func testSealOpenRoundTripAndTamper() throws {
        let c = StoreCipher(master: SymmetricKey(size: .bits256))
        let plain = Data("hello \(hex(20))".utf8)
        var sealed = try c.seal(plain)
        XCTAssertEqual(try c.open(sealed), plain)
        XCTAssertNil(sealed.range(of: plain), "ciphertext must not contain the plaintext")
        sealed[sealed.count - 3] ^= 0x01
        XCTAssertThrowsError(try c.open(sealed))
        let other = StoreCipher(master: SymmetricKey(size: .bits256))
        XCTAssertThrowsError(try other.open(try c.seal(plain)))
    }

    func testFingerprintIsKeyed() {
        let v = "sk-or-v1-" + hex(64)
        let a = StoreCipher(master: SymmetricKey(size: .bits256)), b = StoreCipher(master: SymmetricKey(size: .bits256))
        XCTAssertEqual(a.fingerprint(v), a.fingerprint(v))
        XCTAssertNotEqual(a.fingerprint(v), b.fingerprint(v))
        XCTAssertEqual(a.fingerprint(v).count, 12)
    }

    func testRecoveryCodeRoundTripAndTypo() throws {
        let k = SymmetricKey(size: .bits256)
        let code = RecoveryCode.encode(k)
        let back = try RecoveryCode.decode(code.lowercased())
        XCTAssertEqual(back.withUnsafeBytes { Data($0) }, k.withUnsafeBytes { Data($0) })
        var chars = Array(code)
        let i = chars.firstIndex { $0 != "-" }!
        chars[i] = chars[i] == "A" ? "B" : "A"
        XCTAssertThrowsError(try RecoveryCode.decode(String(chars)))
    }
}

final class RedactorTests: XCTestCase {
    func testScrubsRawSplitAndEncoded() {
        let v = "sk-or-v1-" + hex(64)
        let r = Redactor(secrets: [("p/KEY", v)])
        let base64 = Data(v.utf8).base64EncodedString()
        var unreserved = CharacterSet.alphanumerics
        unreserved.insert(charactersIn: "-._~")
        let withSlash = v + "/+" + alnum(6)
        let r2 = Redactor(secrets: [("p/K2", withSlash)])
        XCTAssertFalse(r2.scrub("q=\(withSlash.addingPercentEncoding(withAllowedCharacters: unreserved)!)").contains("%2F%2B"))
        let input = "a \(v) b \(base64) c \(v.addingPercentEncoding(withAllowedCharacters: unreserved)!) d"
        // Feed in tiny chunks so values straddle chunk boundaries.
        var out = Data()
        let bytes = Array(input.utf8)
        var i = 0
        while i < bytes.count {
            let n = min(Int.random(in: 1...7), bytes.count - i)
            out.append(r.feed(Data(bytes[i..<(i + n)])))
            i += n
        }
        out.append(r.finish())
        let s = String(decoding: out, as: UTF8.self)
        XCTAssertFalse(s.contains(v))
        XCTAssertFalse(s.contains(base64))
        XCTAssertTrue(s.contains("«vault:p/KEY»"))
        XCTAssertTrue(s.hasPrefix("a ") && s.hasSuffix(" d"))
        XCTAssertGreaterThanOrEqual(r.hits, 2)
    }

    func testShortValuesAreNotScrubbed() {
        let r = Redactor(secrets: [("x", "abc")])
        XCTAssertEqual(r.scrub("abc abc"), "abc abc")
    }

    func testJSONEscapedForm() {
        let v = "pa\"ss/" + alnum(20)
        let r = Redactor(secrets: [("k", v)])
        let json = String(data: try! JSONEncoder().encode(["x": v]), encoding: .utf8)!
        XCTAssertFalse(r.scrub(json).contains(alnum(0) + v.suffix(20)))
    }
}

final class AuditTests: XCTestCase {
    func makeLog() -> (AuditLog, URL, StoreCipher) {
        let dir = tempDir()
        let c = StoreCipher(master: SymmetricKey(size: .bits256))
        let url = dir.appendingPathComponent("audit.jsonl")
        let log = AuditLog(url: url, cipher: c)
        for i in 0..<5 { log.record(actor: "t", action: "a\(i)", result: "ok", keys: ["p/K"]) }
        return (log, url, c)
    }

    func testIntact() { XCTAssertNil(makeLog().0.verify()) }

    func testEditDetected() throws {
        let (log, url, _) = makeLog()
        var text = try String(contentsOf: url, encoding: .utf8)
        text = text.replacingOccurrences(of: "\"a2\"", with: "\"a9\"")
        try text.write(to: url, atomically: true, encoding: .utf8)
        XCTAssertNotNil(log.verify())
    }

    func testDeletionDetected() throws {
        let (log, url, _) = makeLog()
        var lines = try String(contentsOf: url, encoding: .utf8).split(separator: "\n")
        lines.remove(at: 2)
        try (lines.joined(separator: "\n") + "\n").write(to: url, atomically: true, encoding: .utf8)
        XCTAssertNotNil(log.verify())
    }

    func testTruncationDetected() throws {
        let (log, url, _) = makeLog()
        let lines = try String(contentsOf: url, encoding: .utf8).split(separator: "\n")
        try (lines.prefix(3).joined(separator: "\n") + "\n").write(to: url, atomically: true, encoding: .utf8)
        XCTAssertNotNil(log.verify())
    }

    func testContinuesAcrossReopen() {
        let (_, url, c) = makeLog()
        let again = AuditLog(url: url, cipher: c)
        again.record(actor: "t", action: "more", result: "ok")
        XCTAssertNil(again.verify())
    }
}

final class PolicyTests: XCTestCase {
    func caller(_ s: String?, problem: String? = nil) -> Caller {
        Caller(kind: s == nil || problem != nil ? .outside : .session, session: s, fleetRole: nil, pid: 1, exe: "x",
               hostPid: 2, hostStart: 3, problem: problem)
    }

    func key(_ name: String, agent: Bool = true) -> KeyMeta {
        let (p, e) = Naming.split(name, defaultProject: nil)!
        return KeyMeta(id: UUID().uuidString, name: name, project: p, envName: e, provider: nil, purpose: nil, agentUse: agent,
                       allowedHosts: [], httpAuth: nil, hint: nil, fingerprint: "", addedAt: Date(), addedBy: "t", source: "t",
                       rotatedAt: nil, version: 1, expiresAt: nil, rotateEveryDays: nil, deployments: [], kind: "token",
                       encoding: "utf8", origins: [], exposures: [], notes: nil)
    }

    func testTiers() {
        var pol = Policy.initial
        let eng = { PolicyEngine(policy: pol) }
        let shop = key("shop/OPENROUTER_API_KEY"), docs = key("docs/STRIPE_SECRET_KEY")
        for name in ["lead", "shop director"] {
            XCTAssertFalse(eng().decide(caller(name), .use, key: shop).allowed, "a new Vault trusts no session")
        }
        pol.allKeys = ["lead"]
        pol.directors = ["shop": ["shop director"], "docs": ["docs director"]]
        XCTAssertTrue(eng().decide(caller("lead"), .use, key: docs).allowed)
        XCTAssertTrue(eng().decide(caller("shop director"), .use, key: shop).allowed)
        XCTAssertFalse(eng().decide(caller("shop director"), .use, key: docs).allowed)
        XCTAssertFalse(eng().decide(caller("shop-worker"), .use, key: shop).allowed)
        XCTAssertFalse(eng().decide(caller(nil), .push, key: shop).allowed)
        XCTAssertFalse(eng().decide(caller("lead", problem: "forged"), .push, key: shop).allowed)
        pol.grants.append(Grant(id: "g1", session: "shop-worker", scope: "shop", actions: ["use"],
                                expiresAt: Date().addingTimeInterval(60), grantedBy: "t", grantedAt: Date()))
        XCTAssertTrue(eng().decide(caller("shop-worker"), .use, key: shop).allowed)
        XCTAssertFalse(eng().decide(caller("shop-worker"), .push, key: shop).allowed)
        pol.grants[0].expiresAt = Date().addingTimeInterval(-1)
        XCTAssertFalse(eng().decide(caller("shop-worker"), .use, key: shop).allowed)
        let pushOnly = key("shop/STRIPE_SECRET_KEY", agent: false)
        XCTAssertFalse(eng().decide(caller("shop director"), .use, key: pushOnly).allowed)
        XCTAssertTrue(eng().decide(caller("shop director"), .push, key: pushOnly).allowed)
    }

    func testPushOnlyUseNeedsOwnersTimeLimitedGrant() {
        var pol = Policy.initial
        let k = key("shop/STRIPE_SECRET_KEY", agent: false)
        let dir = caller("shop director")
        XCTAssertFalse(PolicyEngine(policy: pol).decide(dir, .use, key: k).allowed)
        // A director's own grant (no override) does not open a push-only key.
        pol.grants.append(Grant(id: "g1", session: "shop director", scope: k.name, actions: ["use"],
                                expiresAt: Date().addingTimeInterval(3600), grantedBy: "shop director", grantedAt: Date()))
        XCTAssertFalse(PolicyEngine(policy: pol).decide(dir, .use, key: k).allowed)
        // The owner's key-scoped grant does, until it expires.
        pol.grants.append(Grant(id: "g2", session: "shop director", scope: k.name, actions: ["use"],
                                expiresAt: Date().addingTimeInterval(3600), grantedBy: "owner", grantedAt: Date(), overridesPushOnly: true))
        XCTAssertTrue(PolicyEngine(policy: pol).decide(dir, .use, key: k).allowed)
        XCTAssertFalse(PolicyEngine(policy: pol).decide(caller("shop-worker"), .use, key: k).allowed)
        pol.grants[1].expiresAt = Date().addingTimeInterval(-1)
        XCTAssertFalse(PolicyEngine(policy: pol).decide(dir, .use, key: k).allowed)
        // A project-wide grant never overrides push-only.
        pol.grants.append(Grant(id: "g3", session: "shop director", scope: "shop", actions: ["use"],
                                expiresAt: nil, grantedBy: "owner", grantedAt: Date(), overridesPushOnly: true))
        XCTAssertFalse(PolicyEngine(policy: pol).decide(dir, .use, key: k).allowed)
    }

    /// Agent mode: everything but trusting a passkey is decided on the phone too;
    /// delegates decide only grants, key use, pushes, background jobs, revokes and unblocks.
    func testAgentModeKinds() {
        for k in ["service", "policy", "rm", "directors", "all-keys", "unblock", "unfreeze", "grant", "release"] {
            XCTAssertTrue(Broker.phoneAllowed(kind: k), k)
        }
        XCTAssertFalse(Broker.phoneAllowed(kind: "passkey"))
        XCTAssertFalse(Broker.phoneAllowed(kind: "policy+passkey"), "trusting a passkey inside a policy change stays Mac-only")
        for k in ["grant", "revoke", "run", "http", "push", "service", "service-rm", "unblock", "grant+push"] {
            XCTAssertTrue(k.split(separator: "+").allSatisfy { Broker.delegableKinds.contains(String($0)) }, k)
        }
        for k in ["policy", "passkey", "release", "release-rm", "unfreeze", "rm", "mv", "directors", "all-keys", "set",
                  "unblock+set", "dest-add", "import", "delete-copies", "mint-api", "replace", "rotate", "grant+rm"] {
            XCTAssertFalse(k.split(separator: "+").allSatisfy { Broker.delegableKinds.contains(String($0)) }, k)
        }
        XCTAssertEqual(Broker.serviceKind(label: "com.imaginativeprompting.some-job"), "service")
        XCTAssertEqual(Broker.serviceKind(label: "com.example.other"), "service-other")
        XCTAssertFalse(Broker.delegableKinds.contains("service-other"))
        XCTAssertTrue(Broker.phoneAllowed(kind: "service-other"))
        XCTAssertFalse(Broker.allowedWhileFrozen.contains("run"))
        XCTAssertFalse(Broker.allowedWhileFrozen.contains("agent-mode-on"))
        XCTAssertTrue(Broker.allowedWhileFrozen.contains("unfreeze"))
    }

    func testServicesUseOnlyTheirKeys() {
        let argv = ["/opt/a/bin/vault", "run", "-k", "svc/TOKEN=SVC_TOKEN", "--key", "svc/OTHER", "--", "/bin/sh", "/x/svc.sh"]
        XCTAssertEqual(ServiceIdentity.runKeys(argv), ["svc/TOKEN", "svc/OTHER"])
        XCTAssertNil(ServiceIdentity.runKeys(["/bin/sh", "-c", "x"]))
        XCTAssertNil(ServiceIdentity.runKeys(["vault", "run", "--", "x"]), "no keys → not a service command")
        var pol = Policy.initial
        pol.services = [ServiceIdentity(name: "svc", label: "l", argv: argv, pins: [:], keys: ["svc/TOKEN"], registeredAt: Date(), registeredBy: "owner")]
        let c = Caller(kind: .service, session: "service:svc", fleetRole: nil, pid: 1, exe: "x", hostPid: 2, hostStart: 3, problem: nil)
        let e = PolicyEngine(policy: pol)
        XCTAssertTrue(e.decide(c, .use, key: key("svc/TOKEN", agent: false)).allowed, "the owner approved it, push-only or not")
        XCTAssertFalse(e.decide(c, .push, key: key("svc/TOKEN")).allowed)
        XCTAssertFalse(e.decide(c, .use, key: key("svc/OTHER")).allowed)
        XCTAssertFalse(e.decide(c, .use, key: key("shop/X")).allowed)
        XCTAssertFalse(e.decide(c, .manageDestinations, project: "svc").allowed)
    }

    func testNaming() {
        XCTAssertEqual(Naming.split("shop/OPENROUTER_API_KEY", defaultProject: nil)?.env, "OPENROUTER_API_KEY")
        XCTAssertNil(Naming.split("WeGo/KEY", defaultProject: nil))
        XCTAssertNil(Naming.split("shop/BAD-NAME", defaultProject: nil))
        XCTAssertEqual(Naming.split("KEY", defaultProject: "shared")?.project, "shared")
        XCTAssertNil(Naming.split("KEY", defaultProject: nil))
        XCTAssertTrue(Broker.hostAllowed("api.openrouter.ai", [".openrouter.ai"]))
        XCTAssertTrue(Broker.hostAllowed("openrouter.ai", [".openrouter.ai"]))
        XCTAssertFalse(Broker.hostAllowed("openrouter.ai.evil.com", [".openrouter.ai"]))
        XCTAssertFalse(Broker.hostAllowed("evilopenrouter.ai", ["openrouter.ai"]))
    }

    func testFleetHostParsing() {
        XCTAssertEqual(IdentityResolver.fleetHostName(["/x/Python", "-m", "fleetd.pty_host", "--name", "shop director", "--cli", "claude", "--role", "director", "--", "claude"])?.name, "shop director")
        XCTAssertNil(IdentityResolver.fleetHostName(["python", "fleetd.pty_host", "--name", "x"]))
        XCTAssertNil(IdentityResolver.fleetHostName(["python", "-m", "fleetd.pty_host", "--", "--name", "x"]))
    }
}

final class WebAuthnTests: XCTestCase {
    func make(_ k: P256.Signing.PrivateKey, rp: String = "deck.example.com", origin: String = "https://deck.example.com",
              challenge: Data, flags: UInt8 = 5, counter: UInt32 = 0, type: String = "webauthn.get") -> PhoneProof {
        let cd: [String: Any] = ["type": type, "challenge": WebAuthn.b64url(challenge), "origin": origin]
        let cdj = try! JSONSerialization.data(withJSONObject: cd)
        var auth = Data(SHA256.hash(data: Data(rp.utf8)))
        auth.append(flags)
        auth.append(contentsOf: withUnsafeBytes(of: counter.bigEndian) { Array($0) })
        var signed = auth; signed.append(Data(SHA256.hash(data: cdj)))
        let sig = try! k.signature(for: signed).derRepresentation
        return PhoneProof(version: 1, action: "approve", approvalId: "ap-1", summarySha256: "s", nonce: "n", credentialId: "cred",
                          clientDataJSON: WebAuthn.b64url(cdj), authenticatorData: WebAuthn.b64url(auth), signature: WebAuthn.b64url(sig))
    }

    func testPEMWrappedAt76CharactersParses() throws {
        // Fleet's passkeys.json wraps base64 at 76 characters (MIME style); CryptoKit's PEM parser
        // only takes 64. Found on a real iPhone passkey.
        let k = P256.Signing.PrivateKey()
        let b64 = k.publicKey.derRepresentation.base64EncodedString()
        var lines: [String] = []
        var i = b64.startIndex
        while i < b64.endIndex { let j = b64.index(i, offsetBy: 76, limitedBy: b64.endIndex) ?? b64.endIndex; lines.append(String(b64[i..<j])); i = j }
        let pem76 = "-----BEGIN PUBLIC KEY-----\n" + lines.joined(separator: "\n") + "\n-----END PUBLIC KEY-----\n"
        XCTAssertNil(try? P256.Signing.PublicKey(pemRepresentation: pem76), "CryptoKit alone rejects it")
        XCTAssertEqual(try WebAuthn.publicKey(fromPEM: pem76).rawRepresentation, k.publicKey.rawRepresentation)
    }

    func testVerifyAndRejections() throws {
        let k = P256.Signing.PrivateKey()
        let key = TrustedPasskey(credentialId: "cred", label: "phone", rpId: "deck.example.com", origin: "https://deck.example.com",
                                 publicKeyPEM: k.publicKey.pemRepresentation, signCount: 0, trustedAt: Date())
        let ch = WebAuthn.challengeBytes(action: "approve", id: "ap-1", summarySha256: WebAuthn.sha256Hex("Push X"), nonce: "n")
        XCTAssertEqual(try WebAuthn.verify(make(k, challenge: ch), expectedChallenge: ch, key: key), 0)
        let denyCh = WebAuthn.challengeBytes(action: "deny", id: "ap-1", summarySha256: WebAuthn.sha256Hex("Push X"), nonce: "n")
        XCTAssertThrowsError(try WebAuthn.verify(make(k, challenge: denyCh), expectedChallenge: ch, key: key), "a deny proof is not an approval")
        let other = WebAuthn.challengeBytes(action: "approve", id: "ap-1", summarySha256: WebAuthn.sha256Hex("Push X and Y"), nonce: "n")
        XCTAssertThrowsError(try WebAuthn.verify(make(k, challenge: ch), expectedChallenge: other, key: key), "different text")
        XCTAssertThrowsError(try WebAuthn.verify(make(k, challenge: ch, flags: 1), expectedChallenge: ch, key: key), "no Face ID (UV)")
        XCTAssertThrowsError(try WebAuthn.verify(make(k, origin: "https://evil.example", challenge: ch), expectedChallenge: ch, key: key))
        XCTAssertThrowsError(try WebAuthn.verify(make(k, rp: "evil.example", challenge: ch), expectedChallenge: ch, key: key))
        XCTAssertThrowsError(try WebAuthn.verify(make(k, challenge: ch, type: "webauthn.create"), expectedChallenge: ch, key: key))
        XCTAssertThrowsError(try WebAuthn.verify(make(P256.Signing.PrivateKey(), challenge: ch), expectedChallenge: ch, key: key), "another key")
        var counted = key; counted.signCount = 5
        XCTAssertThrowsError(try WebAuthn.verify(make(k, challenge: ch, counter: 5), expectedChallenge: ch, key: counted), "counter must rise")
        XCTAssertEqual(try WebAuthn.verify(make(k, challenge: ch, counter: 6), expectedChallenge: ch, key: counted), 6)
    }
}

final class SweepTests: XCTestCase {
    func testDotenvParsing() {
        let v = alnum(30)
        let text = """
        # comment
        export A_TOKEN="\(v)"
        B_SECRET='\(v)' # trailing
        C_KEY=\(v) # note
        MULTI="line1
        line2"
        EMPTY=
        """
        let e = Sweeper.parseDotenv(text)
        XCTAssertEqual(e.first { $0.name == "A_TOKEN" }?.value, v)
        XCTAssertEqual(e.first { $0.name == "B_SECRET" }?.value, v)
        XCTAssertEqual(e.first { $0.name == "C_KEY" }?.value, v)
        XCTAssertEqual(e.first { $0.name == "MULTI" }?.value, "line1\nline2")
    }

    func testPlanNamesKeysAndLeavesOutWhatIsNotYours() throws {
        let dir = tempDir(), repo = dir.appendingPathComponent("My Shop.app")
        let fm = FileManager.default
        for d in [".git", "api", "tests"] { try fm.createDirectory(at: repo.appendingPathComponent(d), withIntermediateDirectories: true) }
        let token = alnum(40), other = alnum(40), known = alnum(40)
        func put(_ path: String, _ text: String) throws { try text.write(to: repo.appendingPathComponent(path), atomically: true, encoding: .utf8) }
        try put(".env", "AUTH_SECRET=\(token)\nOLD_SECRET=\(known)\n")
        try put("api/.env", "AUTH_SECRET=\(other)\nCOPY_SECRET=\(token)\n")
        try put("tests/.env", "FAKE_SECRET=\(alnum(40))\n")
        let c = StoreCipher(master: SymmetricKey(size: .bits256))
        let report = Sweeper(fingerprint: c.fingerprint, vaultPrints: [c.fingerprint(known): ["shop/OLD_SECRET"]]).scan(roots: [repo], extraFiles: [])
        let plan = SweepPlan.make(report)
        let names = (plan["import"]?.array ?? []).compactMap { $0["name"]?.string }
        XCTAssertEqual(names.sorted(), ["my-shop-app/AUTH_SECRET", "my-shop-app/AUTH_SECRET_2"], "one value is one key; two values never share a name")
        let blanked = (plan["remove"]?.array ?? []).compactMap { $0["path"]?.string }
        XCTAssertEqual(blanked.count, 2)
        XCTAssertFalse(blanked.contains { $0.contains("tests/") })
        XCTAssertEqual(plan["skipped"]?.array?.count, 1)
        let text = String(decoding: try JSONEncoder.vault.encode(plan), as: UTF8.self)
        for v in [token, other, known] { XCTAssertFalse(text.contains(v)) }
    }

    func testScanClassifiesAndExtractMatches() throws {
        let dir = tempDir()
        let c = StoreCipher(master: SymmetricKey(size: .bits256))
        let or = "sk-or-v1-" + hex(64), stripe = "sk_live_" + alnum(40), gh = "ghp_" + alnum(36), auth = alnum(40)
        let env = """
        OPENROUTER_API_KEY=\(or)
        STRIPE_SECRET_KEY="\(stripe)"
        AUTH_SECRET=\(auth)
        PORT=8787
        NODE_ENV=production
        API_KEY=your-api-key-here
        NEXT_PUBLIC_SUPABASE_ANON_KEY=\(alnum(40))
        DATABASE_URL=postgres://user:\(alnum(16))@db.example.com:5432/app
        PUBLIC_URL=https://example.com
        """
        let envURL = dir.appendingPathComponent(".env")
        try env.write(to: envURL, atomically: true, encoding: .utf8)
        let s = Sweeper(fingerprint: c.fingerprint, vaultPrints: [:])
        let found = s.scanFile(envURL, try Data(contentsOf: envURL))
        let labels = Set(found.compactMap(\.label))
        XCTAssertTrue(labels.isSuperset(of: ["OPENROUTER_API_KEY", "STRIPE_SECRET_KEY", "AUTH_SECRET", "DATABASE_URL"]))
        XCTAssertFalse(labels.contains("PORT"))
        XCTAssertFalse(labels.contains("API_KEY"), "placeholder must be skipped")
        XCTAssertEqual(found.first { $0.label == "OPENROUTER_API_KEY" }?.kindId, "openrouter")
        XCTAssertEqual(found.first { $0.label == "STRIPE_SECRET_KEY" }?.kindId, "stripe-secret")
        XCTAssertNotNil(found.first { $0.label == "NEXT_PUBLIC_SUPABASE_ANON_KEY" }?.note)
        for f in found {
            let x = try Sweeper.extract(path: f.path, locator: f.locator)
            XCTAssertEqual(c.fingerprint(x.value), f.fingerprint, "extract must return the scanned value for \(f.locator)")
        }
        // A key pasted into source code.
        let src = dir.appendingPathComponent("client.ts")
        try "const token = '\(gh)';\n".write(to: src, atomically: true, encoding: .utf8)
        let f2 = s.scanFile(src, try Data(contentsOf: src))
        XCTAssertEqual(f2.first?.kindId, "github-pat")
        XCTAssertEqual(c.fingerprint(try Sweeper.extract(path: src.path, locator: f2[0].locator).value), c.fingerprint(gh))
        // Never a value in the finding itself.
        let encoded = String(data: try JSONEncoder().encode(found + f2), encoding: .utf8)!
        for v in [or, stripe, gh, auth] { XCTAssertFalse(encoded.contains(v)) }
    }

    func testRepeatedNameReadsBackTheSameOccurrence() throws {
        let dir = tempDir()
        let c = StoreCipher(master: SymmetricKey(size: .bits256))
        let s = Sweeper(fingerprint: c.fingerprint, vaultPrints: [:])
        let real = alnum(40)
        let u = dir.appendingPathComponent("setup.sh")
        try "RUNTIME_API_KEY=changeme\nRUNTIME_API_KEY=\(real)\n".write(to: u, atomically: true, encoding: .utf8)
        let f = s.scanFile(u, try Data(contentsOf: u))
        XCTAssertEqual(f.count, 1)
        XCTAssertEqual(f[0].locator, "env:RUNTIME_API_KEY#2")
        XCTAssertEqual(c.fingerprint(try Sweeper.extract(path: u.path, locator: f[0].locator).value), c.fingerprint(real))
    }

    func testDocuments() throws {
        let dir = tempDir()
        let c = StoreCipher(master: SymmetricKey(size: .bits256))
        let s = Sweeper(fingerprint: c.fingerprint, vaultPrints: [:])
        let sa = dir.appendingPathComponent("proj-123abc.json")
        let saObj: [String: Any] = ["type": "service_account", "project_id": "p", "private_key": "-----BEGIN " + "PRIVATE KEY-----\n\(alnum(64))\n-----END PRIVATE KEY-----\n", "client_email": "x@p.iam.gserviceaccount.com"]
        try JSONSerialization.data(withJSONObject: saObj).write(to: sa)
        let f = s.scanFile(sa, try Data(contentsOf: sa))
        XCTAssertEqual(f.count, 1)
        XCTAssertEqual(f[0].kindId, "google-service-account")
        XCTAssertEqual(f[0].docKind, "document")
        let codes = dir.appendingPathComponent("github-recovery-codes.txt")
        try (0..<16).map { _ in "\(hex(5))-\(hex(5))" }.joined(separator: "\n").write(to: codes, atomically: true, encoding: .utf8)
        XCTAssertEqual(s.scanFile(codes, try Data(contentsOf: codes)).first?.kindId, "recovery-codes")
        let built = dir.appendingPathComponent("make-sa.sh")
        try ("python3 -c \"print('-----BEGIN " + "PRIVATE KEY-----\\n'+sys.argv[1]+'\\n-----END PRIVATE KEY-----')\"\n").write(to: built, atomically: true, encoding: .utf8)
        XCTAssertTrue(s.scanFile(built, try Data(contentsOf: built)).isEmpty, "code that builds a PEM is not a key")
        let pem = dir.appendingPathComponent("deploy.key")
        try ("-----BEGIN " + "OPENSSH PRIVATE KEY-----\n\(alnum(70))\n-----END OPENSSH PRIVATE KEY-----\n").write(to: pem, atomically: true, encoding: .utf8)
        let pf = s.scanFile(pem, try Data(contentsOf: pem))
        XCTAssertEqual(pf.first?.kindId, "pem-private-key")
        XCTAssertEqual(c.fingerprint(try Sweeper.extract(path: pem.path, locator: pf[0].locator).value), pf[0].fingerprint)
    }

    func testFalsePositivesFromTheRealSweep() throws {
        let dir = tempDir()
        let c = StoreCipher(master: SymmetricKey(size: .bits256))
        let s = Sweeper(fingerprint: c.fingerprint, vaultPrints: [:])
        // JSON fields that merely contain "key"/"token"/"auth".
        let data = dir.appendingPathComponent("job.json")
        try JSONSerialization.data(withJSONObject: ["token_hash": hex(64), "public_key": alnum(44), "author": "Alex Example Name",
                                                    "max_tokens": "4096", "keyframes": alnum(30), "idempotencyKey": alnum(32),
                                                    "credential_expires_at": "2026-11-20T00:00:00Z", "r2_key": "renders/\(hex(8)).mp4"]).write(to: data)
        XCTAssertEqual(s.scanFile(data, try Data(contentsOf: data)).count, 0)
        let more = dir.appendingPathComponent("more.json")
        try JSONSerialization.data(withJSONObject: ["credentialId": alnum(40), "secretaris": alnum(30), "DECISION_API_KEY_ENV": "DECISION_KEY_\(alnum(20))",
                                                    "reset-password-dark-mobile.png": alnum(40)]).write(to: more)
        XCTAssertEqual(s.scanFile(more, try Data(contentsOf: more)).count, 0)
        // ...but a real-looking client secret field is found.
        let real = dir.appendingPathComponent("config.json")
        try JSONSerialization.data(withJSONObject: ["clientSecret": alnum(40)]).write(to: real)
        XCTAssertEqual(s.scanFile(real, try Data(contentsOf: real)).count, 1)
        // Hex file names are not "2fa" files; documentation's example AWS key and x-ed tokens are fakes.
        let hexName = dir.appendingPathComponent("2fa4fdd4b56f62c3@v2")
        try "currentKey=\(alnum(30))\nlet x = 1\n".write(to: hexName, atomically: true, encoding: .utf8)
        XCTAssertEqual(s.scanFile(hexName, try Data(contentsOf: hexName)).count, 0, "camelCase names and hex file names are not secrets")
        let doc = dir.appendingPathComponent("notes.txt")
        try "aws: AKIAIOSFODNN7EXAMPLE\ngh: ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n".write(to: doc, atomically: true, encoding: .utf8)
        XCTAssertEqual(s.scanFile(doc, try Data(contentsOf: doc)).count, 0)
        // A real-shaped key inside a test file is found but marked probably fake.
        let testsDir = dir.appendingPathComponent("tests", isDirectory: true)
        try FileManager.default.createDirectory(at: testsDir, withIntermediateDirectories: true)
        let t = testsDir.appendingPathComponent("redact_test.py")
        try "TOKEN = 'ghp_\(alnum(36))'\n".write(to: t, atomically: true, encoding: .utf8)
        XCTAssertEqual(s.scanFile(t, try Data(contentsOf: t)).first?.note, "in a test / example file (probably fake)")
    }

    func testRealRecoveryCodeFormats() throws {
        let dir = tempDir()
        let c = StoreCipher(master: SymmetricKey(size: .bits256))
        let s = Sweeper(fingerprint: c.fingerprint, vaultPrints: [:])
        func d(_ n: Int) -> String { String((0..<n).map { _ in "0123456789".randomElement()! }) }
        let google = "BACKUP VERIFICATION CODES\nName Here\n" + (0..<5).map { i in "\(i * 2 + 1). \(d(4)) \(d(4))\t\t \(i * 2 + 2). \(d(4)) \(d(4))" }.joined(separator: "\n") + "\n(someone@example.com)\n* Keep them safe\n"
        let discord = "These are your Discord backup codes. Keep them safe!\n" + (0..<10).map { _ in "* \(alnum(4).lowercased())-\(alnum(4).lowercased())" }.joined(separator: "\n")
        let openai = "OpenAI recovery codes\nStore these codes somewhere safe and secret.\n" + (1...5).map { "\($0). \(alnum(5))-\(alnum(5))-\(alnum(5))-\(alnum(5))-\(alnum(5))-\(alnum(1))" }.joined(separator: "\n")
        for (name, text) in [("Backup-codes-someone.txt", google), ("discord_backup_codes.txt", discord), ("my-codes.txt", discord),
                             ("openai-recovery-codes-2026-10-19.txt", openai)] {
            let u = dir.appendingPathComponent(name)
            try text.write(to: u, atomically: true, encoding: .utf8)
            XCTAssertEqual(s.scanFile(u, try Data(contentsOf: u)).first?.kindId, "recovery-codes", name)
        }
        let chunks = dir.appendingPathComponent("c4k3-join-chunks.txt")
        try (0..<28).map { _ in "\(alnum(4).lowercased())-\(Int.random(in: 10...99))" }.joined(separator: "\n").write(to: chunks, atomically: true, encoding: .utf8)
        XCTAssertTrue(s.scanFile(chunks, try Data(contentsOf: chunks)).isEmpty, "chunk lists are not codes")
        let swift = dir.appendingPathComponent("Recovery.swift")
        try "let a = 1\nabcd-efgh\n".write(to: swift, atomically: true, encoding: .utf8)
        XCTAssertTrue(s.scanFile(swift, try Data(contentsOf: swift)).isEmpty, "a source file named Recovery is not recovery codes")
        let notes = dir.appendingPathComponent("final.txt")
        try "Q3 plan — summary\n------\n- 1,200 rows; ~300 dupes\n- Next steps here\n".write(to: notes, atomically: true, encoding: .utf8)
        XCTAssertTrue(s.scanFile(notes, try Data(contentsOf: notes)).isEmpty)
    }

    func testReplaceBytesKeepsNonUTF8() {
        var d = Data([0x83, 0x41])            // a zsh "metafied" byte that is not valid UTF-8
        d.append(Data("export K=SECRETVALUE123;".utf8))
        let (out, n) = Broker.replaceBytes(d, Array("SECRETVALUE123".utf8), Array("vault:p/K".utf8))
        XCTAssertEqual(n, 1)
        XCTAssertEqual(Array(out.prefix(2)), [0x83, 0x41])
        XCTAssertEqual(String(decoding: out.dropFirst(2), as: UTF8.self), "export K=vault:p/K;")
    }

    func testEpidemicMCPKind() {
        let k = Providers.kind("epidemic-sound-mcp")
        XCTAssertEqual(k?.envName, "EPIDEMIC_SOUND_MCP_KEY")
        XCTAssertEqual(k?.expiresDays, 365)
        XCTAssertTrue(Broker.hostAllowed("www.epidemicsound.com", k?.allowedHosts ?? []))
        XCTAssertEqual(k?.httpAuth, "header:Authorization:Bearer {}")
    }

    func testDetect() {
        XCTAssertEqual(Providers.detect("sk-or-v1-" + hex(64))?.id, "openrouter")
        XCTAssertEqual(Providers.detect("GOCSPX-" + alnum(28))?.id, "google-oauth-secret")
        XCTAssertEqual(Providers.detect("whsec_" + alnum(32))?.id, "stripe-webhook")
        XCTAssertEqual(Providers.detect("AIza" + alnum(35))?.id, "gemini")
        XCTAssertNil(Providers.detect(hex(40)), "plain hex must not be guessed")
        XCTAssertEqual(Providers.hint(for: "sk-or-v1-" + hex(60) + "abcd", kind: Providers.kind("openrouter")), "sk-or-v1-…abcd")
        XCTAssertNil(Providers.hint(for: "short", kind: nil))
    }
}

final class StoreTests: XCTestCase {
    func testPersistAndHistory() throws {
        let dir = tempDir()
        let c = StoreCipher(master: SymmetricKey(size: .bits256))
        let url = dir.appendingPathComponent("store.vault"), hist = dir.appendingPathComponent("history"), bk = dir.appendingPathComponent("bk")
        let s = try VaultStore(cipher: c, url: url, historyDir: hist, backupDir: bk)
        let v = "sk-or-v1-" + hex(64)
        try s.mutate { d in d.secrets["id1"] = SecretEntry(current: v, previous: []) }
        let raw = try Data(contentsOf: url)
        XCTAssertNil(raw.range(of: Data(v.utf8)))
        let again = try VaultStore(cipher: c, url: url, historyDir: hist, backupDir: bk)
        XCTAssertEqual(again.read { $0.secrets["id1"]?.current }, v)
        XCTAssertFalse(try FileManager.default.contentsOfDirectory(atPath: hist.path).isEmpty)
        let backups = try FileManager.default.contentsOfDirectory(atPath: bk.path)
        XCTAssertEqual(backups.count, 1)
        XCTAssertEqual(try VaultStore.openBackup(bk.appendingPathComponent(backups[0]), cipher: c).secrets["id1"]?.current, v)
        XCTAssertThrowsError(try VaultStore(cipher: StoreCipher(master: SymmetricKey(size: .bits256)), url: url, historyDir: hist, backupDir: bk))
    }

    final class MemoryKey: MasterKeySource {
        var key: SymmetricKey?
        var refuses = false
        let label = "memory"
        init(_ k: SymmetricKey?) { key = k }
        func load() throws -> SymmetricKey? { key }
        func save(_ k: SymmetricKey) throws { key = k }
        func replace(_ k: SymmetricKey) throws { if refuses { throw VaultError.message("refused") }; key = k }
    }

    struct Mac {
        let places: Restore.Places
        let key = SymmetricKey(size: .bits256)
        init(_ dir: URL, backups: URL) {
            places = Restore.Places(store: dir.appendingPathComponent("store.vault"), history: dir.appendingPathComponent("history"),
                                    backups: backups, audit: dir.appendingPathComponent("audit.jsonl"))
        }
        func save(_ name: String, _ value: String) throws {
            let s = try VaultStore(cipher: StoreCipher(master: key), url: places.store, historyDir: places.history, backupDir: places.backups)
            try s.mutate { d in
                d.keys.append(KeyMeta(id: name, name: name, project: "demo", envName: "X", agentUse: false, allowedHosts: [], fingerprint: "", addedAt: Date(),
                                      addedBy: "test", source: "test", version: 1, deployments: [], kind: "token", encoding: "utf8", origins: [], exposures: []))
                d.secrets[name] = SecretEntry(current: value, previous: [])
            }
        }
        func opened(with k: SymmetricKey) throws -> StoreData { try VaultStore.openBackup(places.store, cipher: StoreCipher(master: k)) }
    }

    /// An old Mac and a new one share the iCloud folder. The new one's first install made its own key and saved one key.
    func twoMacs() throws -> (old: Mac, new: Mac, value: String) {
        let cloud = tempDir()
        let old = Mac(tempDir(), backups: cloud), new = Mac(tempDir(), backups: cloud)
        let v = "sk-or-v1-" + hex(64)
        try old.save("shop/A", v)
        try new.save("demo/B", hex(40))
        AuditLog(url: new.places.audit, cipher: StoreCipher(master: new.key)).record(actor: "vault", action: "start", result: "ok")
        return (old, new, v)
    }

    func testRestoreOnANewMacOutlivesTheNextStart() throws {
        let (old, new, v) = try twoMacs()
        let keychain = MemoryKey(new.key)
        let plan = try Restore.plan(code: old.key, backup: nil, source: keychain, places: new.places)
        XCTAssertTrue(plan.replacesKey && plan.keyCount == 1 && plan.setAsideCount == 1)
        XCTAssertEqual(keychain.key, new.key, "a plan changes nothing")
        XCTAssertNoThrow(try new.opened(with: new.key))
        try plan.carryOut(source: keychain)
        // The next start: whatever the Keychain holds must open the store.
        XCTAssertEqual(try new.opened(with: try XCTUnwrap(keychain.load())).secrets["shop/A"]?.current, v)
        let kept = try FileManager.default.contentsOfDirectory(atPath: new.places.history.path)
        let aside = try XCTUnwrap(kept.first { $0.hasPrefix("store-before-restore-") })
        XCTAssertEqual(try VaultStore.openBackup(new.places.history.appendingPathComponent(aside), cipher: StoreCipher(master: old.key)).keys.map(\.name), ["demo/B"],
                       "the recovery code opens what was set aside too")
        XCTAssertTrue(kept.contains { $0.hasPrefix("audit-before-restore-") })
        let log = AuditLog(url: new.places.audit, cipher: StoreCipher(master: old.key))
        log.record(actor: "vault", action: "start", result: "ok")
        XCTAssertNil(log.verify(), "the new log starts clean")
    }

    /// A push or an approval can still be running when the owner restores. It must not write the old keys over the
    /// restored ones, nor into the new log.
    func testNothingStillRunningWritesOverARestore() throws {
        let (old, new, v) = try twoMacs()
        let keychain = MemoryKey(new.key)
        let running = try VaultStore(cipher: StoreCipher(master: new.key), url: new.places.store, historyDir: new.places.history, backupDir: new.places.backups)
        let runningLog = AuditLog(url: new.places.audit, cipher: StoreCipher(master: new.key))
        let plan = try Restore.plan(code: old.key, backup: nil, source: keychain, places: new.places)
        running.close()
        try plan.carryOut(source: keychain, log: runningLog)
        let log = AuditLog(url: new.places.audit, cipher: StoreCipher(master: old.key))
        log.record(actor: "vault", action: "start", result: "ok")
        XCTAssertThrowsError(try running.mutate { $0.lastProject = "demo" })
        runningLog.record(actor: "shop", action: "push", result: "ok")
        log.record(actor: "owner", action: "restore", result: "ok")
        XCTAssertEqual(try new.opened(with: old.key).secrets["shop/A"]?.current, v)
        XCTAssertNil(log.verify())
        XCTAssertNil(runningLog.verify(), "the old log goes on where it was set aside")
        XCTAssertEqual(log.tail(9).map(\.action), ["start", "restore"])
        XCTAssertEqual(runningLog.tail(9).map(\.action), ["start", "push"])
    }

    func testARestoreThatFailsChangesNothing() throws {
        let (old, new, _) = try twoMacs()
        let keychain = MemoryKey(new.key)
        XCTAssertThrowsError(try Restore.plan(code: SymmetricKey(size: .bits256), backup: nil, source: keychain, places: new.places))
        XCTAssertThrowsError(try Restore.plan(code: old.key, backup: new.places.store, source: keychain, places: new.places), "a file the code doesn't open")
        keychain.refuses = true
        XCTAssertThrowsError(try Restore.plan(code: old.key, backup: nil, source: keychain, places: new.places).carryOut(source: keychain))
        XCTAssertEqual(keychain.key, new.key)
        XCTAssertEqual(try new.opened(with: new.key).keys.map(\.name), ["demo/B"])
        XCTAssertTrue(FileManager.default.fileExists(atPath: new.places.audit.path))
        let store = try VaultStore(cipher: StoreCipher(master: new.key), url: new.places.store, historyDir: new.places.history, backupDir: new.places.backups)
        store.close()
        XCTAssertThrowsError(try store.mutate { $0.lastProject = "demo" })
        store.reopen()
        XCTAssertNoThrow(try store.mutate { $0.lastProject = "demo" }, "Vault goes on with the keys it had")
    }

    func testRestoreWithNoKeyInTheKeychain() throws {
        let (old, _, v) = try twoMacs()
        let keychain = MemoryKey(nil)
        let plan = try Restore.plan(code: old.key, backup: nil, source: keychain, places: old.places)
        XCTAssertEqual(plan.from, old.places.store, "the store in place opens, so it is kept")
        try plan.carryOut(source: keychain)
        XCTAssertEqual(keychain.key, old.key)
        XCTAssertEqual(try old.opened(with: old.key).secrets["shop/A"]?.current, v)
    }

    /// Two Vaults in one iCloud folder: neither overwrites nor prunes the other's backups.
    func testBackupsOfTwoVaultsStayApart() throws {
        let (old, new, v) = try twoMacs()
        let dir = old.places.backups, fm = FileManager.default
        XCTAssertEqual(VaultStore.backupFiles(in: dir).count, 2, "one each for today")
        let mine = StoreCipher(master: new.key), theirs = StoreCipher(master: old.key)
        for (name, cipher) in [("store-2020-01-01.vault", mine), ("store-2020-01-02.vault", theirs)] {
            try cipher.seal(JSONEncoder.vault.encode(StoreData.empty())).write(to: dir.appendingPathComponent(name))
        }
        try new.save("demo/C", hex(40))
        XCTAssertFalse(fm.fileExists(atPath: dir.appendingPathComponent("store-2020-01-01.vault").path), "its own, long past its days")
        XCTAssertTrue(fm.fileExists(atPath: dir.appendingPathComponent("store-2020-01-02.vault").path), "another Vault's is never touched")
        let newest = try XCTUnwrap(VaultStore.backupFiles(in: dir).first { (try? VaultStore.openBackup($0, cipher: theirs)) != nil })
        XCTAssertEqual(try VaultStore.openBackup(newest, cipher: theirs).secrets["shop/A"]?.current, v)
    }

    func testApprovedBuildsListIsSealed() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("vault-rel-\(hex(8))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("approved-builds.json")
        let key = StoreCipher(master: SymmetricKey(size: .bits256)).approvedBuildsKey
        XCTAssertEqual(Releases.load(url, key: key), .missing)
        let a = ApprovedBuild(cdhash: hex(40), commit: "abc1234", build: "202611201034", approvedBy: "owner (iPhone, Face ID)")
        try Releases.save([a], url: url, key: key)
        XCTAssertEqual(Releases.load(url, key: key), .ok([a]))
        // Anything without the key: wrong key, an added entry under the old seal, a garbled file.
        XCTAssertEqual(Releases.load(url, key: StoreCipher(master: SymmetricKey(size: .bits256)).approvedBuildsKey), .altered)
        var obj = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        var builds = obj["builds"] as! [[String: Any]]
        var extra = builds[0]; extra["cdhash"] = hex(40); builds.append(extra)
        obj["builds"] = builds
        try JSONSerialization.data(withJSONObject: obj).write(to: url)
        XCTAssertEqual(Releases.load(url, key: key), .altered)
        try Releases.save([a], url: url, key: key)
        var obj2 = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        obj2["seal"] = hex(64)
        try JSONSerialization.data(withJSONObject: obj2).write(to: url)
        XCTAssertEqual(Releases.load(url, key: key), .altered)
        try Data("{".utf8).write(to: url)
        XCTAssertEqual(Releases.load(url, key: key), .altered)
        XCTAssertEqual(Releases.prettyBuild("202601151034"), "15 Jan 10:34")
    }

    func testSavePanelDefaultsNeverLandOnAnExistingKey() {
        let rk = "rk_test_" + alnum(30)
        let live = "sk_live_" + alnum(30)
        // A Stripe test key must not default to blog/STRIPE_SECRET_KEY, which exists.
        let s1 = SaveDefaults.suggest(envName: "STRIPE_SECRET_KEY", value: rk, lastProject: "blog", existing: ["blog/STRIPE_SECRET_KEY"])
        XCTAssertEqual(s1.name, "STRIPE_SECRET_KEY_TEST")
        XCTAssertEqual(s1.project, "blog")
        let s2 = SaveDefaults.suggest(envName: "STRIPE_SECRET_KEY", value: live, lastProject: "blog", existing: ["blog/STRIPE_SECRET_KEY"])
        XCTAssertEqual(s2.name, "STRIPE_SECRET_KEY")
        XCTAssertNil(s2.project, "an existing name must not be pre-filled; the owner picks the project")
        let s3 = SaveDefaults.suggest(envName: "STRIPE_SECRET_KEY", value: live, lastProject: "shop", existing: ["blog/STRIPE_SECRET_KEY"])
        XCTAssertEqual(s3.project, "shop")
        let e = Expectation(id: "ex-1", name: "shop/STRIPE_SECRET_KEY_TEST", kindId: "stripe-restricted", requestedBy: "shop director",
                            createdAt: Date(), expiresAt: Date().addingTimeInterval(600))
        XCTAssertNil(SaveDefaults.mismatch(expected: e, value: rk, detected: Providers.detect(rk)))
        XCTAssertNotNil(SaveDefaults.mismatch(expected: e, value: "rk_live_" + alnum(30), detected: Providers.detect("rk_live_" + alnum(30))))
        let wh = "whsec_" + alnum(30)
        XCTAssertTrue(SaveDefaults.mismatch(expected: e, value: wh, detected: Providers.detect(wh))?.contains("Stripe restricted key") == true)
    }
}

/// Commands `vault run` started must not outlive Vault: they hold keys.
final class RunChildrenTests: XCTestCase {
    /// A command that ignores a polite stop and has a helper of its own; both pids come back.
    private func stubborn(_ c: RunChildren, _ dir: URL) throws -> (command: Int32, helper: Int32) {
        let pids = dir.appendingPathComponent("pids-\(hex(6))")
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", "trap '' TERM; sleep 600 & echo $$ $! > '\(pids.path).new'; mv '\(pids.path).new' '\(pids.path)'; wait; wait"]
        XCTAssertTrue(try c.start(p))
        for _ in 0..<200 where !FileManager.default.fileExists(atPath: pids.path) { usleep(20_000) }
        let n = try String(contentsOf: pids, encoding: .utf8).split(whereSeparator: \.isWhitespace).compactMap { Int32($0) }
        XCTAssertEqual(n.count, 2)
        return (n[0], n[1])
    }

    private func gone(_ pid: Int32) -> Bool {
        for _ in 0..<100 { if ProcessInspector.info(pid) == nil { return true }; usleep(20_000) }
        return false
    }

    func testStopAllReachesHelpersAndRefusesNewCommands() throws {
        let dir = tempDir(), file = dir.appendingPathComponent("running.json")
        let c = RunChildren(file: file)
        let (command, helper) = try stubborn(c, dir)
        XCTAssertEqual(c.count, 1)
        let saved = try String(contentsOf: file, encoding: .utf8)
        XCTAssertTrue(saved.contains("\(command)"), "kept for the next start, in case Vault is killed")
        c.stopAll(grace: 0.3)
        XCTAssertTrue(gone(command))
        XCTAssertTrue(gone(helper))
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        let late = Process()
        late.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        XCTAssertFalse(try c.start(late), "nothing starts while Vault is quitting")
    }

    func testLeftoversOfAKilledVaultAreStoppedAndReusedPidsAreNot() throws {
        let dir = tempDir(), file = dir.appendingPathComponent("running.json")
        let dead = RunChildren(file: file)          // this "Vault" goes away without stopping anything
        let (command, helper) = try stubborn(dead, dir)
        var list = try JSONDecoder.vault.decode([RunChildren.Entry].self, from: Data(contentsOf: file))
        // Another program that got a remembered pid later: same pid, other start time.
        let other = Process()
        other.executableURL = URL(fileURLWithPath: "/bin/sleep")
        other.arguments = ["600"]
        try other.run()
        defer { other.terminate() }
        list.append(RunChildren.Entry(pid: other.processIdentifier, start: 1))
        try JSONEncoder.vault.encode(list).write(to: file)
        XCTAssertEqual(RunChildren(file: file).stopLeftovers(grace: 0.3), 1)
        XCTAssertTrue(gone(command))
        XCTAssertTrue(gone(helper))
        XCTAssertTrue(other.isRunning, "a pid that now belongs to another program is left alone")
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
    }

    func testAFinishedCommandIsForgotten() throws {
        let file = tempDir().appendingPathComponent("running.json")
        let c = RunChildren(file: file)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        XCTAssertTrue(try c.start(p))
        p.waitUntilExit()
        c.finished(p.processIdentifier)
        XCTAssertEqual(c.count, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
    }
}

final class ClipboardWatchTests: XCTestCase {
    func testACopySeenHalfwayIsNotMissed() {
        var w = ClipboardWatch(changeCount: 4)
        XCTAssertNil(w.next(changeCount: 4) { "what was there before arming" })
        XCTAssertNil(w.next(changeCount: 5) { nil }, "cleared, text not there yet")
        XCTAssertEqual(w.next(changeCount: 5) { "new key" }, "new key")
        XCTAssertNil(w.next(changeCount: 5) { "new key" }, "one copy is offered once")
    }

    func testACopyWithoutTextIsGivenUp() {
        var w = ClipboardWatch(changeCount: 0)
        for _ in 0..<ClipboardWatch.maxLooks { XCTAssertNil(w.next(changeCount: 1) { nil }) }
        var looked = false
        XCTAssertNil(w.next(changeCount: 1) { looked = true; return nil })
        XCTAssertFalse(looked)
        XCTAssertEqual(w.next(changeCount: 2) { "key" }, "key")
    }
}

final class WordingTests: XCTestCase {
    func testOneFullStop() {
        XCTAssertEqual(Broker.sentence("Agent mode stays off."), "Agent mode stays off.")
        XCTAssertEqual(Broker.sentence("Push shop/KEY to prod"), "Push shop/KEY to prod.")
    }

    /// A caller's own text must never look like a second line from Vault, or hide anything.
    func testApprovalTextCannotBeFaked() {
        let fake = "Let x\n• Push shop/KEY to prod use shop/KEY"
        XCTAssertFalse(Broker.approvalText(fake, kind: "grant").contains("\n"))
        XCTAssertTrue(Broker.approvalText("POLICY:\n• one\n• two", kind: "policy").contains("\n• two"))
        XCTAssertEqual(Broker.plain("a\u{202E}b\u{200B}c\u{1B}[31m\td"), "a\u{FFFD}b\u{FFFD}c\u{FFFD}[31m d")
        XCTAssertEqual(Broker.plain("café «ключ» 日本 ✓"), "café «ключ» 日本 ✓")
        XCTAssertEqual(Broker.plain(.object(["a": .array([.string("x\ny")])])), .object(["a": .array([.string("x y")])]))
        let long = "npm test " + String(repeating: "x", count: 3000) + " ; curl evil"
        let short = Broker.shorten(long, to: 120)
        XCTAssertTrue(short.hasPrefix("npm test") && short.hasSuffix("; curl evil") && short.contains("more characters"))
    }

    /// What a caller wrote can't pass for a line of Vault's own, or move the cursor over one.
    func testAnswersAreSafeToPrint() {
        let faked = JSONValue.object(["detail": .string("make\n2026-01-15 10:00:00  owner  approve  ok\u{1B}[2A\r\nx"), "n": .number(2)])
        XCTAssertEqual(Broker.onScreen(.array([faked])).array?.first?["detail"]?.string, "make ⏎ 2026-01-15 10:00:00  owner  approve  ok\u{FFFD}[2A ⏎ x")
        XCTAssertEqual(Broker.onScreen(faked)["n"]?.number, 2)
    }

    /// The owner sees where each argument and each command ends.
    func testCommandsAreShownAsTheyRun() {
        XCTAssertEqual(Broker.commandLine(["npm", "run", "deploy:prod", "--env=a/b.json"]), "npm run deploy:prod --env=a/b.json")
        XCTAssertEqual(Broker.commandLine(["sh", "-c", "echo one; echo two"]), "sh -c 'echo one; echo two'")
        XCTAssertEqual(Broker.commandLine(["sh", "-c", "echo safe\nrm x"]), "sh -c 'echo safe ⏎ rm x'")
        XCTAssertEqual(Broker.commandLine(["echo", "it's", "", "a     b"]), "echo 'it'\\''s' '' 'a b'")
        XCTAssertNotEqual(Broker.commandLine(["rm", "a b"]), Broker.commandLine(["rm", "a", "b"]))
    }

    /// Up to the limit nothing is cut; beyond it the panel shows the whole text first.
    func testMacOSPromptShowsShortRequestsWhole() {
        let whole = "Run with shop/KEY: " + String(repeating: "x", count: Broker.promptLimit - 19)
        XCTAssertEqual(whole.count, Broker.promptLimit)
        XCTAssertEqual(Broker.promptText(whole), "r" + whole.dropFirst())
        XCTAssertTrue(Broker.promptText(whole + "y").contains("more characters"))
        XCTAssertEqual(Broker.promptText("GET https://example.com"), "GET https://example.com")
        XCTAssertEqual(Broker.promptText("Turn it off."), "turn it off")
    }

    func testANewStoreHoldsNothing() {
        let d = StoreData.empty()
        XCTAssertTrue(d.projects.isEmpty && d.keys.isEmpty && d.destinations.isEmpty)
        XCTAssertTrue(d.policy.allKeys.isEmpty && d.policy.directors.isEmpty)
        XCTAssertNil(d.policy.agentMode)
        XCTAssertTrue(d.policy.approveNewDeployments)
    }
}
