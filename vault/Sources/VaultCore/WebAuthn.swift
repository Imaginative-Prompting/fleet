import CryptoKit
import Foundation

/// A phone passkey the owner trusted on the Mac (Touch ID). Vault keeps its own copy of the public key,
/// so a changed file elsewhere (Fleet's passkeys.json) cannot swap it.
public struct TrustedPasskey: Codable, Equatable {
    public var credentialId: String          // base64url
    public var label: String
    public var rpId: String
    public var origin: String
    public var publicKeyPEM: String          // SPKI, P-256
    public var signCount: Int
    public var trustedAt: Date
}

/// What the phone sends back: a WebAuthn assertion over Vault's challenge.
public struct PhoneProof: Codable {
    public var version: Int
    /// "approve" or "deny". Optional on the wire: the action is inside the signed challenge either
    /// way, so a deny proof can never pass as an approval.
    public var action: String?
    public var approvalId: String
    public var summarySha256: String
    public var nonce: String
    public var credentialId: String
    public var clientDataJSON: String        // base64url
    public var authenticatorData: String     // base64url
    public var signature: String             // base64url, DER
}

/// A single-use challenge for one approval's exact text.
public struct ApprovalChallenge: Codable {
    public var id: String
    public var action: String
    public var summary: String
    public var summarySha256: String
    public var nonce: String
    public var challenge: String             // base64url of the 32 challenge bytes
    public var expiresAt: Double
    public var rpId: String
    public var origin: String
    public var credentialIds: [String]
    public var phoneOK: Bool
}

public enum WebAuthn {
    public static let challengeSeconds: Double = 120

    public static func b64url(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .trimmingCharacters(in: CharacterSet(charactersIn: "="))
    }

    public static func fromB64url(_ s: String) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }

    public static func sha256Hex(_ s: String) -> String {
        SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// challenge = SHA256("vault-<approve|deny>-v1\n" + id + "\n" + summarySha256 + "\n" + nonce)
    public static func challengeBytes(action: String, id: String, summarySha256: String, nonce: String) -> Data {
        Data(SHA256.hash(data: Data("vault-\(action)-v1\n\(id)\n\(summarySha256)\n\(nonce)".utf8)))
    }

    /// A P-256 public key from SPKI PEM with any line wrapping (Fleet writes 76-character lines,
    /// which CryptoKit's strict PEM parser rejects), via the DER inside.
    public static func publicKey(fromPEM pem: String) throws -> P256.Signing.PublicKey {
        if let k = try? P256.Signing.PublicKey(pemRepresentation: pem) { return k }
        let body = pem.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("-----") }.joined()
        guard let der = Data(base64Encoded: body) else { throw Failure.bad("public key is not base64") }
        return try P256.Signing.PublicKey(derRepresentation: der)
    }

    public enum Failure: Error, CustomStringConvertible {
        case bad(String)
        public var description: String { if case .bad(let s) = self { return s }; return "invalid" }
    }

    /// Verify an assertion. Returns the authenticator's sign count.
    public static func verify(_ p: PhoneProof, expectedChallenge: Data, key: TrustedPasskey) throws -> Int {
        guard p.version == 1 else { throw Failure.bad("unknown proof version") }
        guard p.credentialId == key.credentialId else { throw Failure.bad("not the trusted passkey") }
        guard let cdj = fromB64url(p.clientDataJSON), let auth = fromB64url(p.authenticatorData),
              let sig = fromB64url(p.signature) else { throw Failure.bad("proof is not valid base64url") }
        guard let cd = try? JSONSerialization.jsonObject(with: cdj) as? [String: Any] else { throw Failure.bad("clientDataJSON unreadable") }
        guard cd["type"] as? String == "webauthn.get" else { throw Failure.bad("not an authentication (webauthn.get)") }
        guard cd["origin"] as? String == key.origin else { throw Failure.bad("wrong origin") }
        guard let ch = cd["challenge"] as? String, fromB64url(ch) == expectedChallenge else {
            throw Failure.bad("the proof is for a different approval or text")
        }
        guard auth.count >= 37 else { throw Failure.bad("authenticator data too short") }
        let rpIdHash = auth.prefix(32)
        guard rpIdHash == Data(SHA256.hash(data: Data(key.rpId.utf8))) else { throw Failure.bad("wrong relying party") }
        let flags = auth[auth.startIndex + 32]
        guard flags & 0x01 != 0 else { throw Failure.bad("no user presence") }
        guard flags & 0x04 != 0 else { throw Failure.bad("not verified with Face ID / passcode (UV flag missing)") }
        let c = auth.subdata(in: (auth.startIndex + 33)..<(auth.startIndex + 37))
        let count = c.reduce(0) { ($0 << 8) | Int($1) }
        if count > 0 || key.signCount > 0, count <= key.signCount {
            throw Failure.bad("signature counter went backwards (possible cloned key)")
        }
        let pub: P256.Signing.PublicKey
        do { pub = try publicKey(fromPEM: key.publicKeyPEM) } catch { throw Failure.bad("trusted key unreadable") }
        guard let ecdsa = try? P256.Signing.ECDSASignature(derRepresentation: sig) else { throw Failure.bad("signature is not DER") }
        var signed = auth
        signed.append(Data(SHA256.hash(data: cdj)))
        guard pub.isValidSignature(ecdsa, for: signed) else { throw Failure.bad("signature does not verify") }
        return count
    }
}
