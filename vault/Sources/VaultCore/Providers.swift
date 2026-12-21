import Foundation

/// One kind of key from one provider: where to mint it, how to recognise it, how agents use it.
public struct ProviderKind: Codable, Equatable {
    public var id: String
    public var provider: String
    public var displayName: String
    public var envName: String
    /// Regex the whole value must match. Used for auto-detect (if `detect`) and armed capture.
    public var pattern: String?
    /// Auto-detect from a pasted value. Off for patterns too generic to trust (plain hex).
    public var detect: Bool
    /// Known public prefix of the value (shown in hints).
    public var prefix: String?
    /// Exact dashboard page to create one.
    public var mintURL: String
    /// Where to revoke an old one (if different).
    public var revokeURL: String?
    /// One line on what to click.
    public var steps: String
    public var agentUseDefault: Bool
    public var allowedHosts: [String]
    public var httpAuth: String?
    /// `cloudflare` / `openrouter` when Vault can mint through the provider's API.
    public var mintAPI: String?
    /// Keys of this kind stop working after this many days (set as the key's expiry when saved).
    public var expiresDays: Int? = nil
}

/// URLs checked in November 2026. Edit here when a provider moves a page.
public enum Providers {
    public static let all: [ProviderKind] = [
        k("openrouter", "OpenRouter", "OpenRouter API key", "OPENROUTER_API_KEY",
          #"sk-or-v1-[A-Za-z0-9]{40,}"#, true, "sk-or-v1-",
          "https://openrouter.ai/settings/keys", nil,
          "Create Key → name it → Create → Copy", true, ["openrouter.ai"], "header:Authorization:Bearer {}", "openrouter"),
        k("openrouter-management", "OpenRouter", "OpenRouter management key", "OPENROUTER_MANAGEMENT_KEY",
          #"sk-or-v1-[A-Za-z0-9]{40,}"#, false, "sk-or-v1-",
          "https://openrouter.ai/settings/management-keys", nil,
          "Create a management key (lets Vault mint OpenRouter keys for you) → Copy", false, ["openrouter.ai"], "header:Authorization:Bearer {}", nil),
        k("anthropic", "Anthropic", "Anthropic API key", "ANTHROPIC_API_KEY",
          #"sk-ant-api\d\d-[A-Za-z0-9_\-]{60,}"#, true, "sk-ant-api",
          "https://platform.claude.com/settings/keys", nil,
          "Create Key → pick the workspace → Add → Copy", true, ["api.anthropic.com"], "header:x-api-key:{}", nil),
        k("openai", "OpenAI", "OpenAI API key", "OPENAI_API_KEY",
          #"sk-(proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}"#, true, "sk-",
          "https://platform.openai.com/api-keys", nil,
          "Create new secret key → pick the project → Create → Copy", true, ["api.openai.com"], "header:Authorization:Bearer {}", nil),
        k("gemini", "Google", "Gemini API key", "GEMINI_API_KEY",
          #"AIza[0-9A-Za-z_\-]{35}"#, true, "AIza",
          "https://aistudio.google.com/apikey", nil,
          "Create API key → pick the Cloud project → Copy", true, ["generativelanguage.googleapis.com"], "header:x-goog-api-key:{}", nil),
        k("google-oauth-secret", "Google", "Google OAuth client secret", "GOOGLE_CLIENT_SECRET",
          #"GOCSPX-[A-Za-z0-9_\-]{20,}"#, true, "GOCSPX-",
          "https://console.cloud.google.com/auth/clients", nil,
          "Pick the project → Create client (Web application) → add the redirect URI → Create → copy the secret (shown once)", false, [], nil, nil),
        k("google-oauth-id", "Google", "Google OAuth client ID", "GOOGLE_CLIENT_ID",
          #"[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com"#, true, nil,
          "https://console.cloud.google.com/auth/clients", nil,
          "Copy the Client ID from the client's page", false, [], nil, nil),
        k("github-pat", "GitHub", "GitHub token", "GITHUB_TOKEN",
          #"(github_pat_[A-Za-z0-9_]{50,}|gh[pousr]_[A-Za-z0-9]{36,})"#, true, "github_pat_",
          "https://github.com/settings/personal-access-tokens/new", "https://github.com/settings/personal-access-tokens",
          "Name it, pick the repositories and permissions, set an expiry → Generate → Copy", false, ["api.github.com"], "header:Authorization:Bearer {}", nil),
        k("github-oauth-secret", "GitHub", "GitHub OAuth app client secret", "GITHUB_CLIENT_SECRET",
          #"[a-f0-9]{40}"#, false, nil,
          "https://github.com/settings/developers", nil,
          "OAuth Apps → the app → Generate a new client secret → Copy (shown once)", false, [], nil, nil),
        k("stripe-secret", "Stripe", "Stripe secret key", "STRIPE_SECRET_KEY",
          #"sk_(live|test)_[A-Za-z0-9]{24,}"#, true, "sk_",
          "https://dashboard.stripe.com/apikeys", nil,
          "Reveal or roll the secret key (test mode: dashboard.stripe.com/test/apikeys) → Copy", false, ["api.stripe.com"], "header:Authorization:Bearer {}", nil),
        k("stripe-restricted", "Stripe", "Stripe restricted key", "STRIPE_SECRET_KEY",
          #"rk_(live|test)_[A-Za-z0-9]{24,}"#, true, "rk_",
          "https://dashboard.stripe.com/apikeys/create", nil,
          "Name it, choose only the permissions it needs → Create key → Copy", false, ["api.stripe.com"], "header:Authorization:Bearer {}", nil),
        k("stripe-webhook", "Stripe", "Stripe webhook signing secret", "STRIPE_WEBHOOK_SECRET",
          #"whsec_[A-Za-z0-9+/=]{24,}"#, true, "whsec_",
          "https://dashboard.stripe.com/webhooks", nil,
          "Add endpoint (or open one) → Signing secret → Reveal → Copy", false, [], nil, nil),
        k("cloudflare-api-token", "Cloudflare", "Cloudflare API token", "CLOUDFLARE_API_TOKEN",
          #"[A-Za-z0-9_\-]{40,}"#, false, nil,
          "https://dash.cloudflare.com/profile/api-tokens", nil,
          "Create Token → template (e.g. Edit Cloudflare Workers) → scope to the account → Create → Copy", false, ["api.cloudflare.com"], "header:Authorization:Bearer {}", "cloudflare"),
        k("cloudflare-token-minter", "Cloudflare", "Cloudflare token-minting token", "CLOUDFLARE_TOKEN_MINTER",
          #"[A-Za-z0-9_\-]{40,}"#, false, nil,
          "https://dash.cloudflare.com/profile/api-tokens", nil,
          "Create Token → Create Additional Tokens template → Create → Copy (lets Vault mint Cloudflare tokens for you)", false, ["api.cloudflare.com"], "header:Authorization:Bearer {}", nil),
        k("turnstile-secret", "Cloudflare", "Turnstile secret key", "TURNSTILE_SECRET_KEY",
          #"0x4AAAAAAA[A-Za-z0-9_\-]{20,}"#, true, "0x4AAAAAAA",
          "https://dash.cloudflare.com/?to=/:account/turnstile", nil,
          "Add widget (or open one) → Secret key → Copy", false, ["challenges.cloudflare.com"], nil, nil),
        k("r2-access-key-id", "Cloudflare", "R2 access key ID", "R2_ACCESS_KEY_ID",
          #"[a-f0-9]{32}"#, false, nil,
          "https://dash.cloudflare.com/?to=/:account/r2/api-tokens", nil,
          "Create API token → permissions + buckets → Create → copy the Access Key ID", false, [], nil, nil),
        k("r2-secret-access-key", "Cloudflare", "R2 secret access key", "R2_SECRET_ACCESS_KEY",
          #"[a-f0-9]{64}"#, false, nil,
          "https://dash.cloudflare.com/?to=/:account/r2/api-tokens", nil,
          "Same page → copy the Secret Access Key (shown once)", false, [], nil, nil),
        k("modal-token-id", "Modal", "Modal token ID", "MODAL_TOKEN_ID",
          #"ak-[A-Za-z0-9]{16,}"#, true, "ak-",
          "https://modal.com/settings/tokens", nil,
          "New Token → copy the token ID (then the secret)", true, ["api.modal.com"], nil, nil),
        k("modal-token-secret", "Modal", "Modal token secret", "MODAL_TOKEN_SECRET",
          #"as-[A-Za-z0-9]{16,}"#, true, "as-",
          "https://modal.com/settings/tokens", nil,
          "Same dialog → copy the token secret", true, ["api.modal.com"], nil, nil),
        k("epidemic-sound", "Epidemic Sound", "Epidemic Sound API key", "EPIDEMIC_SOUND_API_KEY",
          nil, false, nil,
          "https://developers.epidemicsound.com/", nil,
          "Developer Portal → Authentication settings → API keys → Generate → Copy", true,
          ["partner-content-api.epidemicsound.com", ".epidemicsound.com"], "header:Authorization:Bearer {}", nil),
        {
            var e = k("epidemic-sound-mcp", "Epidemic Sound", "Epidemic Sound MCP key", "EPIDEMIC_SOUND_MCP_KEY",
                      nil, false, nil,
                      "https://www.epidemicsound.com/account/", nil,
                      "Account → API keys → create a key (for the MCP server; valid one year) → Copy. Not the Developer Portal key.", true,
                      [".epidemicsound.com"], "header:Authorization:Bearer {}", nil)
            e.expiresDays = 365
            return e
        }(),
        k("elevenlabs", "ElevenLabs", "ElevenLabs API key", "ELEVENLABS_API_KEY",
          #"sk_[a-f0-9]{40,}"#, true, "sk_",
          "https://elevenlabs.io/app/settings/api-keys", nil,
          "Create API Key → name, permissions, expiry → Create → Copy (shown once)", true, ["api.elevenlabs.io"], "header:xi-api-key:{}", nil),
        k("resend", "Resend", "Resend API key", "RESEND_API_KEY",
          #"re_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}"#, true, "re_",
          "https://resend.com/api-keys", nil,
          "Create API Key → Sending access, pick the domain → Add → Copy", false, ["api.resend.com"], "header:Authorization:Bearer {}", nil),
        k("huggingface", "Hugging Face", "Hugging Face token", "HF_TOKEN",
          #"hf_[A-Za-z0-9]{30,}"#, true, "hf_",
          "https://huggingface.co/settings/tokens/new", nil,
          "Fine-grained (or Read) → name → Create token → Copy", true, ["huggingface.co", ".huggingface.co"], "header:Authorization:Bearer {}", nil),
        k("runpod", "RunPod", "RunPod API key", "RUNPOD_API_KEY",
          #"rpa_[A-Za-z0-9]{30,}"#, true, "rpa_",
          "https://console.runpod.io/user/settings", nil,
          "API Keys → Create API Key → Copy", true, ["api.runpod.io", "rest.runpod.io", "api.runpod.ai"], "header:Authorization:Bearer {}", nil),
        k("discord-bot", "Discord", "Discord bot token", "DISCORD_TOKEN",
          #"[A-Za-z0-9_\-]{24,}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,}"#, true, nil,
          "https://discord.com/developers/applications", nil,
          "The application → Bot → Reset Token → Copy", false, ["discord.com"], "header:Authorization:Bot {}", nil),
        k("supabase-secret", "Supabase", "Supabase secret key", "SUPABASE_SECRET_KEY",
          #"sb_secret_[A-Za-z0-9_\-]{20,}"#, true, "sb_secret_",
          "https://supabase.com/dashboard/project/_/settings/api-keys", nil,
          "Pick the project → API Keys → Secret keys → Add new / Copy", false, [".supabase.co"], "header:apikey:{}", nil),
        k("clerk-secret", "Clerk", "Clerk secret key", "CLERK_SECRET_KEY",
          #"sk_(live|test)_[A-Za-z0-9]{40,60}"#, false, "sk_",
          "https://dashboard.clerk.com/last-active?path=api-keys", nil,
          "API keys → Secret keys → Copy", false, ["api.clerk.com"], "header:Authorization:Bearer {}", nil),
        k("fal", "fal", "fal.ai key", "FAL_KEY",
          #"[0-9a-f\-]{36}:[0-9a-f]{32}"#, true, nil,
          "https://fal.ai/dashboard/keys", nil,
          "Add key → API scope → Create → Copy", true, ["fal.run", ".fal.run", "queue.fal.run", "rest.alpha.fal.ai"], "header:Authorization:Key {}", nil),
        k("aws-access-key-id", "AWS", "AWS access key ID", "AWS_ACCESS_KEY_ID",
          #"(AKIA|ASIA)[0-9A-Z]{16}"#, true, "AKIA",
          "https://console.aws.amazon.com/iam/home#/security_credentials", nil,
          "Create access key → copy the ID (and the secret: save it as AWS_SECRET_ACCESS_KEY)", false, [], nil, nil),
        k("aws-secret-access-key", "AWS", "AWS secret access key", "AWS_SECRET_ACCESS_KEY",
          #"[A-Za-z0-9/+=]{40}"#, false, nil,
          "https://console.aws.amazon.com/iam/home#/security_credentials", nil,
          "Same dialog → copy the secret access key (shown once)", false, [], nil, nil),
        k("slack", "Slack", "Slack token", "SLACK_BOT_TOKEN",
          #"xox[abposr]-[A-Za-z0-9\-]{10,}"#, true, "xox",
          "https://api.slack.com/apps", nil,
          "The app → OAuth & Permissions → copy the token", false, ["slack.com"], "header:Authorization:Bearer {}", nil),
        k("npm", "npm", "npm token", "NPM_TOKEN",
          #"npm_[A-Za-z0-9]{36}"#, true, "npm_",
          "https://www.npmjs.com/settings/~/tokens/granular-access-tokens/new", nil,
          "Generate New Token → Granular → scope it → Generate → Copy", false, ["registry.npmjs.org"], "header:Authorization:Bearer {}", nil),
        k("sendgrid", "SendGrid", "SendGrid API key", "SENDGRID_API_KEY",
          #"SG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}"#, true, "SG.",
          "https://app.sendgrid.com/settings/api_keys", nil,
          "Create API Key → Restricted → Create & View → Copy", false, ["api.sendgrid.com"], "header:Authorization:Bearer {}", nil),
        k("google-service-account", "Google", "Google service-account key file", "GOOGLE_APPLICATION_CREDENTIALS",
          nil, false, nil,
          "https://console.cloud.google.com/iam-admin/serviceaccounts", nil,
          "The service account → Keys → Add key → JSON (downloads a file: drag it onto Vault or `vault add NAME --file`)", false, [], nil, nil),
        k("google-oauth-client-json", "Google", "Google OAuth client file", "GOOGLE_OAUTH_CLIENT_JSON",
          nil, false, nil,
          "https://console.cloud.google.com/auth/clients", nil,
          "The client → Download JSON", false, [], nil, nil),
        k("pem-private-key", "Generic", "Private key (PEM)", "PRIVATE_KEY",
          nil, false, nil, "about:blank", nil, "", false, [], nil, nil),
        k("recovery-codes", "Generic", "Recovery / backup codes", "RECOVERY_CODES",
          nil, false, nil, "about:blank", nil, "", false, [], nil, nil),
    ]

    static func k(_ id: String, _ provider: String, _ display: String, _ env: String, _ pattern: String?,
                  _ detect: Bool, _ prefix: String?, _ mint: String, _ revoke: String?, _ steps: String,
                  _ agentUse: Bool, _ hosts: [String], _ auth: String?, _ mintAPI: String?) -> ProviderKind {
        ProviderKind(id: id, provider: provider, displayName: display, envName: env, pattern: pattern,
                     detect: detect, prefix: prefix, mintURL: mint, revokeURL: revoke, steps: steps,
                     agentUseDefault: agentUse, allowedHosts: hosts, httpAuth: auth, mintAPI: mintAPI)
    }

    public static func kind(_ id: String) -> ProviderKind? {
        if let exact = all.first(where: { $0.id == id }) { return exact }
        let lower = id.lowercased()
        return all.first { $0.provider.lowercased().replacingOccurrences(of: " ", with: "-") == lower }
    }

    public static func matches(_ kind: ProviderKind, _ value: String) -> Bool {
        guard let p = kind.pattern else { return true }
        return value.range(of: "^(?:\(p))$", options: .regularExpression) != nil
    }

    /// Best guess at what a pasted value is. Only kinds with `detect` take part.
    public static func detect(_ value: String) -> ProviderKind? {
        all.first { $0.detect && $0.pattern != nil && matches($0, value) }
    }

    /// Kinds whose (non-detecting) pattern fits: shown as suggestions for an ambiguous value.
    public static func candidates(_ value: String) -> [ProviderKind] {
        all.filter { !$0.detect && $0.pattern != nil && matches($0, value) }
    }

    /// Something that looks like a credential at all (for armed capture with no pattern):
    /// one line, no spaces, long enough.
    public static func looksLikeToken(_ value: String) -> Bool {
        value.count >= 16 && value.count <= 8192 && !value.contains(where: { $0.isWhitespace })
    }

    /// `sk-or-v1-…a1b2`. Only for long values, so a short password never shows its tail.
    public static func hint(for value: String, kind: ProviderKind?) -> String? {
        guard value.count >= 20 else { return nil }
        let prefix = kind?.prefix.flatMap { value.hasPrefix($0) ? $0 : nil } ?? ""
        return "\(prefix)…\(value.suffix(4))"
    }
}

/// What the ⌃⌥⌘V panel starts with. Never the name of a key that exists: with the last project and
/// the detected name filled in, one press of Return would replace that key.
public enum SaveDefaults {
    /// "_TEST" for values whose prefix says test mode (Stripe/Clerk style), else nil.
    public static func testSuffix(_ value: String) -> String? {
        let v = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return ["sk_test_", "rk_test_", "pk_test_"].contains(where: { v.hasPrefix($0) }) ? "_TEST" : nil
    }

    /// Never a name that already exists: if the obvious one does, the project is left empty so
    /// the owner picks it.
    public static func suggest(envName: String?, value: String, lastProject: String?, existing: Set<String>) -> (name: String, project: String?) {
        var name = envName ?? ""
        if !name.isEmpty, let s = testSuffix(value), !name.hasSuffix(s) { name += s }
        guard let p = lastProject, !name.isEmpty else { return (name, lastProject) }
        return existing.contains("\(p)/\(name)") ? (name, nil) : (name, p)
    }
}
