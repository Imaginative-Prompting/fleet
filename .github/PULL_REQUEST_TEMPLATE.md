## Summary

<!-- Briefly describe what this pull request changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] Feature / improvement
- [ ] Documentation
- [ ] Tests / tooling

## Verification

<!-- List the exact commands you ran (always using an isolated FLEET_STATE_DIR). -->

```sh
TMP_STATE="$(mktemp -d)"
FLEET_STATE_DIR="$TMP_STATE" python3 -m unittest discover -s tests -p 'test_*.py'
node tests/test_markdown.mjs
rm -rf "$TMP_STATE"
```

## Checklist

- [ ] Zero third-party runtime dependencies added (`fleetd/` stays stdlib Python 3; `web/` stays vanilla ES modules)
- [ ] Security invariants preserved (no weakening of `is_agent_caller()`, loopback kernel checks, HTTP CSRF/Host guards, WebAuthn step-up, Vault secret isolation, or One Tap focus/logging containment)
- [ ] Failing-first tests added or updated for behavior changes
- [ ] No real keys, tokens, emails, Tailscale hostnames/IPs, or personal paths in code, docs, fixtures, or tests
- [ ] Documentation (`README.md`, `docs/`, `CHANGELOG.md`) updated if user-facing behavior changed
