# Credential Rotation Checklist

Treat any real credential committed to Git (even in a private repository or later removed from `HEAD`) as compromised. Rotate **before** or **immediately alongside** removing it from source control.

## Universal Rotation Sequence

1. **Generate a replacement credential** in the provider's console or secret manager with least-privilege scopes.
2. **Deploy the new credential** to runtime secret stores (CI/CD secrets, cloud secret manager, local untracked `.env`).
3. **Verify production and CI traffic** succeeds using the new credential.
4. **Revoke/delete the exposed credential** immediately and check provider audit logs for unauthorized usage.
5. **Purge from active source & harden `.gitignore`**:
   - Untrack committed `.env` files: `git rm --cached .env`
   - Ensure `.gitignore` blocks `.env` and `.env.*` (allowing `!.env.example`)
   - Re-run `check_secrets` (or `repo-doctor . --no-network`) to confirm `PASS`.

## Provider-Specific Quick Reference

| Pattern Prefix | Provider | Rotation Action | Audit / Verification |
| :--- | :--- | :--- | :--- |
| `AKIA...` | AWS IAM Access Key | IAM -> Users -> Security credentials -> Create new access key -> Update callers -> Deactivate & Delete old key. | Check AWS CloudTrail for unexpected API calls using the old key ID. |
| `ghp_`, `gho_`, `github_pat_` | GitHub Token | GitHub Settings -> Developer settings -> Personal access tokens -> Revoke compromised token and issue a fine-grained replacement. | Review GitHub Security Log for unknown clones, releases, or token uses. |
| `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-` | Slack Token | Slack App Management -> OAuth & Permissions / App-Level Tokens -> Regenerate or revoke token; reinstall app if required. | Review Slack Workspace Audit Logs / app activity. |
| `sk_live_...` | Stripe Live Secret Key | Stripe Dashboard -> Developers -> API keys -> Roll key (use rolling expiry only during brief cutover, then expire immediately). | Inspect Stripe Events & API Logs for unfamiliar charges or customer exports. |
| `-----BEGIN ... PRIVATE KEY-----` | SSH / TLS / Signing Key | Generate a fresh keypair (`ssh-keygen` / CA reissue), replace public keys or certificates everywhere, revoke old cert/key. | Remove old public key from `authorized_keys`, deploy keys, and Git hosting accounts. |
| High-entropy `API_KEY` / `SECRET` / `PASSWORD` | Custom / Database / Third-Party | Rotate password or API secret at the backing service, update runtime vault/environment, and revoke the old credential. | Inspect database/service auth logs from the commit timestamp onward. |

## Optional Git History Cleanup (Maintainer-Approved Only)

Rotating the credential is what neutralizes risk. Only rewrite Git history when policy requires scrubbing historical commits and all collaborators coordinate:

- Coordinate a freeze window with maintainers.
- Use `git filter-repo` (never blindly via an automated agent) to scrub the sensitive path or string.
- Force-push protected branches only with explicit maintainer sign-off and notify contributors to re-clone.
