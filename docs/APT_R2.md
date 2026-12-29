# Signed LogLens AI APT repository on Cloudflare R2

This channel publishes an **existing public stable release**. It does not
rebuild packages, change versions, overwrite a different package with the
same version, create tags, or republish PyPI or Docker. Cloudsmith is no
longer triggered by the release workflows.

## One-time Cloudflare configuration

- Create a Standard storage bucket named `loglensai-packages`.
- Create a bucket-scoped R2 Object Read & Write API token. Keep its access key
  and secret private.
- Connect `packages.loglensai.com` under bucket Settings → Custom Domains.
  The domain must be in the same Cloudflare account. Do not change the
  authoritative DNS or existing website/mail records just to connect this
  bucket without planning a DNS migration. Do not use r2.dev as a production
  endpoint. Public downloads must be accessible without credentials.
- Use Standard storage to qualify for the applicable included usage; monitor
  R2 storage and operations separately. Exceeding included usage can cost
  money. Do not automatically delete existing releases to save space.

Set these eight **repository-level GitHub Actions secrets** (Settings → Secrets and variables → Actions → Secrets, not Variables):

| Secret | Value |
|---|---|
| R2_ACCOUNT_ID | Cloudflare R2 account ID (32 hexadecimal characters) |
| R2_BUCKET | loglensai-packages |
| R2_PUBLIC_URL | https://packages.loglensai.com |
| R2_ACCESS_KEY_ID | bucket-scoped access key ID |
| R2_SECRET_ACCESS_KEY | bucket-scoped secret access key |
| APT_SIGNING_FINGERPRINT | uppercase 40-hex-character fingerprint of the selected signing key |
| APT_SIGNING_PRIVATE_KEY | ASCII-armored private OpenPGP key (legacy APT_GPG_PRIVATE_KEY is accepted if the new name is absent) |
| APT_SIGNING_PASSPHRASE | passphrase matching the selected private key |

The account ID, bucket, URL and fingerprint are configuration values, not intrinsically confidential; this repository stores them as secrets for uniform configuration. Publish the **public** fingerprint separately for client trust. The optional non-secret switch `R2_APT_AUTO_PUBLISH` remains a repository variable; leave it unset until a manual publication and install succeed.

For the known bucket and custom domain, set the secrets with:

```bash
gh secret set R2_BUCKET --body loglensai-packages --repo LoglensAI/LogLens-AI
gh secret set R2_PUBLIC_URL --body https://packages.loglensai.com --repo LoglensAI/LogLens-AI
gh secret list --repo LoglensAI/LogLens-AI
```

Do not regenerate working R2 credentials just to move configuration from Variables to Secrets. If you already have `APT_GPG_PRIVATE_KEY`, the workflow can reuse it, provided the fingerprint and passphrase match and the key can sign. GitHub does not let you read an existing secret's value back. If you have the original key locally, select and verify its fingerprint; do not create a new key for an existing signed repository. If both private-key secret names are configured, the new name takes precedence.

## Create a dedicated APT signing key (one time)

Run in WSL or Linux with `gpg` and authenticated `gh`. The key is not an
existing Git commit-signing key. Keep its private backup securely offline.
Do not paste secrets into a terminal command, chat, issue, or commit.
If the keyring already exists, stop and reuse/back up the key; do not create a
different fingerprint on each release.

```bash
(
set -euo pipefail
export GNUPGHOME="$HOME/.local/share/loglens-apt-signing"
mkdir -p "$GNUPGHOME"
chmod 700 "$GNUPGHOME"
if gpg --batch --list-secret-keys --with-colons | grep -q '^sec:'; then
  echo "Signing key already exists; stop and reuse the existing key."
  exit 1
fi
read -rsp "New strong signing passphrase: " APT_PASS
echo
test -n "$APT_PASS"
gpg --batch --pinentry-mode loopback --passphrase-fd 3 \
  --quick-generate-key 'LogLens AI APT Repository <paras@loglensai.com>' rsa3072 sign 2y 3<<< "$APT_PASS"
FPR="$(gpg --batch --list-secret-keys --with-colons | awk -F: '$1=="fpr" {print $10; exit}')"
[[ "$FPR" =~ ^[0-9A-F]{40}$ ]]
gh secret set APT_SIGNING_FINGERPRINT --body "$FPR" --repo LoglensAI/LogLens-AI
gpg --batch --pinentry-mode loopback --passphrase-fd 3 --armor \
  --export-secret-keys "$FPR" 3<<< "$APT_PASS" \
  | gh secret set APT_SIGNING_PRIVATE_KEY --repo LoglensAI/LogLens-AI
printf '%s' "$APT_PASS" | gh secret set APT_SIGNING_PASSPHRASE --repo LoglensAI/LogLens-AI
unset APT_PASS
printf 'Public signing fingerprint: %s\n' "$FPR"
)
```

**Keep the existing signing key** for subsequent versions. The publisher
rejects a changed fingerprint on an established repository. Renew the
key before its two-year expiration; coordinate any key rotation with clients
rather than replacing their trusted key silently.

## First publish of v1.0.0

After this workflow is committed to main, the cloud domain is active and
all required secrets are set:

```bash
gh workflow run publish-apt-r2.yml --ref main -f version=1.0.0 --repo LoglensAI/LogLens-AI
gh run list --workflow publish-apt-r2.yml --repo LoglensAI/LogLens-AI --limit 5
```

Watch that new run, not the older release workflow. The job downloads
`loglens_1.0.0_amd64.deb` from the exact GitHub release, retains existing pool
packages, generates SHA256/SHA512 indexes and signed release metadata,
uploads immutable package/checksum objects first, uploads InRelease last,
then verifies public contents and runs a real isolated, signature-enforcing
APT update. No objects are automatically deleted. No existing version may be
overwritten with different bytes. Rerunning an identical version is safe.

After the first successful run, publish the **public signing fingerprint**
in the repository's installation documentation (an independent trust
channel for users). Check on a real Debian/Ubuntu amd64 machine. Only then
enable future automatic releases by setting:

```bash
gh variable set R2_APT_AUTO_PUBLISH --body true --repo LoglensAI/LogLens-AI
```

The automatic call runs after the public GitHub Release has been published.
It does not gate that release or PyPI, though a failed APT job will still
correctly mark the overall workflow as failed. Older failed Cloudsmith runs
must not be rerun to pick up these changes.

## Install after publication is verified

Fetch the key, inspect its fingerprint and verify it against the fingerprint
published separately by LogLens AI. Never use `trusted=yes` or disable
signature checking.

```bash
curl -fL https://packages.loglensai.com/apt/loglens-archive-keyring.gpg -o /tmp/loglens-archive-keyring.gpg
gpg --show-keys --with-fingerprint /tmp/loglens-archive-keyring.gpg
# Compare the fingerprint against the independently published LogLens AI fingerprint.
# Continue only if it matches.
sudo install -D -m 0644 /tmp/loglens-archive-keyring.gpg /usr/share/keyrings/loglens-archive-keyring.gpg
echo 'deb [arch=amd64 signed-by=/usr/share/keyrings/loglens-archive-keyring.gpg] https://packages.loglensai.com/apt stable main' \
  | sudo tee /etc/apt/sources.list.d/loglens.list >/dev/null
sudo apt update
apt-cache policy loglens
sudo apt install loglens
loglens --version
```

Existing Cloudsmith users should migrate their old APT source after verifying
the new one. Back up and remove only the old LogLens-specific source entry
if it causes APT update errors; do not remove unrelated sources.

Direct download remains available from GitHub Releases independently of R2.
RPM packages are not built by the current pipeline. Do not advertise DNF/YUM
until a genuine RPM package and signed repository are implemented and tested.
