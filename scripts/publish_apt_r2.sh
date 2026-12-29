#!/usr/bin/env bash
# Publish an existing GitHub Release asset; never build, retag, or mutate a release.
set -euo pipefail
umask 077
: "${RELEASE_VERSION:?Missing release version}"
: "${R2_ACCOUNT_ID:?Missing R2_ACCOUNT_ID}"
: "${R2_BUCKET:?Missing R2_BUCKET}"
: "${R2_PUBLIC_URL:?Missing R2_PUBLIC_URL}"
: "${AWS_ACCESS_KEY_ID:?Missing R2 access key}"
: "${AWS_SECRET_ACCESS_KEY:?Missing R2 secret key}"
: "${APT_SIGNING_PRIVATE_KEY:?Missing APT signing key}"
: "${APT_SIGNING_PASSPHRASE:?Missing APT signing key passphrase}"
: "${APT_SIGNING_FINGERPRINT:?Missing APT signing fingerprint}"
V="${RELEASE_VERSION#v}"
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Expected a stable X.Y.Z version"; exit 1; }
[[ "$R2_ACCOUNT_ID" =~ ^[0-9a-fA-F]{32}$ ]] || { echo "Invalid account ID"; exit 1; }
[[ "$R2_BUCKET" =~ ^[a-z0-9][a-z0-9-]{1,62}$ ]] || { echo "Invalid bucket name"; exit 1; }
[[ "$R2_PUBLIC_URL" =~ ^https://[a-zA-Z0-9.-]+/?$ ]] || { echo "Expected a public HTTPS domain (without a path)"; exit 1; }
[[ "$APT_SIGNING_FINGERPRINT" =~ ^[0-9A-F]{40}$ ]] || { echo "Expected uppercase 40-digit GPG fingerprint"; exit 1; }
WORK="$(mktemp -d)"
export GNUPGHOME="$WORK/gnupg"
mkdir -m 700 "$GNUPGHOME"
trap 'gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
export AWS_DEFAULT_REGION=auto AWS_EC2_METADATA_DISABLED=true
# R2's S3-compatible API does not support every optional AWS SDK checksum feature.
export AWS_REQUEST_CHECKSUM_CALCULATION=when_required AWS_RESPONSE_CHECKSUM_VALIDATION=when_required
ENDPOINT="https://${R2_ACCOUNT_ID}.r2.cloudflarestorage.com"
REMOTE="s3://$R2_BUCKET/apt"
PUBLIC="${R2_PUBLIC_URL%/}/apt"
s3() { aws --no-cli-pager --endpoint-url "$ENDPOINT" "$@"; }
NAME="loglens_${V}_amd64.deb"
ROOT="$WORK/repo"
mkdir -p "$ROOT/pool/main/l/loglens" "$WORK/download"

# A draft/prerelease or missing asset must not become a public stable APT package.
gh release view "v$V" --repo "$GITHUB_REPOSITORY" --json isDraft,isPrerelease,tagName \
  | jq -e --arg tag "v$V" '.tagName == $tag and (.isDraft|not) and (.isPrerelease|not)' >/dev/null
gh release download "v$V" --repo "$GITHUB_REPOSITORY" --pattern "$NAME" --dir "$WORK/download"
DEB="$WORK/download/$NAME"
[ -s "$DEB" ]
[ "$(dpkg-deb -f "$DEB" Package)" = "loglens" ]
[ "$(dpkg-deb -f "$DEB" Version)" = "$V" ]
[ "$(dpkg-deb -f "$DEB" Architecture)" = "amd64" ]

# The dedicated key is imported only to the temporary runner keyring.
printf '%s\n' "$APT_SIGNING_PRIVATE_KEY" | gpg --batch --import
gpg --batch --list-secret-keys "$APT_SIGNING_FINGERPRINT" >/dev/null
gpg --batch --export "$APT_SIGNING_FINGERPRINT" > "$ROOT/loglens-archive-keyring.gpg"
[ -s "$ROOT/loglens-archive-keyring.gpg" ]

# Refuse key substitution. Initial publish may create the key; later publishes
# must use the same key. Rotation needs an explicit, separately managed migration.
existing_key="$(s3 s3api list-objects-v2 --bucket "$R2_BUCKET" --prefix apt/loglens-archive-keyring.gpg \
  --query "Contents[?Key=='apt/loglens-archive-keyring.gpg'].Key | [0]" --output text)"
if [ "$existing_key" != "None" ] && [ -n "$existing_key" ]; then
  s3 s3 cp "$REMOTE/loglens-archive-keyring.gpg" "$WORK/previous-key.gpg"
  old_fpr="$(gpg --batch --show-keys --with-colons "$WORK/previous-key.gpg" | awk -F: '$1=="fpr" {print $10; exit}')"
  [ "$old_fpr" = "$APT_SIGNING_FINGERPRINT" ] || { echo "Refusing to replace repository signing key"; exit 1; }
fi

# Only existing package files are retrieved. No deletion and no rebuild.
s3 s3 sync "$REMOTE/pool/" "$ROOT/pool/" --exclude "*" --include "*.deb" --only-show-errors
DEST="$ROOT/pool/main/l/loglens/$NAME"
NEW=1
if [ -e "$DEST" ]; then
  cmp "$DEB" "$DEST" || { echo "Refusing to overwrite an existing version with different bytes"; exit 1; }
  NEW=0
else
  cp "$DEB" "$DEST"
fi
python3 scripts/build_apt_r2.py "$ROOT"
DIST="$ROOT/dists/stable"
# Signing uses the explicitly selected repository key; passphrase is not a CLI argument.
gpg --batch --yes --pinentry-mode loopback --passphrase-fd 3 \
  --local-user "$APT_SIGNING_FINGERPRINT" --digest-algo SHA256 \
  --clearsign --output "$DIST/InRelease" "$DIST/Release" 3<<< "$APT_SIGNING_PASSPHRASE"
gpg --batch --yes --pinentry-mode loopback --passphrase-fd 3 \
  --local-user "$APT_SIGNING_FINGERPRINT" --digest-algo SHA256 \
  --armor --detach-sign --output "$DIST/Release.gpg" "$DIST/Release" 3<<< "$APT_SIGNING_PASSPHRASE"
gpgv --keyring "$ROOT/loglens-archive-keyring.gpg" "$DIST/InRelease"

# Upload immutable content first, mutable signed metadata last. Retain old
# by-hash indexes so a client updating during publication can still fetch them.
if [ "$NEW" = 1 ]; then
  s3 s3 cp "$DEST" "$REMOTE/pool/main/l/loglens/$NAME" --cache-control "public,max-age=31536000,immutable"
fi
s3 s3 cp "$ROOT/loglens-archive-keyring.gpg" "$REMOTE/loglens-archive-keyring.gpg" --cache-control "no-cache"
BASE="$DIST/main/binary-amd64"
BREMOTE="$REMOTE/dists/stable/main/binary-amd64"
s3 s3 cp "$BASE/by-hash/" "$BREMOTE/by-hash/" --recursive --cache-control "public,max-age=31536000,immutable" --only-show-errors
for f in Packages Packages.gz; do
  s3 s3 cp "$BASE/$f" "$BREMOTE/$f" --cache-control "no-cache"
done
for f in Release Release.gpg InRelease; do
  s3 s3 cp "$DIST/$f" "$REMOTE/dists/stable/$f" --cache-control "no-cache"
done

# Verify the public endpoint, authentication, package bytes and signed metadata.
fetch() {
  curl --fail --silent --show-error --location --retry 5 --retry-all-errors --max-time 180 "$1" -o "$2"
}
fetch "$PUBLIC/loglens-archive-keyring.gpg" "$WORK/public-key.gpg"
cmp "$ROOT/loglens-archive-keyring.gpg" "$WORK/public-key.gpg"
fetch "$PUBLIC/dists/stable/InRelease" "$WORK/public-InRelease"
cmp "$DIST/InRelease" "$WORK/public-InRelease"
gpgv --keyring "$WORK/public-key.gpg" "$WORK/public-InRelease"
index_hash="$(sha256sum "$BASE/Packages.gz" | cut -d' ' -f1)"
fetch "$PUBLIC/dists/stable/main/binary-amd64/by-hash/SHA256/$index_hash" "$WORK/public-Packages.gz"
cmp "$BASE/Packages.gz" "$WORK/public-Packages.gz"
fetch "$PUBLIC/pool/main/l/loglens/$NAME" "$WORK/public.deb"
cmp "$DEB" "$WORK/public.deb"
# Real APT client check with isolated state; never replace runner sources or
# install the package. No trusted=yes, no insecure repository override.
mkdir -p "$WORK/apt-lists/partial" "$WORK/apt-cache/archives/partial"
touch "$WORK/apt-status"
printf 'deb [arch=amd64 signed-by=%s] %s stable main\n' \
  "$WORK/public-key.gpg" "$PUBLIC" > "$WORK/apt-sources.list"
opts=(-o "Dir::Etc::sourcelist=$WORK/apt-sources.list" -o Dir::Etc::sourceparts=-
      -o "Dir::State::lists=$WORK/apt-lists" -o "Dir::State::status=$WORK/apt-status"
      -o "Dir::Cache=$WORK/apt-cache" -o Debug::NoLocking=true
      -o "APT::Sandbox::User=$(id -un)" -o Acquire::Languages=none)
apt-get "${opts[@]}" -o APT::Update::Error-Mode=any update
apt-cache "${opts[@]}" madison loglens | awk -F'|' -v wanted="$V" '
  {gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); if ($2 == wanted) found=1}
  END {exit !found}'
echo "Published and verified $PUBLIC (LogLens AI $V)"
