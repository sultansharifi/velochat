#!/usr/bin/env bash
# One-time: create the stable TEST signing key for V2 preview APKs and store
# it as two encrypted GitHub Actions secrets. The key never touches the
# repository, the chat or the terminal output; the local copy is deleted.
#
# Needs: keytool (any Java JDK/JRE), openssl, and the GitHub CLI logged in
# as a repository admin (`gh auth login`). Works in GitHub Codespaces.
#
#   ./v2/app/tool/make-preview-signing-key.sh [owner/repo]
#
# Running it again REPLACES the key: phones then have to uninstall the old
# APK before installing a new one. It refuses unless you pass --replace.
set -euo pipefail

REPO="sultansharifi/velochat" REPLACE=0
for a in "$@"; do
  case "$a" in
    --replace) REPLACE=1 ;;
    */*) REPO="$a" ;;
    *) echo "usage: $0 [owner/repo] [--replace]" >&2; exit 2 ;;
  esac
done
for t in keytool openssl gh base64 shred; do
  command -v "$t" >/dev/null || { echo "missing: $t" >&2; exit 1; }
done
if gh secret list -R "$REPO" | grep -q '^V2_PREVIEW_KEYSTORE_B64'; then
  [ "$REPLACE" = 1 ] || { echo "A preview key already exists. Pass --replace to make a new one." >&2; exit 1; }
fi

umask 077
dir="$(mktemp -d)"
trap 'shred -u "$dir"/* 2>/dev/null || rm -f "$dir"/*; rmdir "$dir"' EXIT
P="$(openssl rand -hex 24)"
export P
keytool -genkeypair -keystore "$dir/preview.jks" -storetype PKCS12 \
  -alias velochat-preview -keyalg RSA -keysize 4096 -validity 10000 \
  -dname "CN=Velochat V2 test build" -storepass:env P -keypass:env P >/dev/null

base64 < "$dir/preview.jks" | tr -d '\n' | gh secret set V2_PREVIEW_KEYSTORE_B64 -R "$REPO"
printf '%s' "$P" | gh secret set V2_PREVIEW_KEYSTORE_PASSWORD -R "$REPO"
unset P

echo "Done. The next main-branch build of the V2 app is signed with the new key."
echo "Its certificate fingerprint (public) appears in the release notes of"
echo "https://github.com/$REPO/releases/tag/v2-android-preview"
