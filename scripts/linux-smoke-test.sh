#!/usr/bin/env bash
# Runs a Linux release binary in clean containers. Alpine has no glibc and Debian has no musl
# loader, so passing in both shows the binary depends on neither. Then checks that credentials
# outlive the container that saved them.
#
# Usage: scripts/linux-smoke-test.sh <path-to-binary>
set -euo pipefail

binary=$(realpath "$1")
name=$(basename "$binary")

for image in alpine:3 debian:stable-slim; do
  echo "== $image: $name --version"
  docker run --rm --network none -v "$binary:/usr/local/bin/$name:ro" "$image" "$name" --version
done

# Each `run` is a new container; only the home directory is shared between them.
home=$(mktemp -d)
run() {
  docker run --rm -i --network none --user "$(id -u):$(id -g)" -e HOME=/home/agent \
    -e TOTP_CLI_SECRET_STORE="${secret_store-file}" \
    -v "$home:/home/agent" -v "$binary:/usr/local/bin/$name:ro" debian:stable-slim "$name" "$@"
}

echo "== without a secret store, adding an account is refused instead of losing the credentials"
if echo GEZDGNBVGY3TQOJQ | secret_store='' run add smoke --secret - 2>"$home/refused"; then
  echo "accepted credentials it cannot keep" >&2
  exit 1
fi
grep _SECRET_STORE=file "$home/refused"

echo "== a secret piped to one container makes codes in the next"
echo GEZDGNBVGY3TQOJQ | run add smoke --secret -
run code smoke | grep -E '^[0-9]{6}$'
test "$(stat -c %a "$home/.config/totp-cli/secrets.toml")" = 600
