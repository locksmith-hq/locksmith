#!/usr/bin/env bash
# The local certificate authority of the HTTPS mocks (fixtures/mocks.ts). Bindings take https origins only and the
# gateway checks certificates against the system's trust store, so a mock upstream needs a certificate the gateway
# trusts. The CA may sign only 127.0.0.1 and Docker's name for this machine, where the containers of a self-hosted
# install find the mocks (name constraints), and lives outside the repository.
#   macOS: trust it once in the login keychain (the script prints the command; it asks for your password).
#   Linux (CI): bundle.pem is the system bundle plus the CA; the fixture hands it to each gateway as SSL_CERT_FILE.
# Idempotent: renews the CA or the leaf a week before they expire. Usage: tests/playwright/stacks/mock-tls.sh
set -euo pipefail
dir="${LOCKSMITH_DEV_MOCK_TLS:-$HOME/.locksmith-dev/mock-tls}"
ca_name="Locksmith Local MCP Mock CA"
mkdir -p "$dir"
chmod 700 "$dir"
cd "$dir"
valid_for() { openssl x509 -in "$1" -noout -checkend "$2" >/dev/null 2>&1; } # pem seconds
if [ ! -f ca.key ] || ! valid_for ca.pem $((7 * 86400)); then
  conf='[req]\ndistinguished_name=dn\n[dn]\n[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nnameConstraints=critical,permitted;IP:127.0.0.1/255.255.255.255,permitted;DNS:host.docker.internal\nsubjectKeyIdentifier=hash\n'
  openssl ecparam -name prime256v1 -genkey -noout -out ca.key 2>/dev/null
  openssl req -x509 -new -key ca.key -sha256 -days 365 -subj "/CN=$ca_name" -extensions v3 -config <(printf '%b' "$conf") -out ca.pem
  rm -f leaf.pem
  echo "mock-tls: made a new local CA, $dir/ca.pem" >&2
fi
if [ ! -f leaf.pem ] || ! valid_for leaf.pem $((7 * 86400)) ||
  ! openssl x509 -in leaf.pem -noout -checkhost host.docker.internal | grep -q "does match"; then
  openssl ecparam -name prime256v1 -genkey -noout -out leaf.key 2>/dev/null
  openssl req -new -key leaf.key -subj "/CN=127.0.0.1" -out leaf.csr
  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 90 -sha256 -out leaf.pem 2>/dev/null \
    -extfile <(printf 'subjectAltName=IP:127.0.0.1,DNS:host.docker.internal\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n')
  cat leaf.pem ca.pem >chain.pem
fi
chmod 600 ./*.key
if [ "$(uname)" = Darwin ]; then
  # A throwaway relay through a test gateway is the real check; this only says whether the keychain has the CA.
  if ! security find-certificate -c "$ca_name" ~/Library/Keychains/login.keychain-db >/dev/null 2>&1; then
    echo "mock-tls: trust the local CA once, or the gateway refuses the mocks (asks for your password):" >&2
    echo "  security add-trusted-cert -r trustRoot -p ssl -k ~/Library/Keychains/login.keychain-db $dir/ca.pem" >&2
    echo "  undo: security delete-certificate -c \"$ca_name\" ~/Library/Keychains/login.keychain-db" >&2
  fi
else
  sys=/etc/ssl/certs/ca-certificates.crt
  { [ -r "$sys" ] && cat "$sys"; cat ca.pem; } >bundle.pem
fi
