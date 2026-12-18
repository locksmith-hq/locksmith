#!/usr/bin/env bash
# Local HTTPS upstreams for the dev stack (preset `agents`, docs/dev-stack.md): the fixture MCP server
# (tests/adversarial/fixtures/mcp_upstream.py) on https://127.0.0.1:9443/mcp and an echo API on https://127.0.0.1:9444.
# They use TLS from a local CA so the console, the API and the gateway accept them as they would a deployed server.
# The CA may sign only 127.0.0.1 (name constraint) and lives outside the repository, so `cargo clean` keeps it trusted.
# Usage: scripts/dev-mocks.sh [--certs]   (--certs: make or renew the certificates and print the trust step, start nothing)
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
dir="${LOCKSMITH_DEV_MOCK_TLS:-$HOME/.locksmith-dev/mock-tls}"
ca_name="Locksmith Local MCP Mock CA"
mkdir -p "$dir"
chmod 700 "$dir"
cd "$dir"

valid_for() { openssl x509 -in "$1" -noout -checkend "$2" >/dev/null 2>&1; } # pem seconds

if [ ! -f ca.key ] || ! valid_for ca.pem $((7 * 86400)); then
  printf '[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nnameConstraints=critical,permitted;IP:127.0.0.1/255.255.255.255\nsubjectKeyIdentifier=hash\n' >ca.ext
  openssl ecparam -name prime256v1 -genkey -noout -out ca.key 2>/dev/null
  openssl req -x509 -new -key ca.key -sha256 -days 365 -subj "/CN=$ca_name" -extensions v3 -config <(printf '[req]\ndistinguished_name=dn\n[dn]\n'; cat ca.ext) -out ca.pem
  rm -f leaf.pem
  echo "dev-mocks: made a new local CA, $dir/ca.pem"
fi
if [ ! -f leaf.pem ] || ! valid_for leaf.pem $((7 * 86400)); then
  printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' >leaf.ext
  openssl ecparam -name prime256v1 -genkey -noout -out leaf.key 2>/dev/null
  openssl req -new -key leaf.key -subj "/CN=127.0.0.1" -out leaf.csr
  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 90 -sha256 -extfile leaf.ext -out leaf.pem 2>/dev/null
  cat leaf.pem ca.pem >chain.pem
fi
chmod 600 ./*.key

# The gateway verifies TLS with the platform's trust store (the keychain on macOS), so the CA must be trusted there.
if [ "$(uname)" = Darwin ] && ! security verify-cert -c leaf.pem -p ssl -s 127.0.0.1 >/dev/null 2>&1; then
  echo "dev-mocks: the local CA is not trusted yet, so the gateway will refuse the mocks. Trust it once (you will be asked for your password):"
  echo "  security add-trusted-cert -r trustRoot -p ssl -k ~/Library/Keychains/login.keychain-db $dir/ca.pem"
  echo "  undo: security delete-certificate -c \"$ca_name\" ~/Library/Keychains/login.keychain-db"
elif [ "$(uname)" != Darwin ]; then
  echo "dev-mocks: trust $dir/ca.pem in the system store (e.g. /usr/local/share/ca-certificates + update-ca-certificates) once."
fi
[ "${1:-}" = --certs ] && exit 0

pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' EXIT INT TERM
python3 -I "$root/scripts/dev-mocks.py" mcp 9443 "$dir" "$root" &
pids+=($!)
python3 -I "$root/scripts/dev-mocks.py" echo 9444 "$dir" "$root" &
pids+=($!)
wait
