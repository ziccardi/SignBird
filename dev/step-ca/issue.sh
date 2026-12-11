#!/bin/sh
set -eu

workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
cat > "$workdir/request.csr"
step ca sign "$workdir/request.csr" "$workdir/issued.pem" \
    --issuer document-signing --provisioner-password-file "$STEPPATH/secrets/password" \
    --ca-url https://localhost:9000 --root "$STEPPATH/certs/root_ca.crt" >&2
awk '{ print } /^-----END CERTIFICATE-----$/ { exit }' "$workdir/issued.pem"
