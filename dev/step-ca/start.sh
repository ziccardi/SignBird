#!/bin/sh
set -eu

umask 077
password="$STEPPATH/secrets/password"
config="$STEPPATH/config/ca.json"
if [ ! -s "$password" ]; then
    mkdir -p "$STEPPATH/secrets"
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > "$password.tmp"
    test -s "$password.tmp"
    mv "$password.tmp" "$password"
fi
if [ ! -f "$config" ]; then
    step ca init --name 'SignBird Development CA' --dns localhost \
        --address :9000 --provisioner document-signing --password-file "$password"
fi
step ca provisioner update document-signing --ca-config "$config" \
    --x509-template /signbird-step-ca/document-signing.tpl
if ! step ca provisioner update timestamp --ca-config "$config" \
    --x509-template /signbird-tsa/timestamp.tpl; then
    step ca provisioner add timestamp --ca-config "$config" --type JWK --create \
        --password-file "$password" --x509-template /signbird-tsa/timestamp.tpl
fi
exec step-ca "$config" --password-file "$password"
