#!/bin/sh
set -eu

umask 077
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
cd "$workdir"
od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > password
test -s password
step certificate create 'SignBird Development Timestamp Authority' request.csr timestamp.key \
    --csr --kty RSA --size 2048 --no-password --insecure >&2
step ca sign request.csr issued.pem --issuer timestamp \
    --provisioner-password-file "$STEPPATH/secrets/password" \
    --ca-url https://localhost:9000 --root "$STEPPATH/certs/root_ca.crt" >&2
awk '{ print } /^-----END CERTIFICATE-----$/ { exit }' issued.pem > timestamp.pem
step certificate p12 timestamp-source.p12 timestamp.pem timestamp.key \
    --ca "$STEPPATH/certs/intermediate_ca.crt" --password-file password >&2
cat /signbird-tsa/workers.properties > workers.properties
printf '\nWORKER1.KEYSTOREPASSWORD=%s\n' "$(cat password)" >> workers.properties
cat timestamp.pem "$STEPPATH/certs/intermediate_ca.crt" > chain.pem
tar -cf - timestamp-source.p12 workers.properties password chain.pem
