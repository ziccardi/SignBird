#!/bin/sh
set -eu

openssl_bin=${SIGNBIRD_TSA_OPENSSL:-openssl}
case "$("$openssl_bin" version)" in
    LibreSSL*)
        # LibreSSL's timestamp verifier does not handle this ESSCertIDv2 response.
        if command -v brew >/dev/null 2>&1 && brew_prefix=$(brew --prefix openssl@3 2>/dev/null) &&
            [ -x "$brew_prefix/bin/openssl" ]; then
            openssl_bin="$brew_prefix/bin/openssl"
        else
            echo 'Timestamp verification requires OpenSSL 3. Set SIGNBIRD_TSA_OPENSSL to its executable.' >&2
            exit 1
        fi
        ;;
esac

workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
printf 'SignBird timestamp smoke test\n' > "$workdir/message"
"$openssl_bin" ts -query -data "$workdir/message" -sha256 -cert -out "$workdir/request.tsq"
curl --fail --silent --show-error --max-time 30 \
    --header 'Content-Type: application/timestamp-query' \
    --data-binary "@$workdir/request.tsq" --output "$workdir/reply.tsr" \
    "$1"
docker compose exec -T step-ca cat /home/step/certs/root_ca.crt > "$workdir/root.pem"
"$openssl_bin" ts -verify -queryfile "$workdir/request.tsq" -in "$workdir/reply.tsr" \
    -CAfile "$workdir/root.pem"
