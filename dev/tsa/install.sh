#!/bin/sh
set -eu

umask 077
keystore_dir=/opt/signserver/res/test/signbird-tsa
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
cd "$workdir"
tar -xf -

# Give the entry a friendly name understood by both Java PKCS#12 providers.
keytool -importkeystore -noprompt \
    -srckeystore timestamp-source.p12 -srcstoretype PKCS12 -srcstorepass:file password \
    -srcalias 1 -destalias timestamp \
    -destkeystore timestamp.p12 -deststoretype PKCS12 -deststorepass:file password
mkdir -p "$keystore_dir"
mv timestamp.p12 "$keystore_dir/timestamp.p12"
signserver setproperties "$workdir/workers.properties" >/dev/null
signserver uploadsignercertificatechain 2 GLOB "$workdir/chain.pem"
signserver reload 1
signserver reload 2
