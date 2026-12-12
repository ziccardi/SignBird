# SignBird API Service

The public API validates Keycloak access tokens and forwards key and certificate requests to the [Key & Certificate Service](../key-certificate-service/README.md). The [OpenAPI contract](openapi.yaml) drives generation of the `net/http` router and types through `oapi-codegen`.

The entry point is in `cmd/api-service`. The router, authentication, and proxy are in `internal/api`.

## Local startup

You need Go 1.24 or later, a Keycloak realm, and the Key & Certificate Service listening on `127.0.0.1:8081`. Use the same issuer, audience, and internal token for both processes. Run the commands below from the `api-service` directory.

```sh
export SIGNBIRD_OIDC_ISSUER='http://localhost:8180/realms/signbird'
export SIGNBIRD_OIDC_AUDIENCE='signbird-api'
export SIGNBIRD_INTERNAL_TOKEN='<Key & Certificate Service token>'
make run
```

For TOTP enrollment and signature routes, set `SIGNBIRD_ACTIVATION_API_TOKEN` to the value configured in the [Signature Activation Service](../signature-activation-service/README.md).

Use `GET /v1/keys/capabilities` to discover the supported key and digest signing profiles.

The API listens on `127.0.0.1:8080`. Set `SIGNBIRD_ACCESS_TOKEN` to a Keycloak JWT access token that includes the configured audience.

```sh
curl -i http://127.0.0.1:8080/healthz
curl -i http://127.0.0.1:8080/v1/keys \
  -H "Authorization: Bearer ${SIGNBIRD_ACCESS_TOKEN}" \
  -H "X-TOTP-Code: ${SIGNBIRD_TOTP_CODE}" \
  -H 'Idempotency-Key: create-key-1' \
  -H 'Content-Type: application/json' \
  -d '{"keystoreId":"pkcs12-test"}'
curl -i http://127.0.0.1:8080/v1/certificates \
  -H "Authorization: Bearer ${SIGNBIRD_ACCESS_TOKEN}" \
  -H "X-TOTP-Code: ${SIGNBIRD_NEXT_TOTP_CODE}" \
  -H 'Idempotency-Key: issue-certificate-1' \
  -H 'Content-Type: application/json' \
  -d '{"keyId":"<keyId returned by the create request>"}'
```

Key creation and certificate issuance require a fresh six-digit TOTP code per request. Use a fresh code with the same idempotency key to retry an operation. Use a new value for a new operation.

```sh
make generate
make test
```

## CSC digest signing

SignBird exposes a [CSC API v2.2](https://cloudsignatureconsortium.org/wp-content/uploads/2025/11/csc-api.pdf) development profile for synchronous digest signing with either interactive or automatic authorization. Access the local stack through `http://127.0.0.1:5173/csc/v2/`. For a standalone API Service, use `http://127.0.0.1:8080/csc/v2/`. If the development stack was running before the upgrade, use `make dev-down` followed by `make dev` from the repository root to rebuild the services with the CSC routes.

| POST path under `/csc/v2` | Purpose |
|---|---|
| `/info` | Discover the OAuth issuer, operations, and signing algorithm OIDs without an access token |
| `/credentials/list` | List the caller's owned and actively delegated credentials with currently valid certificates |
| `/credentials/info` | Read a credential's key, certificate chain, and explicit authentication method |
| `/credentials/authorize` | Obtain a Signature Activation Data token (SAD) for one digest using either a fresh SignBird TOTP or an active automatic signing grant |
| `/signatures/signHash` | Spend the SAD and return one Base64 signature |

Register your signature application in Keycloak for Authorization Code with PKCE. Configure the `signbird-api` audience and assign the optional `service` client scope. Request `scope=openid service` when authorizing the application. In the local realm, create an OpenID Connect client scope named `service`, enable **Include in token scope**, and assign it as an optional scope to the client you use for testing, such as `signbird-cli` or `signbird-web`. This setup also works in an existing realm with its current data. The access token must carry the `service` scope. The SignBird CLI and Web Portal request this scope for interactive login and use CSC for interactive digest signing. For automatic signing, assign the optional `service` scope to the confidential client and request it with the OAuth `client_credentials` grant. The CLI requests this scope automatically.

Set `SIGNBIRD_CSC_REGION` to the deployment's two-letter country code (default `IT`). For deployments behind a reverse proxy, set `SIGNBIRD_CSC_LOGO_URL` to a public absolute URL for the discovery logo. The API Service serves a PNG at `/csc/logo.png`. Route `/csc/` to the API Service alongside `/v1/`.

Use the existing SignBird key creation and certificate APIs to obtain a credential. The CSR and certificate import flows use the existing endpoints as well. Enroll the owner in SignBird TOTP before requesting a SAD.

### Sign a local digest

Set `SIGNBIRD_ACCESS_TOKEN` to the scoped access token and `SIGNBIRD_CREDENTIAL_ID` to an owned RSA credential ID. Read the next fresh code from your authenticator. The example uses `jq` for JSON and `openssl` to compute the digest locally.

```sh
CSC_URL=http://127.0.0.1:5173/csc/v2
DIGEST=$(openssl dgst -sha256 -binary document.pdf | openssl base64 -A)
HASH_OID=2.16.840.1.101.3.4.2.1
SIGN_OID=1.2.840.113549.1.1.11

printf 'Enter a fresh SignBird OTP: '
read -rs SIGNBIRD_TOTP_CODE
printf '\n'
SAD=$(jq -n --arg id "$SIGNBIRD_CREDENTIAL_ID" --arg digest "$DIGEST" \
  --arg hash "$HASH_OID" --arg otp "$SIGNBIRD_TOTP_CODE" \
  '{credentialID:$id,numSignatures:1,hashes:[$digest],hashAlgorithmOID:$hash,
    authData:[{id:"OTP",value:$otp}]}' |
  curl -fsS "$CSC_URL/credentials/authorize" \
    -H "Authorization: Bearer $SIGNBIRD_ACCESS_TOKEN" \
    -H 'Content-Type: application/json' --data-binary @- |
  jq -er .SAD) || exit 1
unset SIGNBIRD_TOTP_CODE

jq -n --arg id "$SIGNBIRD_CREDENTIAL_ID" --arg digest "$DIGEST" \
  --arg hash "$HASH_OID" --arg algo "$SIGN_OID" --arg sad "$SAD" \
  '{credentialID:$id,SAD:$sad,hashes:[$digest],hashAlgorithmOID:$hash,signAlgo:$algo}' |
  curl -fsS "$CSC_URL/signatures/signHash" \
    -H "Authorization: Bearer $SIGNBIRD_ACCESS_TOKEN" \
    -H 'Content-Type: application/json' --data-binary @-
unset SAD
```

| Digest | Hash OID | RSA PKCS#1 v1.5 signature OID | ECDSA signature OID |
|---|---|---|---|
| SHA-256 | `2.16.840.1.101.3.4.2.1` | `1.2.840.113549.1.1.11` | `1.2.840.10045.4.3.2` |
| SHA-512 | `2.16.840.1.101.3.4.2.3` | `1.2.840.113549.1.1.13` | `1.2.840.10045.4.3.4` |

Clients can also use the RSA OID `1.2.840.113549.1.1.1` with an explicit hash OID. `signatures/signHash` infers the hash when the signature OID already specifies it. The response is `{"signatures":["<base64-signature>"]}`. ECDSA signatures use ASN.1 DER encoding. The client can assemble the document signature locally. The `X-SignBird-Request-Id` response header identifies the persisted entry available at `GET /v1/signatures/digest/{requestId}`.

A SAD expires after 120 seconds and authorizes one signature for the exact digest, hash algorithm, credential, and OAuth client of the authenticated owner. SignBird consumes it before calling the signer. Following a signer or network failure, obtain a new SAD with a fresh code. Resetting the owner's authenticator invalidates outstanding SADs. Discovery and authorization return the same HTTP 404 for missing and non-owned credential IDs, using the CSC error body.

### Automatic digest signing

Request a service-scoped bearer token for the granted client. Use the same `credentials/authorize` and `signatures/signHash` calls, omitting `authData` from the authorization request. SignBird requires an active grant for the verified issuer, subject, client, and credential. Each SAD binds the exact digest to the current grant revision. Suspension, resumption, or revocation invalidates previously issued SADs. A request admitted before suspension can finish and its outcome is audited.

This profile uses the development PKCS#12 backend. CSC document signing and qualified signing are outside this profile. The SignBird history endpoints remain available for previously recorded requests and CSC results.

## License

SignBird source code is licensed under [Apache License 2.0](../LICENSE).
