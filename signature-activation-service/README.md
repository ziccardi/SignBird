# SignBird Signature Activation Service

This Go service implements test-only digest signing with PKCS#12 and TOTP. It is part of the local stack started with `make dev` from the repository root.

## Portal workflow

1. Sign in to the [local portal](http://127.0.0.1:5173/). Open **Authenticator** to set up TOTP.
2. Start authenticator setup. Scan the QR code in Google Authenticator or another compatible application. To enroll manually, add the displayed setup key as a time-based entry. Confirm enrollment with a six-digit code.
3. Create a test key and issue a certificate if needed. Use a fresh code for each change.
4. Under **Digest signing**, select a signing credential, enter a hexadecimal digest for SHA-256 (64 characters) or SHA-512 (128 characters) and a fresh TOTP code, then submit. The portal converts the digest to Base64, authorizes and signs it via CSC, and displays the saved Base64 signature in the signing history.

To compute a hexadecimal digest locally, run:

```sh
openssl dgst -sha256 -binary document.pdf | xxd -p -c 32
openssl dgst -sha512 -binary document.pdf | xxd -p -c 64
```

## Public API

Use the [OpenAPI contract](../api-service/openapi.yaml) and a Keycloak access token.

| Method and path | Purpose |
|---|---|
| `GET /v1/activation/totp` | Read enrollment status |
| `POST /v1/activation/totp` | Start or resume pending enrollment and return the Base32 setup key |
| `POST /v1/activation/totp/confirm` | Enable TOTP with a code |
| `GET /v1/signatures/digest` | List the latest 50 requests for the caller |
| `GET /v1/signatures/digest/{requestId}` | Read request status and signature |

For interactive signing, submit a fresh six-digit TOTP as an authentication object to CSC `credentials/authorize`. Use the returned SAD in `signatures/signHash`. See the [CSC digest profile](../api-service/README.md#csc-digest-signing) for the request format and OIDs. Enrollment confirmation takes a JSON object with a six-digit string `code`.

The CSC digest profile reuses the enrolled authenticator and the same signer. The activation database stores only the SHA-256 hash of each SAD, together with its owner, client, credential, key, digest and expiration. PostgreSQL atomically consumes a matching SAD before the signing operation.

## Boundaries

The approval service verifies ownership and rate-limits failed codes per account. CSC commits the TOTP counter with the SAD, then persists the signature result after the Key & Certificate Service validates the active credential and signs the prehashed digest. The test signer is reachable only from the activation service through a dedicated internal token. Historical requests retain their original expiration.

Enrollment secrets are encrypted in PostgreSQL. This development flow supports initial enrollment without recovery or replacement. The local stack uses shared development infrastructure and test credentials. Qualified signing remains a separate integration with a qualified trust service provider.

For standalone development, use `make run` and supply `SIGNBIRD_ACTIVATION_DATABASE_URL`, the Keycloak issuer and audience variables, `SIGNBIRD_ACTIVATION_API_TOKEN`, `SIGNBIRD_ACTIVATION_SIGNER_TOKEN`, and `SIGNBIRD_TOTP_ENCRYPTION_KEY` containing 32 Base64-encoded bytes. Configure the API Service with the API token and the Key & Certificate Service with the signer token. Keep the encryption key stable across restarts. The service initializes its PostgreSQL tables on startup.

Run `make check` to verify this module. Set `SIGNBIRD_TEST_DATABASE_URL` to a PostgreSQL test database and run `make test-integration` to verify ownership, expiration, rate limiting, and replay handling.

## License

SignBird source code is licensed under [Apache License 2.0](../LICENSE).

## Automatic digest signing

An activation operator can authorize a dedicated Keycloak service account for one owned signing credential. Use a confidential client with service accounts enabled, Standard flow and Direct access grants disabled, and the API audience mapped into its access tokens. The grant matches the verified token's `iss`, `sub`, and `azp`, plus the exact credential ID. The signing backend still enforces credential ownership and usability.

Provision the dedicated key and certificate under the service account identity. The existing key and certificate management APIs require TOTP for provisioning, so an operator can use the existing enrollment and approval flow with the service account's token during setup. Runtime signing requires the [owner to activate the grant](#owner-approval-for-automatic-signing). For an existing service account that owns its credential, apply the grant through an activation database administrator. To create a managed account and assign a dedicated credential through the portal, follow [Service account administration](#service-account-administration).

Example SQL with synthetic identifiers:

```sql
INSERT INTO automatic_signing_grants (issuer, subject, client_id, credential_id)
VALUES ('https://auth.example.com/realms/signbird', 'service-account-subject',
        'bank-log-signer', '0123456789abcdef0123456789abcdef');

DELETE FROM automatic_signing_grants
WHERE issuer = 'https://auth.example.com/realms/signbird'
  AND subject = 'service-account-subject'
  AND client_id = 'bank-log-signer'
  AND credential_id = '0123456789abcdef0123456789abcdef';
```

For CSC, request a Keycloak token with the `service` scope and omit `authData` on `POST /csc/v2/credentials/authorize`. Pass the issued SAD to `POST /csc/v2/signatures/signHash`. An inactive or missing grant returns HTTP 403 at authorization. If a grant changes after authorization, its SAD cannot be used to sign. Revocation prevents new attempts from being admitted. Requests already admitted can finish. Document signing and operations on keys and certificates continue to use their existing approval flows.

The `automatic_signing_audit` table records the verified identity, credential, request ID, timestamps, and outcome. The service records the attempt before invoking the signer and commits a successful outcome together with the signature history. A `STARTED` row can remain after a process interruption and represents an attempt with an unknown final outcome. Review those rows along with signer logs when investigating an interruption.

## Owner approval for automatic signing

A new grant starts in `PENDING`. After upgrading, existing grants also start in `PENDING` and automatic signing returns HTTP 403 until the credential owner approves the grant. For centrally managed accounts, the credential owner is the registered custody identity. For a direct grant, the service account owns the credential.

1. Sign in as the credential owner and open **Automatic signing**. Select the service account and credential and choose **Authorize**. Confirm with a fresh SignBird OTP.
2. Choose **Suspend** and confirm to stop admitting new signatures. The owner can do this with an authenticated session even if their authenticator is unavailable. Requests already admitted can finish.
3. Choose **Resume** and confirm with a new OTP to restore automatic signing.

An administrator can assign a credential. The verified owner identity controls activation and suspension. If the owner is a non-interactive custody account, use its access token to call `GET /v1/automatic-signing/authorizations` and `PUT /v1/automatic-signing/authorizations/{grantId}`. Use `{"status":"ACTIVE","code":"FRESH_OTP"}` for approval or resumption and `{"status":"SUSPENDED"}` to suspend. Use the existing authenticator enrollment flow for the custody account. The signing service account continues to sign without an OTP once the authorization is active.

The service records approval, suspension and resumption in `automatic_signing_authorization_audit`. Suspension preserves the grant and signature history. A revoked grant that is granted again requires new approval.

## Service account administration

The Web Portal exposes **Service accounts** to users with the `signbird-admin` realm role. The activation service independently verifies that role. A managed account receives a single dedicated credential. During provisioning, SignBird assigns the optional `service` scope if the realm has that OpenID Connect scope configured to appear in access tokens. Assign the scope manually to existing clients. The creation response contains the client secret and uses `Cache-Control: no-store`. SignBird stores the account, grant and creating administrator in PostgreSQL. Account listings contain only identifiers and credential metadata.

### Administer user OTP

The portal's **Users** page lists the Keycloak realm users and their SignBird OTP status. An administrator with the `signbird-admin` realm role can confirm a reset for an enabled or pending enrollment. The user can then enroll again under **Authenticator**. Existing keys, signature history, and automatic signing grants are preserved. The reset affects SignBird's signing authenticator. Keycloak login MFA is managed in Keycloak.

To enable user administration, grant the configured provisioning client's service account the read-only `realm-management` client roles `query-users` and `view-users`. If **Full scope allowed** is off, add both as scope mappings in the client's dedicated scope. Apply this to existing realms as well. The activation database records the administrator, target, and time for each reset in `otp_reset_audit`.

### Configure local Keycloak

Use the existing `signbird` realm in the Keycloak Admin Console. A Keycloak administrator performs this setup. Give the user who will use the SignBird portal the `signbird-admin` realm role and have them sign in again.

1. In **Clients**, create an OpenID Connect client called `signbird-local-provisioner`. Turn on **Client authentication** and **Service accounts roles**. Leave **Standard flow**, **Implicit flow** and **Direct access grants** off.
2. On **Service account roles**, assign the `realm-management` client role `manage-clients`. In **Client scopes → signbird-local-provisioner-dedicated → Scope**, turn off **Full scope allowed** and add the same role as a scope mapping. The login token needs that role to create, inspect and clean up clients in this realm.
3. Copy the secret from the client's **Credentials** tab. For the local Compose stack, add the following settings to the repository-root `.env`. Preserve any existing entries and replace the placeholder with the actual secret. The repository ignores this file. Deployments can supply the same variables from their secret store.

   ```dotenv
   SIGNBIRD_PROVISIONER_CLIENT_ID=signbird-local-provisioner
   SIGNBIRD_PROVISIONER_CLIENT_SECRET=REPLACE_WITH_KEYCLOAK_SECRET
   ```

   From the repository root, apply the configuration:

   ```sh
   chmod 600 .env
   make dev
   ```

These steps use the existing realm and its data. They also work with the local realm imported by a fresh stack. The [Keycloak service account guide](https://www.keycloak.org/docs/26.4.7/server_admin/#_service_accounts) covers client credentials and role mappings.

### Provision a dedicated test credential

Create a second confidential OpenID Connect client named `signbird-test-custody` with the same authentication flow settings. This identity owns the signing key. Keep **Full scope allowed** off and leave its service account without administrative roles. In its dedicated client scope, add an **Audience** mapper. Set **Included Custom Audience** to `signbird-api` and enable **Add to access token**. Use the audience configured in the API if it differs.

The commands below use Bash, curl, jq and Python 3. Run them in the same shell from the repository root. Read the custody client's secret from its **Credentials** tab when prompted.

```sh
signbird_url=http://127.0.0.1:5173
issuer=http://localhost:8180/realms/signbird
printf 'Custody client secret: '
read -rs custody_secret
printf '\n'
custody_token=$(
  printf '%s' "$custody_secret" |
    curl -fsS "$issuer/protocol/openid-connect/token" \
      --data-urlencode 'grant_type=client_credentials' \
      --data-urlencode 'client_id=signbird-test-custody' \
      --data-urlencode 'client_secret@-' |
    jq -er '.access_token'
)
unset custody_secret
owner_subject=$(
  printf '%s' "$custody_token" | python3 -c '
import base64, json, sys
payload = sys.stdin.read().split(".")[1]
print(json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["sub"])
'
)
```

Define a helper for the local provisioning calls. It passes the bearer token and optional approval header directly to curl.

```sh
custody_post() {
  local path="$1"
  shift
  printf 'Authorization: Bearer %s\n' "$custody_token" |
    curl -fsS --header @- -X POST "$signbird_url/v1/$path" "$@"
}

custody_post activation/totp | jq -er '.secret'
```

Add the returned setup key to your authenticator as a time-based entry. Confirm enrollment, generate the key and issue the certificate with three fresh codes. Wait for the authenticator to advance between operations because SignBird rejects reused codes.

```sh
read -rp 'Enrollment code: ' code
custody_post activation/totp/confirm -H 'Content-Type: application/json' \
  --data "$(jq -cn --arg code "$code" '{code: $code}')"

read -rp 'Fresh code for key creation: ' code
key_id=$(
  custody_post keys -H 'Content-Type: application/json' -H "X-TOTP-Code: $code" \
    --data '{"keystoreId":"pkcs12-test","algorithm":"ECDSA-P256","alias":"Portal automation test key"}' |
    jq -er '.keyId'
)

read -rp 'Fresh code for certificate issuance: ' code
credential_id=$(
  custody_post certificates -H 'Content-Type: application/json' -H "X-TOTP-Code: $code" \
    --data "$(jq -cn --arg key "$key_id" '{keyId: $key, alias: "Portal automation test certificate"}')" |
    jq -er '.credentialId'
)
unset code custody_token
```

An activation database operator registers the credential after approving its use for automatic signing. For the local Compose database, use the values from the previous steps:

```sh
docker compose exec -T postgres psql -U signbird -d signbird -v ON_ERROR_STOP=1 \
  -v credential_id="$credential_id" -v key_id="$key_id" \
  -v owner_issuer="$issuer" -v owner_subject="$owner_subject" <<'SQL'
INSERT INTO dedicated_signing_credentials
    (credential_id, key_id, label, owner_issuer, owner_subject)
VALUES (:'credential_id', :'key_id', 'Portal automation test', :'owner_issuer', :'owner_subject');
SQL
```

### Create the service account and sign a file

1. Open the [local portal](http://127.0.0.1:5173/#settings/service-accounts) as a user with the `signbird-admin` role. Open **Service accounts**.
2. Enter a unique **Client ID**, for example `signbird-demo-signer`. Use 3 to 63 lowercase letters, digits or hyphens, starting with a letter. Select **Portal automation test** and choose **Create service account**.
3. Copy the **Client Secret** while the confirmation is open. Have the custody identity [approve the grant](#owner-approval-for-automatic-signing) before signing. Put it in the job's secret store. Use the **Key ID** and **Credential ID** listed for the new account with the current [SignBird CLI](../cli/README.md#service-accounts).

For a local test, paste the secret into the terminal prompt and sign a fresh sample file:

```sh
make -C cli build
printf 'New service account secret: '
read -rs job_secret
printf '\n'
SIGNBIRD_CLIENT_SECRET="$job_secret" ./cli/bin/signbird login \
  -client-credentials -client-id signbird-demo-signer
unset job_secret

test_dir=$(mktemp -d)
printf 'SignBird automatic signing test\n' > "$test_dir/test.log"
./cli/bin/signbird sign -automatic -key "$key_id" -credential "$credential_id" "$test_dir/test.log"
```

The command creates `test.log.p7m` beside the sample without prompting for an OTP. If the portal shows **No dedicated signing credentials are available for assignment**, check the managed account list. Each registered credential can be assigned once. To create another account, provision and register another dedicated credential, using fresh TOTP codes for key creation and certificate issuance, then reopen **Service accounts** to reload the inventory.

The dedicated custody identity retains ownership of the key. A managed grant authorizes only automatic digest signing and retrieval of the corresponding public certificate. The signing backend checks that the credential still belongs to the registered custody identity and is usable. The grant remains bound to the exact credential and key. Personal credentials are outside the inventory. To revoke access, remove the grant using the SQL in [Automatic digest signing](#automatic-digest-signing). The managed account record retains its creation audit. Keycloak client lifecycle and secret rotation are available to the Keycloak operator.
