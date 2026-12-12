# SignBird

SignBird is a remote signing system. These instructions apply throughout the repository. The service READMEs document local startup and configuration.

## Structure and responsibilities

- `api-service/` exposes the public REST API. The contract is in `openapi.yaml`, the executable entry point in `cmd/api-service`, and the application code in `internal/api`. The service validates Keycloak access tokens and forwards key and certificate requests.
- `key-certificate-service/` manages ownership, metadata, and the lifecycle of keys, certificates, and credentials. The executable entry point is in `cmd/key-certificate-service`, the service logic in `internal/keycert`, and PostgreSQL access in `internal/db`.
- `web-portal/` contains the React, TypeScript, and Vite portal. It uses the public API contract and the Keycloak adapter with Authorization Code and PKCE. The local demo is available in development mode.
- `signature-activation-service/` implements the test-only TOTP approval flow and calls the internal PKCS#12 signer. Its entry point is in `cmd/signature-activation-service` and its logic in `internal/activation`.
- Each Go service is a separate module. Run Go commands from the root of the relevant module. Keep entry points under `cmd/` and application packages under `internal/`. Define explicit contracts between services.
- `document-signing-service/` uses Java 21, Spring Boot, PostgreSQL, and DSS for queued CAdES/P7M signing. Keep document preparation and assembly there. Persist jobs in PostgreSQL and temporary files on the private volume. PAdES/PDF and qualified signature activation through a trust service provider are planned. Digest mode keeps the document on the client.

- `sdk/go/` is the Go client SDK for local P7M assembly. Keep the REST transport and CMS implementation internal to the SDK. Use the shared OpenAPI contract and verify generated P7M files with an independent verifier.
- `cli/` contains the official Go command-line application. Keep CLI flags, prompts, and filesystem handling there and use the Go SDK for signing.

## Language

- Use English for source code, identifiers, comments, URLs, and all project documentation, including READMEs and agent instructions. Use English for URL paths, parameters, and fragments. Use English for all Web Portal copy, including labels, messages, and accessibility text.

## Go conventions and contracts

- Use the Go version declared by the module or a later compatible version. Format Go files with `gofmt`. Prefer the standard library and existing dependencies. Add packages and interfaces when they make a boundary explicit or simplify the code.
- Propagate request context to PostgreSQL and calls between services. Set consistent timeouts and release resources on error or cancellation. Keep diagnostic details in logs and return errors defined by the HTTP contract.
- For public API changes, update `api-service/openapi.yaml` first, then regenerate code and update handlers. Preserve compatibility under `/v1` unless a change is explicitly requested. Document inputs, responses, and errors.
- For data access changes, update the schema or queries in `key-certificate-service/internal/db/` and regenerate with `sqlc`. Update the generation sources and include the resulting generated code in the same change.
- Preserve idempotency and consistency across retries, concurrent requests, and interruptions. Register the PKCS#12 container and activate the key in the same transaction. Schema changes must support fresh installations and upgrades of existing databases. Use an explicit migration to alter an existing table.

## Identity, custody, and signing

- Verify the Keycloak access token signature, issuer, audience, and expiration. The project requires access tokens with the claim `typ=Bearer`. Derive owner identity from the verified `(iss, sub)` pair. Verify the calling service's identity on internal APIs.
- Populate the portal’s key and digest algorithm selectors from `GET /v1/keys/capabilities`. The Key & Certificate Service publishes the profiles supported by the test backend.
- Require a fresh TOTP code for test key creation, certificate issuance, renewal, alias updates, CSR generation, and certificate imports. Verify an imported certificate against the registered public key before creating a signing credential. Key & Certificate Service delegates verification to Signature Activation Service and shares its replay counter across mutations and signature approval. Digest signing uses CSC authorization followed by synchronous signing, with Base64 input and output. The portal accepts hexadecimal digests and converts them to Base64 before calling the API.
- Keep the CSC v2.2 digest profile under `/csc/v2`. Require the verified OAuth `service` scope, bind every TOTP-authorized SAD to the owner, client, credential, key, and digest, and consume it atomically before signing. Use CSC in the Go SDK, CLI, and Web Portal for interactive signing. The portal uses the returned request ID to open the saved signature in the existing history. Use CSC for automatic signing with service-scoped client credentials. Bind each automatic SAD to the grant ID and revision, check the grant under a PostgreSQL lock at consumption, and record the admission before contacting the signer. Keep key and certificate provisioning on the existing SignBird APIs.
- Automatic digest signing requires an explicit activation grant for the verified issuer, subject, client ID, and owned credential. Require initial approval and resumption by the credential owner with fresh TOTP. Allow the authenticated owner to suspend new requests. Persist the audit decision before contacting the signer. Interactive signatures, document signing, and key and certificate mutations retain their existing approval requirements.
- Service account administration requires the verified `signbird-admin` role. Only operator-registered dedicated credentials may be delegated. Keep the custody owner and key binding in the activation service. Return the Keycloak client secret only in the creation response and keep it out of storage outside Keycloak and out of logs.
- Check ownership for every operation that accesses a key, certificate, or credential. Return the same `404` for a missing resource and a resource owned by someone else.
- Reserve the `pkcs12-test` backend and local CA for development and testing. Store encrypted containers in the `bytea` column `pkcs12_objects.container` and decode them in memory when needed. The filesystem is used to import legacy containers. PostgreSQL backups include the containers.
- Use the optional `make dev-ca` and `make dev-ca-issue` targets to test CSR issuance and import against an independent development CA. Keep its keys and password in the Docker volume.
- Use `make dev-tsa` for the optional RFC 3161 development timestamp authority and `make dev-tsa-check` to verify its response against the step-ca root. Keep the TSA key and its generated password inside the development containers. Configure the signing service with `SIGNBIRD_TSA_URL`, and persist the selected P7M profile with the job. Store any requested content timestamp with the prepared digest before approval and reuse the exact token when assembling the signature. Route authenticated `POST /v1/timestamps/digest` requests to the same TSA configuration and enforce the per-identity PostgreSQL limit. Require the verified `signbird-admin` realm role for TSA settings and only accept exact deployment-allowlisted endpoints.
- Keep passwords, private keys, tokens, and approval material out of the repository, responses, and logs. Keep the container password outside the database. Use test credentials and synthetic data in tests and examples.
- In production, associate each key with its keystore instance through `keystoreId` and with its HSM object reference. The activation solution governs the use of non-exportable private keys. Keep requests bound to the approved key and backend even when that backend is unavailable.
- For signing and key destruction, verify the owner's approval for the specific operation in the activation service. For signing, bind approval to the key and the exact digest with a single-use challenge that expires. Require both application-level authentication and ownership checks and activation verification. For digest signing, specify the hash algorithm and signature scheme explicitly and verify that the input digest is used directly.

## Verifying changes

- CI generates `CHANGELOG.md` from Conventional Commits. Download it from the workflow run as the `changelog` artifact.

- GitHub Actions runs Go checks and PostgreSQL integration tests, Maven verification, and the portal build on pull requests and pushes to `main`. Keep `.github/workflows/ci.yml` aligned with the module Makefiles. Pull requests also validate each new commit against Conventional Commits. Use a header such as `feat(portal): add certificate filters`.

- Run `make check` from the repository root to verify all services with the local runtimes. The module Makefiles expose development commands for individual services. Use these targets in README examples.
- Run `make dev` from the root to start the local stack with Docker Compose and `make dev-down` to stop it. The realm credentials in `dev/` and the Compose settings are for development.
- Run `go test ./...` and `go vet ./...` in affected Go modules. Verify the build from the usual entry point when changing layout or startup.
- In the API Service, run `go generate ./...` after changing OpenAPI or the generation configuration.
- In the Document Signing Service, run `make check` to verify packaging and CAdES signatures. For workflow changes, also validate the downloaded CMS and its embedded file.
- In the Web Portal, run `npm run generate` after an OpenAPI change and `npm run build` to verify types and the bundle.
- In the Key & Certificate Service, run `sqlc generate` after changing the schema, queries, or `sqlc.yaml`.
- For integration tests, set `TEST_DATABASE_URL` to a dedicated PostgreSQL test database and run `SIGNBIRD_TEST_DATABASE_URL="$TEST_DATABASE_URL" go test -count=1 ./...` from the Key & Certificate Service root. The test uses a separate temporary schema. The PostgreSQL test runs only when the connection variable is set.
- When changing behavior, cover the most relevant regression at the appropriate level. Include denied-access cases for identity and ownership changes. Verify persistence and migrations on PostgreSQL. For changes that span services, verify the path through the public API when the environment allows it.
- Update the service README when startup, configuration, migration, or verification steps change. Report the checks you ran and those still outstanding.
