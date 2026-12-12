# SignBird Web Portal

The React, TypeScript, and Vite portal lets you generate and inspect test keys, issue certificates, and renew them. When connected to the SignBird services, you can download the public key, certificate, and certificate chain in PEM format. Set an optional alias when creating a key or issuing a certificate. Edit aliases from the key and certificate details. The signing selectors show aliases, with an abbreviated identifier as a fallback. The portal loads available key and digest algorithms from the public capabilities endpoint.

## Full local stack

With Docker and Docker Compose running, run `make dev` from the SignBird root.
Open the [portal](http://127.0.0.1:5173/) and sign in with `signbird-test` as both username and password.
Compose starts PostgreSQL, Keycloak, the three Go services, the Java Document Signing Service, and the portal. The bundled realm and credentials are for local development.
Use `make dev-logs` to follow logs and `make dev-down` to stop the stack. Volumes preserve data between runs.

Under **Signing**, use **Sign a digest** to sign a hexadecimal digest via CSC with a fresh authenticator code. **Signing requests** shows dates, credential aliases when available, and statuses. The history remains available while the authenticator is disabled. Use **Sign a file** to queue P7M signatures. Each operation shows its next action when it is ready for approval or download.

Assign the optional OpenID Connect client scope `service` to `signbird-web` in Keycloak and enable **Include in token scope**. This applies to new and existing realms. If the portal already has a session, sign out and sign in again to request the scope. Follow the [CSC client setup](../api-service/README.md#csc-digest-signing) and the [Signature Activation Service guide](../signature-activation-service/README.md).

See the [Document Signing Service guide](../document-signing-service/README.md) to upload and sign a file as P7M.

To timestamp a file without signing it, open **Timestamp** and choose **File** or **Digest**. Select the hash algorithm, then request and download the DER timestamp token (`.tst`). The browser hashes files locally and sends only the digest to SignBird. For an existing digest, enter its hexadecimal representation. The timestamp operation uses the [configured timestamp authority](../document-signing-service/README.md#timestamp-authority).

**Timestamp settings** is available to users with the Keycloak realm role `signbird-admin`. A fresh development realm includes the `signbird-admin` test account with the same username and password. For an existing realm, create the realm role if needed and assign it to the intended administrators, then sign in again. The default development account `signbird-test` remains a regular user. [TSA endpoint configuration](../document-signing-service/README.md#timestamp-settings-in-the-portal)

**Service accounts** is available to users with the same realm role. Follow the [local service account setup](../signature-activation-service/README.md#service-account-administration) to configure Keycloak, provision a dedicated test credential, create an account in the portal and sign from the CLI.

## Local preview

From the `web-portal` directory, run the following commands with Node.js 22.12 or later.

```sh
make install
make run
```

Open the [demo](http://127.0.0.1:5173/?demo=1) to try the portal without external services. It uses simulated data held in memory and resets on reload. The demo is available only through the Vite development server.

## Connecting to SignBird services

1. Start PostgreSQL, the [Key & Certificate Service](../key-certificate-service/README.md), and the [API Service](../api-service/README.md).
2. Configure a public Keycloak OpenID Connect client, such as `signbird-web`. Disable Client authentication, enable Standard flow, and set PKCE to `S256`. For development, set Valid Redirect URIs to `http://127.0.0.1:5173/` and Web Origins to `http://127.0.0.1:5173`. Use an audience mapper to add the audience configured on both services, such as `signbird-api`, to the client access token. Create a test user in the realm.
3. Copy `.env.example` to `.env.local` and set the Keycloak URL, realm, and client ID. Use values consistent with the issuer configured in the Go services.
4. Restart Vite and open the [portal](http://127.0.0.1:5173/). Sign in as the test user, generate a key, and issue a certificate from the key detail.

In development, Vite proxies `/v1` to the API Service. The Keycloak adapter uses Authorization Code with PKCE and keeps tokens in memory. Variables prefixed with `VITE_` are public and become part of the bundle.

## Certificates issued by an external CA

From **Keys and certificates**, select a key and choose **Generate CSR**. Enter the common name required by your CA. Expand **Subject details** to set the optional organization, organizational unit, country, state or province, and locality. Confirm with a fresh authenticator code. The issuing CA applies its own subject policy. Download the PKCS#10 request and submit it to the CA. Then choose **Import certificate**, select the CA-issued certificate in PEM or DER format, optionally provide the PEM issuer chain, and confirm with a fresh code. The imported certificate appears under the key and supplies a signing credential.

For a local external issuer, see [External CA for development](../README.md#external-ca-for-development).

## Build and API contract

```sh
make generate
make build
```

Regenerate the TypeScript types whenever `../api-service/openapi.yaml` changes. The build writes static files to `dist/`. For deployment, serve `dist/` and proxy `/v1` to the API Service on the same origin. Configure Keycloak with the deployed portal’s exact redirect URI and origin.

## License

SignBird source code is licensed under [Apache License 2.0](../LICENSE).

Administrators can list realm users and reset their SignBird OTP enrollment from **Users**. See the [user administration setup](../signature-activation-service/README.md#administer-user-otp).

Under **Automatic signing**, credential owners can authorize, suspend, or resume automatic signing grants. Approval and resumption require a fresh SignBird OTP. See [owner approval](../signature-activation-service/README.md#owner-approval-for-automatic-signing).
