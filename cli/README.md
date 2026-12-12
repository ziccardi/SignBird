# SignBird CLI

Sign a local file as CAdES-BES using the [Go SDK](../sdk/go/README.md). SignBird receives only the digest to sign.

## Sign a local file

From the repository root, start the development stack with `make dev` and build the CLI:

```sh
make -C cli build
./cli/bin/signbird login
./cli/bin/signbird credentials
./cli/bin/signbird sign -credential CREDENTIAL_ID /path/to/document.pdf
```

The login opens Keycloak in your browser, requests the CSC `service` scope, and saves the access token and expiration in `signbird/session.json` under the OS user configuration directory. On Unix, the file is owner-only. Run `signbird login` again when the token expires or after upgrading from a CLI that used the earlier digest endpoint. A successful login replaces the previous session.

For another deployment, pass `-url https://signbird.example.com -issuer https://auth.example.com/realms/signbird` to `login`. The CLI uses the SignBird URL saved with the session. Set `SIGNBIRD_ACCESS_TOKEN` to use an externally obtained token, and pass `-url` to `sign` if it is for a different URL from the development default.

Choose a credential ID from `signbird credentials`. When signing, enter a fresh authenticator code. CSC authorization and digest signing run through the SDK. The CLI writes `document.pdf.p7m` next to the original and refuses to overwrite an existing output.

## Keycloak client setup

Fresh development realms include the `signbird-cli` client. For an existing realm, add an OpenID Connect client with the following settings in the Keycloak admin console:

- Client ID `signbird-cli` with client authentication disabled and Standard flow enabled.
- Direct access grants disabled and PKCE method `S256`.
- Valid redirect URI `http://127.0.0.1:58743/callback`.
- Assign the OpenID Connect client scope `service` as optional and enable **Include in token scope** on that scope. See [CSC client setup](../api-service/README.md#csc-digest-signing).
- In the dedicated client scope, add an Audience mapper with `signbird-api` as the included custom audience and enable **Add to access token**. Use the audience configured in the API if it differs.

You can pass `-client-id` to `login` if the client has a different ID.

## Development

Run `make check` from this module to validate the CLI. The build uses the Go SDK from the same checkout, so build it from a clone of the repository.

## License

SignBird is licensed under [Apache License 2.0](../LICENSE).

## Service accounts

Use a dedicated confidential Keycloak client with **Service accounts roles** enabled, browser and password flows disabled, the same API audience mapper described above, and the optional `service` scope. In an existing realm, assign that scope to each existing signing service account and run `signbird login -client-credentials` again. Provision a signing credential owned by the service account and have an activation operator grant automatic signing for that specific credential. See the [activation service setup](../signature-activation-service/README.md#automatic-digest-signing).

Administrators can also [create a managed service account in the portal](../signature-activation-service/README.md#service-account-administration). Use the client ID and secret shown at creation and the dedicated key and credential IDs in the account list.

Inject the client secret into `SIGNBIRD_CLIENT_SECRET` from the job's secret store, then run:

```sh
./cli/bin/signbird login -client-credentials -client-id bank-log-signer
./cli/bin/signbird sign -automatic -key KEY_ID -credential CREDENTIAL_ID /path/to/log.txt
```

The login command requests a CSC `service` token without opening a browser and saves only the access token, expiration, and API URL. Automatic signing uses the credential grant to obtain a SAD. Run the login command again when the token expires. Use a dedicated OS account or separate configuration directory for unattended jobs, since a successful login replaces the current CLI session. Use `-issuer` and `-url` on login for a different deployment.
