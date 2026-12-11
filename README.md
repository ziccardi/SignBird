# SignBird

SignBird is an open-source remote signing platform. It supports synchronous digest signing and queued CAdES/P7M signing with the original document embedded. The portal manages keys, certificates, and TOTP approvals.

The current stack is intended for development and testing. It uses a local certificate authority and encrypted PKCS#12 containers in PostgreSQL. Qualified signing, production HSM integration, and PAdES/PDF signing are planned.

## Quick start

Install Docker with the Compose plugin, then run from the repository root:

```sh
make dev
```

Open the [local portal](http://127.0.0.1:5173/) and sign in with `signbird-test` as both username and password. Set up your authenticator, generate a key, and issue a test certificate. Use a fresh code for each protected operation.

Use `make dev-logs` to follow the stack logs and `make dev-down` to stop the stack while retaining data in Docker volumes.

### External CA for development

Start the optional Smallstep CA with `make dev-ca`. In the portal, select a key, use **Generate CSR**, and download the request. Submit it to the CA from the repository root:

```sh
make dev-ca-issue CSR=/path/to/request.csr OUT=/path/to/output
```

Use **Import certificate** on the same key to upload `certificate.pem` and `issuer-chain.pem`. Use a fresh authenticator code for each portal operation. The imported certificate can then be selected when signing a P7M file. To verify that signature against the development CA, configure the verifier to trust the exported `root-ca.pem`.

The CA uses a dedicated document-signing profile and keeps its keys, generated password, and database in the `step-ca-data` Docker volume. Its endpoint has no published host port. This private CA issues test certificates. The portal also supports its built-in test issuer.

### Development timestamp authority

Run `make dev-tsa` to start SignServer Community and step-ca, provision a dedicated test TSA certificate, and verify an RFC 3161 response with OpenSSL. Run `make dev-tsa-check` to repeat the verification. The targets use Docker Compose, Bash, curl, and OpenSSL. On macOS, the verifier uses Homebrew OpenSSL 3 when the system binary is LibreSSL. Set `SIGNBIRD_TSA_OPENSSL` to use a specific executable.

The host endpoint is `http://127.0.0.1:8090/signserver/tsa?workerName=SignBirdTimestamp`. Compose services can use `http://signserver-tsa:8081/signserver/tsa?workerName=SignBirdTimestamp`. The SignServer image is AMD64 and uses emulation on ARM64 hosts.

The TSA certificate is valid for 24 hours by default. Run `make dev-tsa` again to provision a fresh certificate. This optional development TSA uses the local step-ca trust root. To enable CAdES-T signing, configure the [Document Signing Service timestamp authority](document-signing-service/README.md#timestamp-authority).

## Components

| Component | Responsibility |
| --- | --- |
| [Web Portal](web-portal/README.md) | React interface for identity, keys, certificates, and signing workflows |
| [API Service](api-service/README.md) | Public REST API, access token validation, and request routing |
| [Key & Certificate Service](key-certificate-service/README.md) | Key ownership, test certificate issuance and renewal, and PKCS#12 signing |
| [Signature Activation Service](signature-activation-service/README.md) | TOTP enrollment and operation-specific approval |
| [Document Signing Service](document-signing-service/README.md) | Persistent P7M queue, CAdES assembly with DSS, and expiring downloads |

The public contract is in [OpenAPI](api-service/openapi.yaml).

## Client SDKs

The [Go signing SDK](sdk/go/README.md) creates an attached P7M on the client using the SignBird digest-signing API. Build the [SignBird CLI](cli/README.md) with `make -C cli build` to try it against the development stack.

To test unattended signing with a managed service account, follow the [local setup guide](signature-activation-service/README.md#service-account-administration).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for development checks and pull request conventions. Report security issues using [SECURITY.md](SECURITY.md).

## License

SignBird source code is licensed under [Apache License 2.0](LICENSE). Dependencies retain their own licenses. The Document Signing Service uses DSS under LGPL 2.1. See its [distribution notes](document-signing-service/README.md#third-party-licensing) before packaging DSS with a binary or container image.
