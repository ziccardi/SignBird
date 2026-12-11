# SignBird Document Signing Service

The Java 21 service uses Spring Boot, PostgreSQL, and DSS to create CAdES Baseline-B and Baseline-T signatures with the original file embedded. The local flow uses active PKCS#12 test credentials, SHA-256, and either RSA PKCS#1 v1.5 or ECDSA.

## Try the workflow

Run `make dev` from the repository root. In the [portal](http://127.0.0.1:5173/#documents), open the P7M signing section. Select a key, a valid certificate, and a signature profile. Upload a non-empty file of up to 10 MB, then wait for the preparation worker. Review the file and credential, approve with a fresh authenticator code, and download the P7M when the status is ready.

The [OpenAPI contract](../api-service/openapi.yaml) defines the multipart upload, job listing and status, approval, and binary download. Upload and approval return `202 Accepted`. Every operation is scoped to the authenticated owner through the API Service.

## Timestamp authority

The **CAdES-BES** option produces a CAdES Baseline-B signature. **CAdES-T** adds an RFC 3161 timestamp over the CMS signature value. The optional multipart field `signatureProfile` accepts `CADES_BES` (default) or `CADES_T`. The chosen profile is stored with the job and returned by the API.

With **CAdES-T**, select **Also timestamp the original file** to request a second RFC 3161 token. The optional multipart field `contentTimestamp` enables this option and defaults to `false`. Other profiles reject `contentTimestamp=true`. The worker requests the content timestamp during preparation and stores it with the digest before approval. The resulting P7M includes the content timestamp as a signed CMS attribute and the signature timestamp as an unsigned attribute.

Configure the Document Signing Service with `SIGNBIRD_TSA_URL`, an administrator-controlled HTTP(S) RFC 3161 endpoint. Use HTTPS for a remote TSA. For local testing, run the following from the repository root:

```sh
make dev-tsa
SIGNBIRD_TSA_URL='http://signserver-tsa:8081/signserver/tsa?workerName=SignBirdTimestamp' make dev
```

With no TSA URL configured, a Baseline-T upload returns HTTP 503. If timestamping fails during preparation or after approval, the worker applies the existing retry policy and marks the job failed if the retries are exhausted. A Baseline-T job becomes ready only after the timestamp has been embedded.

### Timestamp settings in the portal

Users with the Keycloak realm role `signbird-admin` can open **Timestamp settings** to view the active TSA URL, choose an authorized endpoint, or restore the deployment default. The API checks the role on every read and update. The override is stored in PostgreSQL and applies to subsequent timestamp requests across instances.

Set `SIGNBIRD_TSA_ALLOWED_URLS` to a space-separated list of exact endpoints that administrators may select. The value of `SIGNBIRD_TSA_URL` is automatically included. The deployment controls this allowlist, and timestamp requests do not follow redirects. Use trusted hostnames and HTTPS for remote endpoints. If a previously saved URL is removed from the allowlist, the service uses the deployment default.

## Timestamp a digest

`POST /v1/timestamps/digest` accepts a bearer token and a JSON object with `digest` (standard Base64) and `hashAlgorithm` (`SHA-256` or `SHA-512`). Send the raw file digest. The endpoint returns the binary DER `TimeStampToken` with `Content-Type: application/pkcs7-mime`. The client can add that token to the CMS signed attributes before requesting a digest signature.

The endpoint uses `SIGNBIRD_TSA_URL` and allows 30 requests per minute per authenticated identity across instances sharing PostgreSQL. It does not require a signing credential or an authenticator code.

## Queue and storage

PostgreSQL stores job ownership, status, certificate information, the prepared digest, and expiration. The private Docker volume `document-storage` holds the original and signed file. The worker uses PostgreSQL row locks so interrupted jobs remain available after a restart. The activation service consumes the TOTP during approval and stores a job-specific grant for the approved key and digest. The worker uses that grant without storing the OTP or the user's access token.

The original is removed after the signed file is committed as ready, or when the job expires. Jobs can wait up to one hour for approval. After approval, signing has a 15-minute window. A failed processing step is retried up to twice. Signed files are available for repeated downloads for 24 hours by default, configurable with `SIGNBIRD_P7M_RETENTION_HOURS`. Cleanup runs while the service is active. The local volume belongs to a single host.

## Development

`make check` runs the Java build and tests. The tests assemble RSA and ECDSA CAdES documents, verify their CMS signatures independently, and check that the embedded file matches the original. The timestamp test uses a local RFC 3161 endpoint and verifies that the embedded token covers the CMS signature value. `make run` starts the service with the PostgreSQL connection, gateway and activation tokens, and storage directory configured as shown in `compose.yaml`.

## Third-party licensing

The service uses unmodified [DSS 6.4](https://github.com/esig/dss/tree/6.4#licenses) as a Maven dependency under [LGPL 2.1](https://spdx.org/licenses/LGPL-2.1-only.html). The source repository declares the Maven coordinates and version in `pom.xml`.

Before publishing a JAR or OCI image that includes DSS, prepare a release package with a prominent DSS notice, the LGPL 2.1 license text and applicable copyright notices, and equivalent access from the release to the complete corresponding source for the DSS modules shipped, including any patches. Also provide the SignBird sources and build instructions for the exact release so recipients can rebuild the service against an interface-compatible modified DSS build. Verify that procedure by rebuilding and validating a P7M signature. Keep the distribution terms consistent with section 6, including modification for personal use and reverse engineering to debug such modifications.


## License

SignBird source code is licensed under [Apache License 2.0](../LICENSE).
