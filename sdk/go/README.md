# SignBird Go SDK

Create a CAdES-BES P7M containing a local document. The SDK supports SHA-256 with RSA PKCS#1 v1.5 or ECDSA. The SDK gets the selected credential's certificate and chain, builds the CMS attributes locally, and sends the digest of those attributes to SignBird. The original file stays on the client.

## Usage

Import `github.com/ziccardi/SignBird/sdk/go` as `signbird`. Supply a function that returns a current bearer token with the CSC `service` scope and a callback that obtains a fresh OTP from the user. The SDK calls the OTP callback just before `credentials/authorize` and uses the returned SAD in `signatures/signHash`. Returning an error from the callback cancels signing.

```go
client, err := signbird.NewClient(signbird.Config{
    BaseURL:     baseURL,
    AccessToken: accessToken,
})
if err != nil {
    return err
}
return client.SignP7M(ctx, output, input, signbird.SignOptions{
    CredentialID: credentialID,
    OTP:          requestOTP,
})
```

For a service account with an explicit automatic signing grant, set `SignOptions.Automatic` to `true`, supply `KeyID`, and leave `OTP` unset. Supply a function that returns the service account's access token with the CSC `service` scope. The SDK authorizes the digest through CSC without `authData`. The server verifies the grant before issuing the SAD and again before signing.

Use `ListCredentials` to discover credential IDs and certificate subjects. For interactive signing, `KeyID` can optionally check the credential against a selected key. The selected credential must have a currently valid signing certificate. Use an HTTPS base URL outside local development.

`SignP7M` takes an `io.Reader` and an `io.Writer`. It buffers the original and the generated P7M in memory, so callers should set input limits suitable for their applications. The SDK checks the returned signature against the credential's certificate before writing output.

To sign from the command line, see the [SignBird CLI](../../cli/README.md).

## Development

Run `make check` from this module. The tests use a local HTTP server in place of SignBird and exercise RSA and ECDSA signing, cancellation, and rejection of an invalid signature. When OpenSSL is available, they also verify the output independently and compare the extracted document to the original.

## License

SignBird is licensed under [Apache License 2.0](../../LICENSE).
