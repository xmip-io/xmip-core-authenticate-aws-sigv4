# xmip-core-authenticate-aws-sigv4

Authenticate by AWS Signature Version 4, both sides: a request a Location sends signed with the access key a Party holds, and a far end's signed request read into a claim the gates check. A technology of [xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

The steps AWS documents, in order: a canonical form of the request, a string to sign naming the moment and the scope, a signing key derived from the secret through four HMACs, and the signature.

- **Outward**, `SigV4Presenter` presents an `aws-sigv4` identity in HTTP's `Authorization: AWS4-HMAC-SHA256` (ADR-0019 clause 3). Its value is the access key ID and its secret the secret access key.
- **Inward**, `SigV4Inward` reads a far end's request into a claim. That claim carries the string to sign, computed from the request itself, and the client's signature. `SigV4Authenticator` checks it against the secret it holds for the access key ID, in constant time. A request signed for another region or service than the far end answers for is refused first.

A transport hands the request to both sides as one challenge (`net::http::signing`):

1. the scope's line, `<region>/<service>`;
2. the head as it travels, which carries `x-amz-date`;
3. the body, where the request holds it.

The date and `x-amz-content-sha256` are the protocol's headers, and the technology writes them. A Message sent as it is read is signed by the hash in `x-amz-content-sha256`, taken by a first read (`PayloadHash`), and is never held. S3 asks for that header, and the aws-s3 technology writes it. Every header the request carries is signed, except its framing.

The module declares its own mechanism, `aws-sigv4`, a shared secret that authenticates at the transport (`mechanism()`). It is the mechanism's computation in its own module (the owner, 2026-12-04: *Each authentication should be in its module aka repo*). A transport keeps only what frames the signed request, and links no mechanism (ADR-0068).

`xmip-service` links the presenter, behind `authenticate-aws-sigv4`, which the AWS transports bring. The inward side serves the tests' far ends alone (open problem 33).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
