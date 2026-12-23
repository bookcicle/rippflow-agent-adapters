# Publishing a verified adapter channel

The release workflow stages a signed artifact by default. Publishing is an explicit option for runs on main. The protected signing job and the publication job use separate GitHub environments. The publisher downloads the signed artifact from that run, verifies the index, and checks both files against its signed digests and official URLs.

Configure the adapter-registry-publication environment with required reviewers and restrict it to main. Set ADAPTER_REGISTRY_BUCKET, ADAPTER_REGISTRY_REGION and ADAPTER_PUBLISH_ROLE_ARN there. The role should accept only this repository and environment through GitHub OIDC. Limit get and put to the prod/rippflow-agent-adapters/v1/ prefix and permit listing that prefix so absent objects return NoSuchKey. An access denial stops the job. The CDN needs read access to that origin prefix. CloudFront adds /prod to the public request path. Keep /prod out of signed URLs.

For an empty channel only, use bootstrap as the base index. Otherwise use the current signed channel URL and a higher sequence number. The publisher compares the verified predecessor to the origin and uses conditional writes. It uploads immutable version files before advancing the channel. A changed predecessor needs a fresh signing run. A conflicting version requires a new version. For transient storage failures retry the failed publication job with the same signed bundle.

Verify the public channel URL and run the CLI adapter update check after publication. If the CDN still returns 403, check its origin mapping and access policy. Keep offline status visible until an authenticated index is available.

Run python3 -m unittest discover -s scripts -p 'test_publish_channel.py' to verify the local publication logic with an in-memory object store. These tests do not verify cloud permissions, a signing key, or public availability.

## Signer recovery and deployment

The production signer is stored in AWS Secrets Manager in us-east-1 using the identifier configured in the protected signing environment. Keep the signer separate from the CloudFormation stack. Never replace a key in place. The stack in infra/adapter-release-roles.yaml binds the signer to that exact secret ARN. The publisher has conditional write access under prod/rippflow-agent-adapters/v1/ only. It cannot retrieve the signing key. The public URL path version is independent of the signing key revision.

The GitHub environments adapter-release-signing and adapter-registry-publication require human approval from abarrafo and allow only main. The signing environment uses ADAPTER_SIGN_ROLE_ARN, ADAPTER_SIGNING_SECRET_ID and ADAPTER_RELEASE_KEY_ID. These are configuration identifiers. The job obtains the current key via OIDC and holds it in a temporary memory-backed file during signing. No GitHub secret copy is required. Emergency metadata uses the same protected environment.

A v1 installation cannot authenticate a v2-only signature. Ship the reviewed desktop build containing both public keys before advancing the release channel. The bundled sequence is 3. Begin an empty stable channel at sequence 4 or higher. Preserve all prior releases when advancing it. If the origin already has an index, fetch the exact signed predecessor. Never infer absence from an HTTP 403. Validate update checks and installation from the public URL on the upgraded app.
