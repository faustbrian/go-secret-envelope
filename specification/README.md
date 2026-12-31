# Specification Conformance Matrix

[Specification decisions](../docs/specification-decisions.md)

The executable lane proves repository behavior. Empty fixture,
interoperability, and differential lanes mean no official corpus, live
provider, or maintained-peer agreement is claimed. AWS recording-client and controlled real-SDK HTTP tests are bounded to the
pinned SDK seam and synthetic wire responses; they do not contact AWS.

NIST release authorities reuse the official stable publication bytes because
the corresponding CSRC HTML release pages contain request-specific transforms
and cannot serve as reproducible content pins. The 90-day review remains
responsible for checking supersession; the online gate detects in-place changes
to the official publication artifacts.

## Upstream review history

### 2026-12-15

- The 90-day authority review from 2026-09-05 lapsed. Every pinned NIST, FIPS
  and RFC source, release page and errata page was re-fetched and still
  matches its reviewed digest.
- The rolling KMS path feed changed. Its new entries run through
  `ec9397cea94f` (2026-12-15) and include the service/kms v1.64.1 release
  commit `69047b977c7acff605b90d8932593cdc8f474337`, which is the version
  go.mod already selects. Rebind the four immutable operation and model
  sources to that commit. GenerateDataKey, Decrypt and Verify only skip
  serializing nil optional lists and maps (GrantTokens, DryRunModifiers,
  EncryptionContext). This changes nothing for the adapter, because
  provider.go rejects an empty encryption context before any I/O. enums.go
  adds ML-KEM key specs, Encapsulate/Decapsulate operations and resource owner
  types, and SigningAlgorithmSpec is byte-identical. No selected algorithm,
  field or provider policy changes.
- The pinned feed state also contains service/kms v1.65.0 ("Release
  2026-12-14", `720b36e88ae4`). It was observed and is not adopted; these
  bindings are not certified for it.
- Build graph: go.mod selects service/kms v1.64.1 with core
  aws-sdk-go-v2 v1.49.1 and smithy-go v1.30.0. The four pins cover the KMS
  operation and model files only, not the Smithy or core runtime.
- Independent review (2026-12-15, head
  9ecfb10d6cecf2c8df67fe5de4c2d1acefa8c7e6): Confirmed that
  refs/tags/service/kms/v1.64.1 resolves to commit
  69047b977c7acff605b90d8932593cdc8f474337, a descendant of the previously
  bound c88f24ba4a32e01258202d54f33bc67598b9e041, and that go.mod selects that
  version. Compared GenerateDataKey, Decrypt and Verify between the two
  commits: the only code changes skip serializing nil optional lists and maps
  (GrantTokens, DryRunModifiers, EncryptionContext); request fields, response
  deserializers and middleware are unchanged. In types/enums.go the
  DataKeySpec, EncryptionAlgorithmSpec, MessageType and SigningAlgorithmSpec
  values are unchanged, and the new enum values (including ML-KEM and
  resource-owner types) fall outside the closed allowlist. The adapter always
  sends a non-empty encryption context and never sets the newly guarded lists,
  so the AWS KMS decisions 007 through 010 keep their selected behaviour. Only
  their specification and version fields changed, and the decision ledger
  matches the register under the specification check, which also
  re-verified every authority digest online. RFC 8017 and 8032 errata are
  unchanged since 2026-08-30, and SP 800-38D (Rev. 1 only at pre-draft) and
  FIPS 180-4 remain current. This review does not certify kms v1.65.0, the
  smithy-go or core runtime serializers, or live AWS KMS behaviour.

### 2026-10-08

- Adopt KMS v1.61.3 at `c88f24ba4a32e01258202d54f33bc67598b9e041`
  with core v1.47.2 and Smithy v1.28.4. Refresh the four immutable
  operation/model bindings and the rolling release-feed observation.
- Controlled real-SDK HTTP fixtures preserve exact context, binary values,
  resolved key identity, raw verification, failure categories and cancellation.
  Received bodies close on success, errors and both interceptor abort stages.
  The same abort fixtures fail on the bot's KMS v1.59.0 graph.
- Schema-based serialization and centralized retry tracing do not expand the
  owned algorithm allowlist or change persisted envelope bytes. These synthetic
  fixtures do not qualify live AWS permissions, credentials or caller retries.

### 2026-10-03

- Reviewed the rolling KMS path feed through the v1.61.1 release commit
  `52ba2565aefa81106ba8aca112e7c42176cc28a7` (2026-09-24), compared with the
  previously reviewed v1.59.0 commit
  `afdc89fb3e9277f2c13acbdbe088c8c32aab38f9`. The intervening releases move
  retry-header handling into retry middleware (v1.60.0), enable schema-based
  serialization (v1.61.0), and update SDK dependencies (v1.61.1).
  The GenerateDataKey, Decrypt and Verify input/output declarations and enum
  source are unchanged between those commits; their generated transport code
  is not byte-identical. This review updates only the release-feed observation,
  retaining the repository's v1.55.0 dependency and immutable operation/model
  source bindings. It does not upgrade the SDK or certify the newer transport.
  Feed changes remain subject to the online authority gate; the other authority
  pins, global review date and specification decisions are unchanged.

### 2026-09-05

- The AWS SDK for Go v2 KMS path feed added the v1.59.0 release commit
  `afdc89fb3e9277f2c13acbdbe088c8c32aab38f9` and its
  `08c63d9df4a4327e0c8f79346e42acd04eece2c2` tracing-middleware change, while
  its rolling window removed the `e022bf511ea59ead5f366e513e61ab1d4c913b35`
  2026-07-31.2 release and
  `5555cc0a2e694fbe77563e7b35159d3d2ee3022c` smithy-go v1.27.6 update.
  The GenerateDataKey, Decrypt, Verify, and enum sources are byte-identical
  between v1.58.0 and v1.59.0. The only KMS source change removes the generated
  client's retry-loop span registration because the central retry middleware
  now owns that span. It changes neither the selected requests, responses,
  validation, bounds, nor algorithms, so the repository retains its reviewed
  v1.55.0 source bindings.

### 2026-09-03

- AWS SDK for Go v2 KMS advanced from service/kms v1.55.0 commit
  `4fef3455fe2dcb5ea3de4e9fbacf889b84c8a255` to v1.58.0 commit
  `5a5ee7a736838df1cb7c39f2b3f5d78bed226463`. The reviewed operation-file
  changes move generated transport middleware without changing the request and
  response fields, validation, raw-message bound, or algorithm semantics used
  by the four KMS decisions; the enum source remains byte-identical. The change
  is behavior-neutral for the repository's fixed request, identity, allowlist,
  response-matching, and bounds contracts, so the pinned v1.55.0 source
  bindings remain selected.

| Decision | Sources | Executable evidence | Other evidence |
| --- | --- | --- | --- |
| SECRETENVELOPE-DEC-001 | `nist-sp800-38d-source`, `fips197-source` | `TestServiceEncryptsAndDecryptsAnAuthenticatedEnvelope`, `TestProviderWrapsAndUnwrapsDataKeysByReferenceAndContext` | Not assessed |
| SECRETENVELOPE-DEC-002 | `nist-sp800-38d-source` | `TestServiceEncryptsAndDecryptsAnAuthenticatedEnvelope`, `TestEnvelopeParsingRejectsMalformedOrOversizedInput` | `FuzzParseEnvelope` |
| SECRETENVELOPE-DEC-003 | `nist-sp800-38d-source` | `TestContextIsCanonicalAndImmutable`, `TestServiceRejectsAContextSwap`, `TestProviderAuthenticatesReferenceContextAndCiphertext` | Not assessed |
| SECRETENVELOPE-DEC-004 | `nist-sp800-38d-source` | `TestEnvelopeParsingRejectsMalformedOrOversizedInput`, `TestEnvelopeAcceptsExactSizeLimits` | `FuzzParseEnvelope` |
| SECRETENVELOPE-DEC-005 | `nist-sp800-38d-source` | `TestProviderWrapsAndUnwrapsDataKeysByReferenceAndContext`, `TestProviderUsesExactBoundedWireAllocations` | Not assessed |
| SECRETENVELOPE-DEC-006 | `nist-sp800-38d-source` | `TestServiceRejectsInvalidKeyMaterialAndEntropy`, `TestProviderRejectsEntropyFailures`, `TestProviderRejectsInvalidGenerateResponsesAndZeroizesKeys` | Not assessed |
| SECRETENVELOPE-DEC-007 | `aws-kms-generate-source`, `aws-kms-decrypt-source`, `aws-kms-enums-source` | `TestProviderGeneratesAnAES256DataKey`, `TestProviderDecryptsWithTheExactKeyAndContext` , `TestSDKWireRoundTripPreservesEnvelopeBindings`, `TestSDKClosesReceivedBodiesWhenInterceptorsReject`, `TestSDKDataKeyFailureCategoriesAndCleanup`, `TestSDKPreservesCallerCancellation`| Not assessed |
| SECRETENVELOPE-DEC-008 | `aws-kms-decrypt-source`, `aws-kms-generate-source`, `aws-kms-enums-source` | `TestProviderGeneratesAnAES256DataKey`, `TestProviderDecryptsWithTheExactKeyAndContext`, `TestProviderRejectsDecryptFailuresAndMalformedResponses` , `TestSDKWireRoundTripPreservesEnvelopeBindings`, `TestSDKDataKeyFailureCategoriesAndCleanup`| Not assessed |
| SECRETENVELOPE-DEC-009 | `aws-kms-verify-source`, `aws-kms-enums-source`, `rfc8017-source`, `fips186-5-source`, `rfc8032-source`, `fips180-4-source` | `TestSignatureVerifierAuthenticatesExactRawMessage`, `TestSignatureVerifierAcceptsReviewedRawAlgorithms`, `TestSignatureVerifierRejectsInvalidConstructionAndRequests` , `TestSDKVerifyWireAndFailureCategories`| Not assessed |
| SECRETENVELOPE-DEC-010 | `aws-kms-verify-source` | `TestSignatureVerifierAcceptsExactRequestLimits`, `TestSignatureVerifierClassifiesFailuresWithoutRenderingCauses`, `TestSignatureVerifierRejectsInvalidConstructionAndRequests` , `TestSDKVerifyWireAndFailureCategories`, `TestSDKClosesReceivedBodiesWhenInterceptorsReject`, `TestSDKPreservesCallerCancellation`| Not assessed |
| SECRETENVELOPE-DEC-011 | `nist-sp800-38d-source`, `fips197-source` | `TestDetachedCompatibility`, `TestBindingRequired`, `TestNoPartialOutput`, `TestConfigurationAndAuthentication` | Not assessed |
