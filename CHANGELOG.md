# Changelog

All notable changes follow Keep a Changelog and semantic versioning.

## Unreleased

## 2.2.0 - 2026-12-31

### Added

- The direct package reads and writes detached AES-256-GCM records with
  caller-defined authenticated data and a configured plaintext limit.

### Changed

- Run CI with this repository's own `scripts/check.sh` and standard tools
  pinned in `tools/go.mod`: `go vet`, race-enabled tests, glippy, govulncheck,
  gosec, gitleaks and apidiff. The repository no longer depends on
  go-library-tools; `.golib.yaml`, `modules.json`, `packages.json`, the
  Makefile, the cspell setup and the `.verification` evidence are removed.

## 2.1.0 - 2026-12-15

### Added

- `Service.Seal` and `Service.Open` encrypt and decrypt one stored value in a
  single call each, returning and accepting the existing SEV1 encoding. The
  README gains a recipe for encrypting a database column with the row ID in
  the binding context.
- List `Service.Seal` and `Service.Open` among the public APIs of the
  decisions they follow, without changing any selected behaviour:
  - SECRETENVELOPE-DEC-001 sha256:169a12500cc4bb5e62a00890e23f4e44b469686d1a226701a42b07f60942e18e
  - SECRETENVELOPE-DEC-002 sha256:147d8176c459b213826637b0ba81f348851c74b8e267e5d66772ef0e83764e3e
  - SECRETENVELOPE-DEC-003 sha256:5c0bd82f8b061bfae66a1cbd337f4a5a2ef9be80e82b355fffa0beb1c54ae702
  - SECRETENVELOPE-DEC-004 sha256:c3a4e5b58e2184fcd1bdf5d8d6920b0193ca73a2a1aca37507d065e81e109c59
  - SECRETENVELOPE-DEC-006 sha256:dfca913d014a352b6b88447985755b7ec6771dbd608a43ebb4db7a67fde4abf2

### Maintenance

- Renew the lapsed specification authority review and rebind the AWS KMS
  operation and model sources to service/kms v1.64.1, the version the module
  builds against. The bound operations only skip serializing nil optional
  lists and maps (GrantTokens, DryRunModifiers, EncryptionContext), which
  changes nothing because the adapter rejects an empty encryption context
  before I/O, and the enum additions (ML-KEM key specs, encapsulation operations,
  resource owner types) touch no selected value; algorithms and provider
  policy are unchanged:
  - SECRETENVELOPE-DEC-007 sha256:098a408474e5d8aa645afd91a6400cf8d07ac468c33ac7678c08cb9282e7dfbd
  - SECRETENVELOPE-DEC-008 sha256:392e627fa173ee3e4390dd231aeb1d02af89d59c459158dd62db694673c608c6
  - SECRETENVELOPE-DEC-009 sha256:387b4b76618f23d7ad96e2b35a8f43a7f4c7b1db7311b402ecab64d6fa28d62f
  - SECRETENVELOPE-DEC-010 sha256:11558da6e17a078e90df999d973f38cbc4123f7faa08a10d663f6839e105cc9c

## 2.0.3 - 2026-12-02

### Fixed

- `Service.Encrypt`, `Service.Decrypt` and the keyring provider's
  `GenerateDataKey` and `DecryptDataKey` panicked when AES-GCM could not be
  built, such as under `GODEBUG=fips140=only`. They now return a sanitized
  error: the service's encrypt or decrypt operation error, and
  `keyring.ErrInvalidKeyring`.

### Changed

- List every `reflect.Kind` and AWS KMS signing algorithm explicitly in the
  nil-dependency and raw-signature switches for the Golib lint floor. The
  accepted algorithms and validation results are unchanged.

## 2.0.2 - 2026-10-22

### Changed

- Publish the current source and documentation with a fresh immutable tag.
- Build with Go 1.27.3 to address GO-2026-6809 in `crypto/x509`.
  Consumers should use Go 1.27.3 or newer.

### Documentation

- Clarify structural parsing versus authentication, context canonical bytes,
  transferred key ownership, nonce and erasure limitations, and provider-specific
  input/failure contracts without changing cryptographic or wire behavior.
- Correct SECRETENVELOPE-DEC-002 and SECRETENVELOPE-DEC-006 prose for structural
  parsing and caller-owned key/nonce extension points while preserving decision
  identities and historical digest entries.

## 2.0.1 - 2026-10-08

This maintenance release is compatible with the published
[v2.0.0](https://github.com/faustbrian/go-secret-envelope/releases/tag/v2.0.0)
API and persisted envelope format.

### Changed

- Adopt AWS KMS v1.61.3, core v1.47.2 and Smithy v1.28.4 as a coherent
  response-cleanup-compatible SDK set. Controlled transport coverage preserves
  exact context and binary wire values, sanitized failure categories,
  cancellation and response closure when interceptors reject a response.
  Rebind immutable AWS operation sources and append their decision history
  without changing the reviewed algorithms or provider policies.
  ([3ab8d7c557](https://github.com/faustbrian/go-secret-envelope/commit/3ab8d7c557b00dcc3049b8a4c3bbcf9636a0a0a5))
- Rebind the AWS KMS decisions to the selected immutable operation/model source:
  - SECRETENVELOPE-DEC-007 sha256:0f1d595f4a17a4baf8bb34f5f45d12ca1ea7e70627b78ae1b5025f778b9f40e0
  - SECRETENVELOPE-DEC-008 sha256:40216baebd422d96fbad4016138e3fe27e2fe34b465a8388e235931d404fd75a
  - SECRETENVELOPE-DEC-009 sha256:050db45a0396414af94fe574502a5e0d1c2b079df73501ef21fb5510ebc0f576
  - SECRETENVELOPE-DEC-010 sha256:e9d4b8c2e3ded1b05c11516312d81e1cc8b0550eb6cde06c007cc2cf81618ad7

### Maintenance

- Refresh the immutable reusable CI workflow while preserving the required
  verification contract.
  ([3c7674218d](https://github.com/faustbrian/go-secret-envelope/commit/3c7674218dd0209d0cd0185daf631274702fc2b6))

## 2.0.0 - 2026-10-05

### Security

- Bound direct AWS KMS key references and decrypt ciphertext blobs before
  copying or provider I/O.
- Discard provider-specific causes from root, KMS and signature errors while
  preserving stable package and genuine cancellation/deadline categories.
- Document the versioned threat model and owned residual-risk register.
- Provide direct private vulnerability-reporting and public support routes,
  with GitHub Discussions enabled for adoption questions.

### Changed

- Prepare v2 on main with the required `/v2` module/import suffix. Replace
  provider-specific `errors.Is`/`errors.As` handling with package categories
  and update imports; genuine context categories remain available.

- Adopt the checksum-verified `go-library-tools` v1.4.0 CLI, schema-v2
  cohesion contract, and repository-local cohesion and online specification
  gates without changing secret-envelope API or runtime behavior.
- Pin reusable CI to the immutable v1.4.0 W14-enforcement workflow while
  retaining the fail-closed required CI contract.

- Govern the externally attributable AES-GCM and AWS KMS contracts separately
  from the repository-owned envelope, context, keyring, and defensive policies
  in the [specification decision register](docs/specification-decisions.md).
- Replace copied repository tooling with the checksum-pinned
  `go-library-tools` v1.2.0 specification-governance contract while retaining
  package-owned policy and verification evidence.

### Documentation

- Complete installation, package-selection, ownership, lifecycle, concurrency,
  cancellation, error, troubleshooting, performance, platform, and operational
  guidance; add a compiler-checked keyring example; and link the canonical
  v1.5.3 ecosystem index.
- Correct the v1.0.0 date to 2026-08-26, matching the signed annotated tag and
  [published GitHub release](https://github.com/faustbrian/go-secret-envelope/releases/tag/v1.0.0).
- Remove the unsubstantiated `go-config` companion relationship and `New(Config)`
  construction classification from Cohesion metadata without changing
  dependencies or runtime behavior.
- Record the behavior-neutral reviews of AWS SDK for Go v2 KMS v1.55.0 through
  v1.59.0 and refresh the monitored release-feed digest without changing the
  selected KMS source bindings or adapter contract.
- Publish the module's family, capabilities, ownership, lifecycle, supported
  environments, package selection, and delivery status, and link the README to
  the immutable v1.4.0 ecosystem index and family guidance.

- Record the initial specification decisions and their immutable content pins:
  - SECRETENVELOPE-DEC-001 sha256:47e0973213358b254b7ca58296233b6779fcecdb761cf975c612d7492ae2b499
  - SECRETENVELOPE-DEC-002 sha256:79bc3d45a65daba75fca8d276dd6e7d237770f9e56b02eb583604771ea34963c
  - SECRETENVELOPE-DEC-003 sha256:5601f98b707eaa19046bcdd1b375d80029a37c331808042ef034d296e1e32808
  - SECRETENVELOPE-DEC-004 sha256:59c31c52421cc25ec5e0bca69676f1d23d0d03d6fdf2813b573781dd86878685
  - SECRETENVELOPE-DEC-005 sha256:c97e2dbb63e6a5db83263ac7c07d30c102462cf75391f161e3e315fcd52a6b61
  - SECRETENVELOPE-DEC-006 sha256:26f5820f770ce12afa485176f09508f052a3507281a38d5b5afcfad18710606f
  - SECRETENVELOPE-DEC-007 sha256:dfc96be96b5aefe65fa6a879ed37d9172e64e391b5cf43d98de84e988629a5af
  - SECRETENVELOPE-DEC-008 sha256:8a379228e294467ae9ca437cd631a5682f12e7522d9141243fcdfae10cd89fe6
  - SECRETENVELOPE-DEC-009 sha256:4cec1b0206c8d3496eed1377d7415db10d088e241f51c4d2552115d7f47c9289
  - SECRETENVELOPE-DEC-010 sha256:73d3bae189459cd356d2e73815a3bf8ab66712ed01eaba307eae9167eb0d20ce
- Replace archived monorepo links and completed execution artifacts with a
  standalone, human-oriented documentation structure.

## 1.0.0 - 2026-08-26

### Changed

- Exclude intentional nested modules from root local-proxy archives so local,
  bootstrap, CI, and public module checksums describe the same source
  boundary.

- Track the pinned documentation-tool lockfile so clean CI checkouts install
  the exact validated cspell dependency.

- Reconcile standalone dependency checksums against deterministic current
  module archives so CI, local verification, and release consumers resolve
  identical content.

- Harden standalone documentation validation with deterministic spelling and
  link checks, package-specific documentation gates, and repository-local
  contributor guidance.

### Documentation

- Link the package README to package-owned documentation.

### Added

- Authenticated AES-256-GCM envelope encryption with immutable encryption
  contexts and a versioned binary persistence representation.
- AWS KMS data-key generation and decryption through a least-privilege client
  contract.
- A provider-neutral versioned keyring adapter for wrapping data keys with
  application keys delivered by an external secret manager.
- Verify-only AWS KMS authentication for bounded externally signed raw
  statements with explicit RSASSA-PSS, ECDSA, or Ed25519 algorithms and
  secret-safe typed failures.
- Exact statement coverage, race, fuzz, API, security, vulnerability, and
  documentation gates.

### Changed

- Publish the module from its standalone `github.com/faustbrian/go-secret-envelope` identity while preserving its documented API and behavior.
- Increased the authenticated plaintext bound to 4 MiB for bounded encrypted
  evidence and object-storage payloads.
- Hardened exact context, envelope, wrapped-key, and AWS KMS signature request
  boundaries, including minimum and maximum valid envelope encodings.
- Documented rotation and custody requirements for externally delivered
  keyrings without introducing a cloud runtime dependency.
