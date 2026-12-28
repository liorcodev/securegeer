# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0] - 2026-12-28

### Changed

- **Breaking:** `jwt`, `verifyJwt` and `JWTWithRotation` require secrets of at least 32 characters
  and throw `JWTInvalidSecretError` otherwise.

### Fixed

- `expiresIn: 0` and `notBefore: 0` are no longer ignored, and non-finite values such as `NaN` throw
  `JWTInvalidTimeFormatError` instead of creating a token that never expires.
- `gracePeriodVersions: 0` no longer accepts the previous secret, in both JWT and encryption key
  rotation.
- Tokens with a non-numeric `exp` or `nbf` are rejected, and `exp: 0` counts as expired.
- Headers and payloads that are not objects throw a `JWTError` instead of a `TypeError`.
- Signatures that are not canonical base64url (padding, whitespace) are rejected.
- `EncryptionWithRotation` throws `DecryptionError` instead of a plain `Error`.
- `JWTWithRotation.verify` now throws the real error, such as `JWTExpiredError`, instead of
  `JWTInvalidSignatureError` when an older secret also exists.

## [1.0.1] - 2026-11-23

### Changed

- Added repository and author metadata to `package.json`.
- Updated the logo source in the README.

## [1.0.0] - 2026-11-20

### Added

- `securegeer/encryption`: AES-256-GCM `encrypt`, `decrypt`, `decryptJSON`, `generateSecret`, with
  stateless key rotation.
- `securegeer/jwt`: `jwt`, `verifyJwt`, `decodeJwt` (HS256/384/512), `JWTWithRotation` and typed
  errors.
- `securegeer/hmac`: `hmacSign` and `hmacVerify`.
- `securegeer/hash`: `hashPassword`, `verifyPasswordHash` and `sha256`.
- Zero runtime dependencies; works in Cloudflare Workers, Bun, Deno, browsers and Node.js 18+.
- MIT license.

[2.0.0]: https://www.npmjs.com/package/securegeer/v/2.0.0
[1.0.1]: https://www.npmjs.com/package/securegeer/v/1.0.1
[1.0.0]: https://www.npmjs.com/package/securegeer/v/1.0.0
