# Changelog

## Unreleased

- `ErrorCodes` names every code the directory sends, for example `rateLimited`.
- New: `rankArtifacts` (all usable keys, best first), the S/MIME `chain` in
  `encryptionArtifactsForSelection`, `MailerOtpPurpose.resetEncryption`, and
  `rawPopSigner` for a key that signs its proof with one plain signature.
- **BREAKING:** a signed change whose answer was lost is no longer reported as
  done (`reconciled_from_replay`) when the directory answers `nonce_replayed`.
  Retire, activate, revoke, withdraw and preferences are signed again once.
  After a lost arm, `GET /v1/msk` decides. Other changes throw the error, and
  the caller publishes again with a new proof.
- An answer that is cut off is reported as `pubkey_unreachable`, after the
  usual retries, and no longer as `server_error`.
- `MailerClient.verifyOtp` reports a wrong code as `otp_invalid` and an old one
  as `otp_expired`. The directory's own names for them have constants.
- **BREAKING:** removed code that had no user:
  - client methods that always threw or did nothing (`sendOtp`,
    `getSigningKey`, `requestVaultRecover`, `verifyVaultRecover`,
    `enrollMskForIdentity`, `replaceMskForIdentity`, `beginIdentityRecovery`),
    the second names `verifyOtp` (use `respondToChallenge`),
    `replaceMasterSigningKey` (use `verifyReplaceForIdentity`) and
    `getBestKey` (use `selectDirectoryKey`), and `identityState`;
  - `PgpEngine` and `SmimeEngine`: `PubkeyClient` takes the lists
    `pgpAlgorithms` and `smimeAlgorithms`;
  - the algorithm table (`getAlgorithm` and the rest), `OpenPgpRfc9980`,
    `CryptoProviderRegistry`, `keyCapabilities`, `HybridMsk`, the identity
    OPRF and CPace here (pairing keeps its own in `scomm_vault_client`),
    unused constants and error names, and `native/scomm_vault.dll`.
- **BREAKING:** removed the Rust directory client `crates/discovery`
  (`scomm-discovery`, with its WASM build). Use `secmail_pubkey_sdk`.
- **BREAKING:** removed the Rust vault-host client `crates/scomm-vault`. The
  Dart one stays in `packages/scomm_vault_client`; the app's vault is in
  `scomm-crypto`.
- **BREAKING:** removed the JavaScript lookup client `packages/js`
  (`@scomm/discovery`), which is not on npm.
- `parseGrantV1` lives in `scomm_vault_client` only, with the strict checks.
- `scomm_vault_client` is a dev dependency; `vault_dev` moved to `tool/`.
- Key lookup no longer drops published ECDH P-256, P-384 and P-521 keys
  (OpenPGP and S/MIME), S/MIME RSA keys and S/MIME ML-KEM-1024 + X448 keys.
- `PubkeyClient.getMe` and `getKeyLocation` read the mailbox's own data with a
  signed GET (`Authorization: Scomm-MSK`) instead of `POST /v1/mutate`.

## 2.0.0

- **BREAKING:** `secmail_pubkey_sdk` is discovery, mailer, keys, and MSK only.
  Writable legacy vault code under `lib/src/vault/*` is removed. Vault
  create/open/sync/pairing/recovery live in `packages/scomm_vault_client`
  (`KeyVault`). `PubkeyRuntime` no longer holds a `Vault` / `DeviceKeyStore`.
- Read-only `LegacyVaultMigrator` opens legacy SDK vault ciphertext and builds
  a CKVF generation-1 container (device + optional password/recovery pepper
  slots) via `scomm_vault_client`.
- Path dependency on `scomm_vault_client` (0.2.0) for the migrator.
- Dropped PBKDF2 `wrapVault` / `unwrapVault` / `exportKeyPackage` /
  `importKeyPackage`.
- `PubkeyClient` vault-host routes remain removed (use `VaultHostClient`).
- Conformance fixture `mailer-otp.json` verify body uses `sha256` (not email).
- `scomm_vault_client` 0.2.0: `KeyVault.rotateSigningKey` (D8 retire +
  `deletePrivate` for sign-only keys).
- Prior `1.3.x` Unreleased items (single-call MSK arm, grant parsing, mailer
  ID-token, LateInitializationError fix) ship with this cutover.

## 1.3.0

- Mailer client can prove a Gmail or Microsoft mailbox with an OIDC ID token
  (`fetchIdTokenConfig`, `createIdTokenChallenge`, `verifyIdToken`) and receive
  the same `otp_grant` the OTP verify call returns.
- `recoverWithGrant` and `DiscoveryBackupStore.getWithGrant` accept that grant
  directly. `recoverWithCode` and `get` still verify an OTP, then call them.
- Error codes for the ID-token path: `idtoken_not_supported`,
  `idtoken_challenge_invalid`, `idtoken_invalid`, `idtoken_replayed`,
  `idtoken_email_unverified`, `idtoken_email_mismatch`,
  `idtoken_subject_mismatch`.
