/// Canonical `principal` is the 64-character `identity_id` hex.
const int protocolVersion = 1;
const String protocolName = 'SComm/Pubkey';
const int timestampWindowMs = 5 * 60 * 1000;
const int nonceReplayTtlMs = timestampWindowMs + 60 * 1000;
const String mskAlgorithm = 'ed25519';

/// ML-DSA-65 concatenated with Ed25519. Enrollment stays [mskAlgorithm].
const String mskHybridAlgorithm = 'mldsa65-ed25519';
const int firstKeyId = 1;

/// The `operation` a signing artifact's `self_signature` is computed over
/// (see [PubkeyClient.setSigningKeyWithProof]) — distinct from the outer
/// MSK-signed envelope's own `operation`, but bound to the same
/// timestamp/nonce so the two can't be mixed and matched.
const String artifactPopOperation = 'artifact_pop';

abstract final class Operations {
  static const enrollMsk = 'enroll_msk';
  static const armMsk = 'arm_msk';
  static const replaceMsk = 'replace_msk';
  static const armReplacementMsk = 'arm_replacement_msk';
  static const setKeys = 'set_keys';
  static const setSigningKey = 'set_signing_key';
  static const requestKeyChallenge = 'request_key_challenge';
  static const setEncryptionKey = 'set_encryption_key';
  static const retireKey = 'retire_key';
  static const revokeKey = 'revoke_key';
  static const withdrawKey = 'withdraw_key';
  static const updatePreferences = 'update_preferences';
  static const getBestKey = 'get_best_key';
  static const getMe = 'get_me';
  static const getKeyLocation = 'get_key_location';
  static const reportVaultCoverage = 'report_vault_coverage';
  static const authorizeDevice = 'authorize_device';
  static const revokeDevice = 'revoke_device';
  static const listDevices = 'list_devices';
  static const completeDeviceEnrollment = 'complete_device_enrollment';
  static const vaultUpload = 'vault_upload';
  static const vaultGetCurrent = 'vault_get_current';
  static const vaultGetGeneration = 'vault_get_generation';
  static const vaultGetPendingMutations = 'vault_get_pending_mutations';
  static const cancelHighRiskMutation = 'cancel_high_risk_mutation';
  static const setRecoveryEnvelope = 'set_recovery_envelope';
  static const setVaultBackup = 'set_vault_backup';
  static const deleteVaultBackup = 'delete_vault_backup';
}

/// SComm: the user's choice of recovery-code format at setup
/// time (Owner decision).
abstract final class RecoveryCodeFormats {
  static const bip39 = 'bip39';
  static const random = 'random';
}

/// SComm: the user's choice of recovery-envelope scope at
/// setup time (Owner decision). `full` wraps both
/// VEK and AEK; `readOnly` wraps VEK only, so a device recovered with this
/// code can never sign a device-add mutation (no AEK to unwrap MSK with) —
/// same structural read-only rule already enforced for
/// limited-tier devices.
abstract final class RecoveryScopes {
  static const full = 'full';
  static const readOnly = 'read-only';
}

/// SComm: the three mutation kinds a client may honestly
/// declare on a [PubkeyClient.uploadVault] call, so the server can start a
/// grace-period bookkeeping row for it. Omitted entirely for routine content
/// mutations.
abstract final class HighRiskMutationKinds {
  static const deviceAdd = 'device_add';
  static const signingKeyRotation = 'signing_key_rotation';
  static const authorityGrant = 'authority_grant';
}

abstract final class Families {
  static const pgp = 'pgp';
  static const smime = 'smime';

  /// Third envelope name. Not accepted on the wire; ignored in capabilities.
  static const pq = 'pq';
}

/// Primitive class inside a family (RSA / ECC / PQC). Not a wire family.
abstract final class AlgorithmClasses {
  static const rsa = 'rsa';
  static const ecc = 'ecc';
  static const pqc = 'pqc';

  /// DSA / ElGamal / classic DH catalog rows.
  static const ffc = 'ffc';
}

/// Engine flags passed into [protocolFamiliesFromPrimitives].
abstract final class EngineFlags {
  static const pgp = 'pgp';
  static const pgpPqc = 'pgp_pqc';
  static const smime = 'smime';
}

/// Directory catalog names for OpenPGP (RFC 4880 classical + RFC 9980 PQC).
abstract final class OpenPgpAlgorithms {
  static const ed25519 = 'openpgp-ed25519';
  static const cv25519 = 'openpgp-cv25519';
  static const mldsa65Ed25519 = 'openpgp-mldsa65-ed25519';
  static const mlkem768X25519 = 'openpgp-mlkem768-x25519';

  /// RFC 9980 "High" profile (v6 keys): ML-DSA-87+Ed448 / ML-KEM-1024+X448.
  static const mldsa87Ed448 = 'openpgp-mldsa87-ed448';
  static const mlkem1024X448 = 'openpgp-mlkem1024-x448';

  /// RFC 9980 public-key algorithm IDs.
  static const rfc9980MlDsa65Ed25519Id = 30;
  static const rfc9980MlKem768X25519Id = 35;

  /// LibrePGP experimental Kyber (incompatible with RFC 9980).
  static const librePgpKyber768X25519Id = 105;
  static const librePgpKyber1024X448Id = 106;

  static const ecdhP256 = 'openpgp-ecdh-p256';
  static const ecdhP384 = 'openpgp-ecdh-p384';
  static const ecdhP521 = 'openpgp-ecdh-p521';

  /// Every classical key a mailbox can publish for encryption belongs here: a
  /// key with a name left out is dropped, and its owner looks like they have
  /// no key.
  static const classicalAdvertised = [
    cv25519,
    ed25519,
    ecdhP256,
    ecdhP384,
    ecdhP521,
  ];

  static bool isRfc9980Id(int id) => id >= 30 && id <= 36;

  /// Algorithm 35 is valid on version 4 and version 6. Every other RFC 9980
  /// algorithm is version 6 only.
  static bool acceptsRfc9980({
    required int version,
    required int algorithmId,
  }) {
    if (!isRfc9980Id(algorithmId)) return false;
    if (algorithmId == rfc9980MlKem768X25519Id) {
      return version == 4 || version == 6;
    }
    return version == 6;
  }

  static bool isLibrePgpKyberId(int id) =>
      id == librePgpKyber768X25519Id || id == librePgpKyber1024X448Id;

  static bool isPqcCatalogName(String? name) {
    if (name == null || name.isEmpty) return false;
    final n = name.trim().toLowerCase();
    return n == mldsa65Ed25519 ||
        n == mlkem768X25519 ||
        n == mldsa87Ed448 ||
        n == mlkem1024X448;
  }

  /// Discovery list. RFC 9980 names ship in every build; pass
  /// [rfc9980Ready]: false only for tests that simulate a classical-only client.
  static List<String> advertised({required bool rfc9980Ready}) {
    if (!rfc9980Ready) {
      return List<String>.from(classicalAdvertised);
    }
    return [
      ...classicalAdvertised,
      mldsa65Ed25519,
      mlkem768X25519,
      // A client that leaves these out drops a High-only address's keys as
      // unsupported, so it finds no key for that address.
      mldsa87Ed448,
      mlkem1024X448,
    ];
  }
}

/// Directory catalog names for S/MIME CMS (X25519, Ed25519, and hybrid PQC).
abstract final class SmimeAlgorithms {
  static const rsaOaepSha256 = 'smime-rsa-oaep-sha256';
  static const x25519 = 'smime-x25519';
  static const rsaPssSha256 = 'smime-rsa-pss-sha256';
  static const ed25519 = 'smime-ed25519';
  static const mlkem768X25519 = 'smime-mlkem768-x25519';
  static const mldsa65 = 'pqc-mldsa65';
  static const ecdhP256 = 'smime-ecdh-p256';
  static const ecdhP384 = 'smime-ecdh-p384';
  static const ecdhP521 = 'smime-ecdh-p521';

  /// "High" encryption: ML-KEM-1024 + X448.
  static const mlkem1024X448 = 'smime-mlkem1024-x448';

  /// Same rule as [OpenPgpAlgorithms.classicalAdvertised].
  static const classicalAdvertised = [
    x25519,
    ed25519,
    ecdhP256,
    ecdhP384,
    ecdhP521,
    rsaOaepSha256,
  ];

  static bool isPqcCatalogName(String? name) {
    if (name == null || name.isEmpty) return false;
    final n = name.trim().toLowerCase();
    return n == mlkem768X25519 ||
        n == mldsa65 ||
        n.contains('mlkem') ||
        n.contains('mldsa');
  }

  static List<String> advertised({required bool pqcReady}) {
    if (!pqcReady) {
      return List<String>.from(classicalAdvertised);
    }
    return [
      ...classicalAdvertised,
      mlkem768X25519,
      mldsa65,
      mlkem1024X448,
    ];
  }
}

abstract final class Purposes {
  static const masterSigning = 'master-signing';
  static const signing = 'signing';

  /// Discovery purpose for a signature-check public key.
  /// The private signing key is not a discovery purpose.
  static const verify = 'verify';
  static const verification = verify;
  static const encryption = 'encryption';
  static const keyAgreement = 'key-agreement';
  static const kem = 'kem';
  static const certificate = 'certificate';
  static const authentication = 'authentication';
  static const vaultWrapping = 'vault-wrapping';
  static const deviceSigning = 'device-signing';
}

abstract final class CryptoOperations {
  static const random = 'random';
  static const hash = 'hash';
  static const generateKey = 'generateKey';
  static const importKey = 'importKey';
  static const exportKey = 'exportKey';
  static const sign = 'sign';
  static const verify = 'verify';
  static const deriveSecret = 'deriveSecret';
  static const encrypt = 'encrypt';
  static const decrypt = 'decrypt';
  static const wrapKey = 'wrapKey';
  static const unwrapKey = 'unwrapKey';
}

abstract final class KeyProtection {
  static const software = 'software';
  static const osProtected = 'os-protected';
  static const hardwareBacked = 'hardware-backed';
  static const portableVault = 'portable-vault';
}

abstract final class RequirementLevels {
  static const required = 'required';
  static const preferred = 'preferred';
  static const supported = 'supported';
  static const unavailable = 'unavailable';
}

abstract final class KeyGenerationStatus {
  static const created = 'created';
  static const active = 'active';
  static const retired = 'retired';
  static const revoked = 'revoked';
}

abstract final class PublicationStatus {
  static const unpublished = 'unpublished';
  static const published = 'published';
  static const withdrawn = 'withdrawn';
  static const tombstoned = 'tombstoned';
}

abstract final class MaterialStatus {
  static const hot = 'hot';
  static const archived = 'archived';
  static const destroyed = 'destroyed';
}

abstract final class RevocationReason {
  static const unspecified = 'UNSPECIFIED';
  static const keyCompromise = 'KEY_COMPROMISE';
  static const deviceCompromise = 'DEVICE_COMPROMISE';
  static const superseded = 'SUPERSEDED';
  static const algorithmDeprecated = 'ALGORITHM_DEPRECATED';
  static const affiliationChanged = 'AFFILIATION_CHANGED';
  static const identityRevoked = 'IDENTITY_REVOKED';
  static const certificateRevoked = 'CERTIFICATE_REVOKED';
  static const ownerRequest = 'OWNER_REQUEST';
  static const administrative = 'ADMINISTRATIVE';
}

abstract final class MskStatus {
  static const pending = 'pending';
  static const armed = 'armed';
  static const replaced = 'replaced';
  static const revoked = 'revoked';
}

const int vaultFormatVersion = 1;
const String vaultAead = 'aes-256-gcm';

/// Argon2id parameters (OWASP device-class minimum: >=19 MiB, >=2 iterations,
/// parallelism 1). `memory` is in KiB, matching `package:cryptography`.
const String eekKdf = 'argon2id';
const int argon2idDefaultMemoryKib = 19456; // ~19 MiB
const int argon2idDefaultIterations = 3;
const int argon2idDefaultParallelism = 1;
const int eekSaltBytes = 16;

const int deviceAuthorizationVersion = 1;
const int enrollmentQrVersion = 1;
const int enrollmentHandshakeVersion = 1;
const int mskEnvelopeVersion = 1;
const int vaultRecordVersion = 1;
const int enrollmentTtlMs = 5 * 60 * 1000;
const String deviceKeyAlgorithm = 'ed25519';
const String enrollmentKem = 'x25519';
const String enrollmentKemFallback = 'p-256';
const String enrollmentHkdfInfo = 'scomm-enrollment-v1';
const String mskWrapInfo = 'scomm-msk-wrap-v1';
const String vrkWrapInfo = 'scomm-vrk-wrap-v1';

abstract final class EnrollmentState {
  static const created = 'QR_CREATED';
  static const waitingForApproval = 'WAITING_FOR_APPROVAL';
  static const active = 'ACTIVE';
  static const expired = 'EXPIRED';
  static const rejected = 'REJECTED';
}

abstract final class IdentityUxStates {
  static const noIdentity = 'no_existing_identity';
  static const authorized = 'existing_identity_authorized';
  static const unauthorized = 'existing_identity_unauthorized';
  static const enrollmentPending = 'enrollment_pending';
  static const waitingForApproval = 'waiting_for_previous_device_approval';
  static const enrollmentExpired = 'enrollment_expired';
  static const enrollmentRejected = 'enrollment_rejected';
  static const vaultSyncing = 'vault_synchronization_in_progress';
  static const vaultSynchronized = 'vault_synchronized';
  static const deviceRevoked = 'device_revoked';
  static const noPreviousDevice = 'no_authorized_previous_device_available';
  static const recoveryStarted = 'identity_recovery_started';
  static const otpRequired = 'otp_required';
  static const otpInvalid = 'otp_invalid_or_expired';
  static const newMskCreating = 'new_msk_being_created';
  static const identityRecovered = 'identity_successfully_recovered';
  static const historicalKeysUnavailable = 'historical_vault_keys_unavailable';
}

/// Mailbox OTP: 64-bit random value as 11 Base62 characters. Not TOTP.
abstract final class MailboxOtp {
  static const bits = 64;
  static const length = 11;
  static const alphabet =
      '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
  static const publicProductName = 'Scomm.AI';
  static const fromDisplayName = 'SComm.AI NoReply OTP';

  static String normalize(String input) {
    final compact = input.replaceAll(RegExp(r'[-\s]'), '');
    if (compact.length != length) return '';
    for (final ch in compact.split('')) {
      if (!alphabet.contains(ch)) return '';
    }
    return compact;
  }
}
