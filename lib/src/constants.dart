/// Canonical `principal` is the 64-character `identity_id` hex.
const int protocolVersion = 1;
const String protocolName = 'SComm/Pubkey';
const String mskAlgorithm = 'ed25519';

/// ML-DSA-65 concatenated with Ed25519. Enrollment stays [mskAlgorithm].
const String mskHybridAlgorithm = 'mldsa65-ed25519';

/// The `operation` a signing artifact's `self_signature` is computed over
/// (see [PubkeyClient.setSigningKeyWithProof]) — distinct from the outer
/// MSK-signed envelope's own `operation`, but bound to the same
/// timestamp/nonce so the two can't be mixed and matched.
const String artifactPopOperation = 'artifact_pop';

abstract final class Operations {
  static const armMsk = 'arm_msk';
  static const armReplacementMsk = 'arm_replacement_msk';
  static const setKeys = 'set_keys';
  static const setSigningKey = 'set_signing_key';
  static const requestKeyChallenge = 'request_key_challenge';
  static const setEncryptionKey = 'set_encryption_key';
  static const retireKey = 'retire_key';
  static const activateKey = 'activate_key';
  static const revokeKey = 'revoke_key';
  static const withdrawKey = 'withdraw_key';
  static const updatePreferences = 'update_preferences';
  static const getMe = 'get_me';
  static const getKeyLocation = 'get_key_location';
  static const authorizeDevice = 'authorize_device';
}

abstract final class Families {
  static const pgp = 'pgp';
  static const smime = 'smime';

  /// Third envelope name, used for `pqc-*` keys. Ignored in capabilities.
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
  static const encryption = 'encryption';
  static const keyAgreement = 'key-agreement';
  static const kem = 'kem';
  static const certificate = 'certificate';
  static const authentication = 'authentication';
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
}

abstract final class KeyProtection {
  static const software = 'software';
  static const osProtected = 'os-protected';
  static const hardwareBacked = 'hardware-backed';
}

abstract final class RequirementLevels {
  static const required = 'required';
  static const preferred = 'preferred';
  static const supported = 'supported';
  static const unavailable = 'unavailable';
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

const int deviceAuthorizationVersion = 1;
const String deviceKeyAlgorithm = 'ed25519';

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
