import 'dart:typed_data';

import '../constants.dart';
import '../errors.dart';

class CryptoCapabilities {
  const CryptoCapabilities({
    required this.id,
    required this.kind,
    required this.sign,
    required this.verify,
    required this.keyAgreement,
    required this.aead,
    required this.hash,
    required this.kem,
    required this.protections,
    required this.extractable,
    this.random = true,
    this.engines = const {},
  });

  final String id;
  final String kind;
  final List<String> sign;
  final List<String> verify;
  final List<String> keyAgreement;
  final List<String> aead;
  final List<String> hash;
  final List<String> kem;
  final List<String> protections;
  final List<bool> extractable;
  final bool random;
  final Map<String, bool> engines;
}

class KeyGenerateOptions {
  const KeyGenerateOptions({
    this.extractable = true,
    this.protection = KeyProtection.software,
    this.purpose,
  });

  final bool extractable;
  final String protection;
  final String? purpose;
}

class KeyRef {
  const KeyRef({
    required this.id,
    required this.algorithm,
    this.provider,
    this.purpose,
    this.publicKey,
    this.extractable = true,
    this.protection = KeyProtection.software,
  });

  final String id;
  final String algorithm;
  final String? provider;
  final String? purpose;
  final Uint8List? publicKey;
  final bool extractable;
  final String protection;
}

class PortablePrivateKey {
  const PortablePrivateKey({
    required this.algorithm,
    required this.encoding,
    required this.bytes,
    this.purpose,
    this.publicKey,
    this.extractable = true,
  });

  final String algorithm;
  final String encoding;
  final Uint8List bytes;
  final String? purpose;
  final Uint8List? publicKey;
  final bool extractable;
}

/// Cryptographic abstraction. Implementations must not know HTTP or OTP.
/// Algorithm names are protocol identifiers; [id] is an implementation choice.
abstract class CryptoProvider {
  String get id;
  String get kind;

  Future<CryptoCapabilities> capabilities();

  Future<bool> supports(
    String operation,
    String algorithm, {
    bool? extractable,
    String? protection,
    String? purpose,
  });

  Uint8List random(int length);

  Future<Uint8List> hash(String algorithm, List<int> data);

  Future<KeyRef> generateKey({
    required String algorithm,
    String? purpose,
    bool extractable = true,
    String protection = KeyProtection.software,
  });

  Future<KeyRef> generateSigningKey([
    String algorithm = mskAlgorithm,
    KeyGenerateOptions options = const KeyGenerateOptions(),
  ]) {
    return generateKey(
      algorithm: algorithm,
      purpose: options.purpose ?? Purposes.masterSigning,
      extractable: options.extractable,
      protection: options.protection,
    );
  }

  Future<KeyRef> generateEncryptionKey(
    String algorithm, [
    KeyGenerateOptions options = const KeyGenerateOptions(),
  ]) {
    return generateKey(
      algorithm: algorithm,
      purpose: options.purpose ?? Purposes.encryption,
      extractable: options.extractable,
      protection: options.protection,
    );
  }

  Future<Uint8List> sign(KeyRef key, List<int> payload);

  Future<bool> verify(
    List<int> publicKey,
    List<int> payload,
    List<int> signature, [
    String algorithm = mskAlgorithm,
  ]);

  Future<Uint8List> encrypt({
    KeyRef? key,
    List<int>? plaintext,
    String? algorithm,
  }) async {
    throw PubkeyException(
      ErrorCodes.unsupportedAlgorithm,
      'encrypt is not available on this provider',
    );
  }

  Future<Uint8List> decrypt({
    KeyRef? key,
    List<int>? ciphertext,
    String? algorithm,
  }) async {
    throw PubkeyException(
      ErrorCodes.unsupportedAlgorithm,
      'decrypt is not available on this provider',
    );
  }

  Future<Uint8List> deriveSecret(KeyRef privateKey, List<int> peerPublicKey) {
    throw PubkeyException(
      ErrorCodes.unsupportedAlgorithm,
      'deriveSecret is not available on this provider',
    );
  }

  Future<KeyRef> importPrivateKey(
    PortablePrivateKey portable, {
    bool? extractable,
    String protection = KeyProtection.software,
  });

  Future<PortablePrivateKey> exportPrivateKey(KeyRef key);

  Future<KeyRef> generateDeviceKey({
    bool extractable = false,
    String? protection,
  }) async {
    final preferred = protection ?? KeyProtection.osProtected;
    var chosen = preferred;
    if (protection == null &&
        !await supports(
          CryptoOperations.generateKey,
          'ed25519',
          extractable: extractable,
          protection: preferred,
          purpose: Purposes.authentication,
        )) {
      chosen = KeyProtection.software;
    }
    return generateSigningKey(
      'ed25519',
      KeyGenerateOptions(
        purpose: Purposes.authentication,
        extractable: extractable,
        protection: chosen,
      ),
    );
  }

  Future<KeyRef> generateMSK({
    bool extractable = true,
    String protection = KeyProtection.software,
  }) {
    return generateSigningKey(
      mskAlgorithm,
      KeyGenerateOptions(
        purpose: Purposes.masterSigning,
        extractable: extractable,
        protection: protection,
      ),
    );
  }
}
