import 'openssl_crypto.dart';
import 'package:secmail_pubkey_sdk/secmail_pubkey_sdk.dart';
import 'package:test/test.dart';

void main() {
  OpensslCryptoProvider.installDigests();
  group('protocolFamiliesFromPrimitives', () {
    test('does not advertise OpenPGP PQC without pgp_pqc engine', () {
      final mapped = protocolFamiliesFromPrimitives(
        sign: const ['ed25519', 'mldsa65'],
        keyAgreement: const ['x25519'],
        kem: const ['ml-kem-768'],
        engines: const {'pgp': true, 'smime': true},
      );
      final pgp = (mapped['families'] as Map)['pgp'] as List;
      expect(pgp, contains('openpgp-cv25519'));
      expect(pgp, contains('openpgp-ed25519'));
      expect(pgp, isNot(contains('openpgp-mlkem768-x25519')));
      expect(pgp, isNot(contains('openpgp-mldsa65-ed25519')));
      final smime = (mapped['families'] as Map)['smime'] as List;
      expect(smime, contains('smime-ed25519'));
      expect(smime, contains('smime-x25519'));
      expect(smime, isNot(contains('smime-mlkem768-x25519')));
    });

    test('advertises RFC 9980 pgp names when pgp_pqc is ready', () {
      final mapped = protocolFamiliesFromPrimitives(
        sign: const ['ed25519', 'mldsa65'],
        keyAgreement: const ['x25519'],
        kem: const ['ml-kem-768'],
        engines: const {'pgp': true, 'pgp_pqc': true},
      );
      final pgp = (mapped['families'] as Map)['pgp'] as List;
      expect(pgp, contains('openpgp-cv25519'));
      expect(pgp, contains('openpgp-mldsa65-ed25519'));
      expect(pgp, contains('openpgp-mlkem768-x25519'));
    });
  });

  test('algorithm 35 is allowed on version 4, the others only on version 6', () {
    expect(OpenPgpAlgorithms.acceptsRfc9980(version: 4, algorithmId: 35), isTrue);
    expect(OpenPgpAlgorithms.acceptsRfc9980(version: 4, algorithmId: 30), isFalse);
    expect(OpenPgpAlgorithms.acceptsRfc9980(version: 6, algorithmId: 30), isTrue);
    expect(OpenPgpAlgorithms.acceptsRfc9980(version: 6, algorithmId: 105), isFalse);
    expect(OpenPgpAlgorithms.isLibrePgpKyberId(105), isTrue);
  });

  test('algorithm names are sorted into RSA, ECC and PQC', () {
    expect(algorithmClassOf(OpenPgpAlgorithms.mlkem768X25519), AlgorithmClasses.pqc);
    expect(algorithmClassOf('openpgp-rsa4096'), AlgorithmClasses.rsa);
    expect(algorithmClassOf('openpgp-ed25519'), AlgorithmClasses.ecc);
  });
}
