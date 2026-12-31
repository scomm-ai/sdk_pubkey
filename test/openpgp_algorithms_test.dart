import 'openssl_crypto.dart';
import 'package:secmail_pubkey_sdk/secmail_pubkey_sdk.dart';
import 'package:secmail_pubkey_sdk/src/runtime/pubkey_runtime.dart';
import 'package:test/test.dart';

void main() {
  OpensslCryptoProvider.installDigests();
  group('OpenPgpAlgorithms.advertised', () {
    test('classical only when rfc9980Ready is false', () {
      expect(
        OpenPgpAlgorithms.advertised(rfc9980Ready: false),
        OpenPgpAlgorithms.classicalAdvertised,
      );
      expect(
        OpenPgpAlgorithms.advertised(rfc9980Ready: false),
        isNot(contains(OpenPgpAlgorithms.mlkem768X25519)),
      );
    });

    test('includes RFC 9980 names when the engine can run them', () {
      final names = OpenPgpAlgorithms.advertised(rfc9980Ready: true);
      expect(names, containsAll(OpenPgpAlgorithms.classicalAdvertised));
      expect(names, contains(OpenPgpAlgorithms.mldsa65Ed25519));
      expect(names, contains(OpenPgpAlgorithms.mlkem768X25519));
      expect(names, contains(OpenPgpAlgorithms.mldsa87Ed448));
      expect(names, contains(OpenPgpAlgorithms.mlkem1024X448));
    });

    test('High names count as PQC', () {
      expect(OpenPgpAlgorithms.isPqcCatalogName('openpgp-mldsa87-ed448'), isTrue);
      expect(OpenPgpAlgorithms.isPqcCatalogName('openpgp-mlkem1024-x448'), isTrue);
      expect(OpenPgpRfc9980.isPqcCatalogName('openpgp-mlkem1024-x448'), isTrue);
    });
  });

  // A mailbox whose only key is High was "no key" to every client: its key
  // was not in the advertised list, so selection dropped it.
  test('a High-only mailbox key is selected', () {
    final client = createDiscoveryPubkeyClient(
      crypto: opensslCrypto(),
      readBaseUrl: 'https://pubkey.test',
      writeBaseUrl: 'https://api.pubkey.test',
    );
    final capabilities = {
      'families': {Families.pgp: client.pgpEngine.advertisedAlgorithms},
    };
    final high = {
      'family': Families.pgp,
      'algorithm': OpenPgpAlgorithms.mlkem1024X448,
      'purpose': Purposes.encryption,
      'key_id': 2,
    };
    final classic = {
      'family': Families.pgp,
      'algorithm': OpenPgpAlgorithms.cv25519,
      'purpose': Purposes.encryption,
      'key_id': 3,
    };
    expect(
      selectBestArtifact([high], capabilities, null, Purposes.encryption),
      high,
    );
    // Post-quantum still ranks before classical.
    expect(
      selectBestArtifact([classic, high], capabilities, null, Purposes.encryption),
      high,
    );
  });

  // Keys the app publishes and the engine encrypts to. One missing name makes
  // a mailbox with only that key look like it has no key.
  for (final (family, algorithm) in [
    (Families.pgp, 'openpgp-ecdh-p256'),
    (Families.pgp, 'openpgp-ecdh-p384'),
    (Families.pgp, 'openpgp-ecdh-p521'),
    (Families.smime, 'smime-rsa-oaep-sha256'),
    (Families.smime, 'smime-ecdh-p256'),
    (Families.smime, 'smime-ecdh-p384'),
    (Families.smime, 'smime-ecdh-p521'),
    (Families.smime, 'smime-mlkem1024-x448'),
  ]) {
    test('a mailbox with only $algorithm is selected', () async {
      final client = createDiscoveryPubkeyClient(
        crypto: opensslCrypto(),
        readBaseUrl: 'https://pubkey.test',
        writeBaseUrl: 'https://api.pubkey.test',
      );
      final key = {
        'family': family,
        'algorithm': algorithm,
        'purpose': Purposes.encryption,
        'key_id': 1,
      };
      expect(
        selectBestArtifact(
          [key],
          await client.discoveryCapabilities(),
          null,
          Purposes.encryption,
        ),
        key,
      );
    });
  }

  test('discovery client advertises PQC by default', () {
    final client = createDiscoveryPubkeyClient(
      crypto: opensslCrypto(),
      readBaseUrl: 'https://pubkey.test',
      writeBaseUrl: 'https://api.pubkey.test',
    );
    expect(
      client.pgpEngine.advertisedAlgorithms,
      contains(OpenPgpAlgorithms.mlkem768X25519),
    );
  });

  test('discovery client advertises PQC independent of subscription', () {
    final client = createDiscoveryPubkeyClient(
      crypto: opensslCrypto(),
      rfc9980Ready: true,
      readBaseUrl: 'https://pubkey.test',
      writeBaseUrl: 'https://api.pubkey.test',
    );
    expect(
      client.pgpEngine.advertisedAlgorithms,
      contains(OpenPgpAlgorithms.mlkem768X25519),
    );
  });

  test('discovery client advertises S/MIME classical and PQC', () {
    final client = createDiscoveryPubkeyClient(
      crypto: opensslCrypto(),
      readBaseUrl: 'https://pubkey.test',
      writeBaseUrl: 'https://api.pubkey.test',
    );
    expect(
      client.smimeEngine.advertisedAlgorithms,
      containsAll(SmimeAlgorithms.classicalAdvertised),
    );
    expect(
      client.smimeEngine.advertisedAlgorithms,
      contains(SmimeAlgorithms.ed25519),
    );
    expect(
      client.smimeEngine.advertisedAlgorithms,
      contains(SmimeAlgorithms.mlkem768X25519),
    );
  });
}
