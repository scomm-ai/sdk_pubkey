import 'openssl_crypto.dart';
import 'package:secmail_pubkey_sdk/secmail_pubkey_sdk.dart';
import 'package:test/test.dart';

void main() {
  OpensslCryptoProvider.installDigests();

  test('missing local MSK does not imply generate', () {
    expect(
      mustNotGenerateMsk(
        principalExists: true,
        localMsk: false,
        explicitRecovery: false,
      ),
      isTrue,
    );
  });
}
