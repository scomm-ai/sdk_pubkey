import '../errors.dart';

void assertNoMailboxAddress({required String url, Object? body}) {
  if (url.contains('@')) {
    throw PubkeyException(
      ErrorCodes.invalidRequest,
      'Discovery URL must not contain a mailbox address',
    );
  }
  if (body is! Map) return;
  for (final key in const {'email', 'address', 'mailbox', 'rfc5322'}) {
    if (body.containsKey(key)) {
      throw PubkeyException(
        ErrorCodes.invalidRequest,
        'Discovery request must not include $key',
      );
    }
  }
}

final _hex64 = RegExp(r'^[0-9a-f]{64}$');

void requireIdentityId(String identityId) {
  if (!_hex64.hasMatch(identityId)) {
    throw PubkeyException(
      ErrorCodes.invalidRequest,
      'identity_id must be 64 lowercase hex characters',
    );
  }
}

void requireMailboxSha256(String sha256) {
  if (!_hex64.hasMatch(sha256)) {
    throw PubkeyException(
      ErrorCodes.invalidRequest,
      'mailboxSha256 must be 64 lowercase hex characters',
    );
  }
}
