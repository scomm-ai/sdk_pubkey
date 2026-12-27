import 'dart:convert';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:secmail_pubkey_sdk/secmail_pubkey_sdk.dart';
import 'package:test/test.dart';

import 'openssl_crypto.dart';

class _ScriptedAdapter implements HttpClientAdapter {
  _ScriptedAdapter(this.handler);

  final ResponseBody Function(RequestOptions options) handler;

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async =>
      handler(options);

  @override
  void close({bool force = false}) {}
}

ResponseBody _json(int status, Object body) => ResponseBody.fromString(
      jsonEncode(body),
      status,
      headers: {
        Headers.contentTypeHeader: ['application/json'],
      },
    );

Map<String, String> _signedFields(RequestOptions request) {
  final header = '${request.headers['Authorization']}';
  expect(header, startsWith('Scomm-MSK '));
  return {
    for (final part in header.substring('Scomm-MSK '.length).split(', '))
      part.substring(0, part.indexOf('=')):
          part.substring(part.indexOf('=') + 1),
  };
}

void main() {
  OpensslCryptoProvider.installDigests();
  const email = 'alice@example.com';
  final crypto = opensslCrypto();
  final seen = <RequestOptions>[];

  PubkeyClient client(ResponseBody Function(RequestOptions) answer) {
    seen.clear();
    final dio = Dio();
    dio.httpClientAdapter = _ScriptedAdapter((request) {
      seen.add(request);
      return answer(request);
    });
    return PubkeyClient(
      crypto: crypto,
      readBaseUrl: 'https://pubkey.test',
      writeBaseUrl: 'https://pubkey.test',
      dio: dio,
    );
  }

  test('own reads are signed GETs without a body', () async {
    final msk = await crypto.generateSigningKey('ed25519');
    final c = client((_) => _json(200, {'keys': <Object>[]}));
    await c.getMe(email: email, mskKey: msk);
    await c.getKeyLocation(
      email: email,
      keyId: '0123456789ABCDEF',
      mskKey: msk,
    );

    expect(seen.map((r) => '${r.method} ${r.uri}'), [
      'GET https://pubkey.test/v1/me',
      'GET https://pubkey.test/v1/keys/location?key_id=0123456789ABCDEF',
    ]);
    for (final (operation, payload, request) in [
      ('get_me', <String, String>{}, seen[0]),
      ('get_key_location', {'key_id': '0123456789ABCDEF'}, seen[1]),
    ]) {
      expect(request.data, isNull);
      final fields = _signedFields(request);
      expect(fields['principal'], emailSha256Hex(email));
      expect(fields['algorithm'], 'ed25519');
      expect(
        await crypto.verify(
          msk.publicKey!,
          canonicalSignedBytes(
            protocolVersion: int.parse(fields['version']!),
            operation: operation,
            principal: fields['principal']!,
            timestamp: int.parse(fields['timestamp']!),
            nonce: fields['nonce']!,
            payload: payload,
          ),
          decodeBase64Url(fields['signature']!),
        ),
        isTrue,
      );
    }
  });

  test('a read refused as a replay is signed again once', () async {
    final msk = await crypto.generateSigningKey('ed25519');
    final replay = _json(401, {
      'error': {'code': 'nonce_replayed', 'message': 'used'},
    });
    final c = client(
      (_) => seen.length == 1 ? replay : _json(200, {'keys': <Object>[]}),
    );
    await c.getMe(email: email, mskKey: msk);
    expect(seen, hasLength(2));
    expect(
      _signedFields(seen[0])['nonce'],
      isNot(_signedFields(seen[1])['nonce']),
    );
  });
}
