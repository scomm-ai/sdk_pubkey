import 'openssl_crypto.dart';
import 'dart:convert';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:secmail_pubkey_sdk/secmail_pubkey_sdk.dart';
import 'package:test/test.dart';

class _ScriptedAdapter implements HttpClientAdapter {
  _ScriptedAdapter(this.handler);

  final Future<ResponseBody> Function(RequestOptions options) handler;

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) {
    return handler(options);
  }

  @override
  void close({bool force = false}) {}
}

ResponseBody _jsonOk(Object body) {
  return ResponseBody.fromString(
    jsonEncode(body),
    200,
    headers: {
      Headers.contentTypeHeader: ['application/json'],
    },
  );
}

ResponseBody _jsonError(String code, {int status = 409}) {
  return ResponseBody.fromString(
    jsonEncode({'error': code, 'message': code}),
    status,
    headers: {
      Headers.contentTypeHeader: ['application/json'],
    },
  );
}

void main() {
  OpensslCryptoProvider.installDigests();
  group('PubkeyClient', () {
    test('initializes headlessly and signs a mutation envelope', () async {
      final crypto = opensslCrypto();
      final msk = await crypto.generateSigningKey('ed25519');
      final calls = <RequestOptions>[];
      final dio = Dio();
      dio.httpClientAdapter = _ScriptedAdapter((options) async {
        calls.add(options);
        return _jsonOk({'key_id': 1});
      });

      final client = PubkeyClient(
        crypto: crypto,
        readBaseUrl: 'https://pubkey.test',
        writeBaseUrl: 'https://api.pubkey.test',
        dio: dio,
      );

      final result = await client.setKeys(
        email: 'alice@example.com',
        artifacts: [
          {
            'family': 'pgp',
            'purpose': 'encryption',
            'algorithm': 'openpgp-cv25519',
            'public_material': 'dGVzdA',
          },
        ],
        mskKey: msk,
      );

      expect(result['key_id'], 1);
      expect(calls, hasLength(1));
      expect(calls.single.uri.toString(), 'https://api.pubkey.test/v1/mutate');
      final body = calls.single.data as Map;
      expect(body['operation'], Operations.setKeys);
      expect(body['principal'], hasLength(64));
      expect(body['signature']['algorithm'], 'ed25519');
      expect(body['signature']['value'], isA<String>());
      expect(body['nonce'], isA<String>());
      expect(body['timestamp'], isA<int>());
    });

    test('sends capability negotiation on GET', () async {
      final crypto = opensslCrypto();
      late String seen;
      final dio = Dio();
      dio.httpClientAdapter = _ScriptedAdapter((options) async {
        seen = options.uri.toString();
        return _jsonOk({
          'family': 'smime',
          'key_id': 3,
          'algorithm': 'smime-mlkem-768',
        });
      });

      final client = PubkeyClient(
        crypto: crypto,
        readBaseUrl: 'https://pubkey.test',
        writeBaseUrl: 'https://api.pubkey.test',
        dio: dio,
      );
      final selected = await client.selectDirectoryKey(
        email: 'alice@example.com',
        purpose: 'encryption',
        capabilities: {
          'families': {
            'smime': ['smime-mlkem-768'],
          },
        },
      );
      expect(selected['key_id'], 3);
      expect(seen, contains('/v1/keys?'));
      expect(seen, contains('sha256='));
      expect(seen, contains('capabilities='));
      expect(seen, contains('purpose=encryption'));
      expect(seen, isNot(contains('principal=')));
      expect(seen, isNot(contains('email=')));
    });

    test('does not advertise PGP or S/MIME without engines', () async {
      final crypto = opensslCrypto();
      final client = PubkeyClient(
        crypto: crypto,
        readBaseUrl: 'https://pubkey.test',
        writeBaseUrl: 'https://api.pubkey.test',
      );
      final caps = await client.discoveryCapabilities();
      expect(caps['families'], isEmpty);
    });

    test('retries connection failures then succeeds', () async {
      final crypto = opensslCrypto();
      var attempts = 0;
      final dio = Dio();
      dio.httpClientAdapter = _ScriptedAdapter((options) async {
        attempts += 1;
        if (attempts < 3) {
          throw DioException(
            requestOptions: options,
            type: DioExceptionType.connectionError,
            message: 'The connection errored: Connection failed',
          );
        }
        return _jsonOk({'status': 'ok'});
      });
      final client = PubkeyClient(
        crypto: crypto,
        readBaseUrl: 'http://127.0.0.1:3000',
        writeBaseUrl: 'http://127.0.0.1:3000',
        dio: dio,
      );
      final selected = await client.selectDirectoryKey(
        email: 'alice@example.com',
        purpose: 'encryption',
        capabilities: {
          'families': {
            'smime': ['smime-mlkem-768'],
          },
        },
      );
      expect(attempts, 3);
      expect(selected['status'], 'ok');
    });

    test(
      'a key publish refused as a replay after a lost answer is not a success',
      () async {
        final crypto = opensslCrypto();
        final msk = await crypto.generateSigningKey('ed25519');
        var attempts = 0;
        final dio = Dio();
        dio.httpClientAdapter = _ScriptedAdapter((options) async {
          attempts += 1;
          if (attempts == 1) {
            throw DioException(
              requestOptions: options,
              type: DioExceptionType.connectionError,
              message: 'The connection errored: Connection reset',
            );
          }
          return _jsonError(ErrorCodes.nonceReplayed);
        });
        final client = PubkeyClient(
          crypto: crypto,
          readBaseUrl: 'https://pubkey.test',
          writeBaseUrl: 'https://api.pubkey.test',
          dio: dio,
        );

        await expectLater(
          client.setKeys(
            email: 'alice@example.com',
            artifacts: [
              {
                'family': 'pgp',
                'purpose': 'encryption',
                'algorithm': 'openpgp-cv25519',
                'public_material': 'dGVzdA',
              },
            ],
            mskKey: msk,
          ),
          throwsA(
            isA<PubkeyException>().having(
              (error) => error.isReplayRejection,
              'isReplayRejection',
              isTrue,
            ),
          ),
        );
        // Its proof is used up, so the SDK does not sign it again.
        expect(attempts, 2);
      },
    );

    test('a retire refused as a replay is signed again once', () async {
      final crypto = opensslCrypto();
      final msk = await crypto.generateSigningKey('ed25519');
      final nonces = <String>[];
      var applies = true;
      final dio = Dio();
      dio.httpClientAdapter = _ScriptedAdapter((options) async {
        final nonce = (options.data as Map)['nonce'] as String;
        final seen = nonces.contains(nonce);
        nonces.add(nonce);
        if (nonces.length == 1) {
          throw DioException(
            requestOptions: options,
            type: DioExceptionType.connectionError,
          );
        }
        if (seen || !applies) return _jsonError(ErrorCodes.nonceReplayed);
        return _jsonOk({'scomm_key_id': 'K1', 'status': 'retired'});
      });
      final client = PubkeyClient(
        crypto: crypto,
        readBaseUrl: 'https://pubkey.test',
        writeBaseUrl: 'https://api.pubkey.test',
        dio: dio,
      );
      Future<dynamic> retire() => client.retireKey(
            email: 'alice@example.com',
            keyId: 'K1',
            mskKey: msk,
          );

      final result = await retire();
      expect(result['scomm_key_id'], 'K1');
      expect(nonces, hasLength(3));
      expect(nonces.toSet(), hasLength(2));

      nonces.clear();
      applies = false;
      await expectLater(retire(), throwsA(isA<PubkeyException>()));
      expect(nonces, hasLength(3));
    });

    test('a lost arm answer is settled by asking which key is armed', () async {
      final crypto = opensslCrypto();
      final msk = await crypto.generateSigningKey('ed25519');
      final ours = encodeBase64Url(msk.publicKey!);
      Future<dynamic> arm(
        Object? armed, {
        bool replace = false,
        int late = 0,
        bool readDown = false,
      }) {
        var posts = 0;
        var gets = 0;
        final dio = Dio();
        dio.httpClientAdapter = _ScriptedAdapter((options) async {
          if (options.method == 'GET') {
            expect(options.uri.host, 'pubkey.test');
            expect(options.uri.path, '/v1/msk');
            expect(options.uri.queryParameters['sha256'], 'ab' * 32);
            if (readDown) {
              throw DioException(
                requestOptions: options,
                type: DioExceptionType.connectionError,
              );
            }
            return armed == null || gets++ < late
                ? _jsonError('not_found', status: 404)
                : _jsonOk({'algorithm': 'ed25519', 'public_key': armed});
          }
          posts += 1;
          if (posts == 1) {
            throw DioException(
              requestOptions: options,
              type: DioExceptionType.receiveTimeout,
            );
          }
          return _jsonError(ErrorCodes.nonceReplayed, status: 401);
        });
        final client = PubkeyClient(
          crypto: crypto,
          readBaseUrl: 'https://pubkey.test',
          writeBaseUrl: 'https://api.pubkey.test',
          dio: dio,
        );
        return replace
            ? client.verifyReplaceForIdentity(
                identityId: 'ab' * 32,
                otpGrant: 'grant',
                mskKey: msk,
              )
            : client.verifyEnrollForIdentity(
                identityId: 'ab' * 32,
                vaultId: 'cd' * 32,
                otpGrant: 'grant',
                mskKey: msk,
              );
      }

      for (final replace in [false, true]) {
        expect(
          (await arm(ours, replace: replace) as Map)['status'],
          'armed',
        );
        // The server was still working on the lost request.
        expect(
          (await arm(ours, replace: replace, late: 2) as Map)['status'],
          'armed',
        );
        // Not known is not the same as not armed.
        await expectLater(
          arm(ours, replace: replace, readDown: true),
          throwsA(
            isA<PubkeyException>().having(
              (error) => error.code,
              'code',
              ErrorCodes.pubkeyUnreachable,
            ),
          ),
        );
        for (final other in [null, encodeBase64Url(Uint8List(32))]) {
          await expectLater(
            arm(other, replace: replace),
            throwsA(
              isA<PubkeyException>().having(
                (error) => error.code,
                'code',
                ErrorCodes.nonceReplayed,
              ),
            ),
          );
        }
      }
    });

    test(
      'signed mutate still fails on nonce_replayed without a prior drop',
      () async {
        final crypto = opensslCrypto();
        final msk = await crypto.generateSigningKey('ed25519');
        final dio = Dio();
        dio.httpClientAdapter = _ScriptedAdapter((options) async {
          return _jsonError(ErrorCodes.nonceReplayed);
        });
        final client = PubkeyClient(
          crypto: crypto,
          readBaseUrl: 'https://pubkey.test',
          writeBaseUrl: 'https://api.pubkey.test',
          dio: dio,
        );

        try {
          await client.setKeys(
            email: 'alice@example.com',
            artifacts: [
              {
                'family': 'pgp',
                'purpose': 'encryption',
                'algorithm': 'openpgp-cv25519',
                'public_material': 'dGVzdA',
              },
            ],
            mskKey: msk,
          );
          fail('expected PubkeyException');
        } on PubkeyException catch (error) {
          expect(error.code, ErrorCodes.nonceReplayed);
          expect(error.isReplayRejection, isTrue);
        }
      },
    );

  });
}
