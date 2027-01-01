import 'openssl_crypto.dart';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:secmail_pubkey_sdk/secmail_pubkey_sdk.dart';
import 'package:test/test.dart';

void main() {
  OpensslCryptoProvider.installDigests();
  final identity = 'ab' * 32;

  MailerClient clientWith(Map<String, dynamic> Function(RequestOptions) reply) {
    final dio = Dio();
    dio.interceptors.add(
      InterceptorsWrapper(
        onRequest: (options, handler) {
          handler.resolve(
            Response<dynamic>(
              requestOptions: options,
              statusCode: 200,
              data: reply(options),
              headers: Headers.fromMap({
                'cache-control': ['max-age=120'],
              }),
            ),
          );
        },
      ),
    );
    return MailerClient(baseUrl: 'http://mailer.test', dio: dio);
  }

  test('config is cached for max-age', () async {
    var hits = 0;
    final client = clientWith((_) {
      hits += 1;
      return {
        'enabled': true,
        'providers': {
          'google': {
            'purposes': ['enroll'],
          },
        },
        'challenge_ttl_seconds': 300,
      };
    });
    final first = await client.fetchIdTokenConfig();
    final second = await client.fetchIdTokenConfig();
    expect(hits, 1);
    expect(first.enabled, isTrue);
    expect(
        second.supports(MailerIdTokenProvider.google, MailerOtpPurpose.enroll),
        isTrue);
    expect(
      second.supports(MailerIdTokenProvider.microsoft, MailerOtpPurpose.enroll),
      isFalse,
    );
  });

  test('OTP for an arming purpose names the MSK and returns vault_grant',
      () async {
    final publicKey = Uint8List(32)..[0] = 9;
    Map<String, dynamic>? requestBody;
    final client = clientWith((options) {
      if (options.path.contains('/challenges') &&
          !options.path.endsWith('/responses')) {
        requestBody = Map<String, dynamic>.from(options.data as Map);
        return {'id': 'chal_otp'};
      }
      return {
        'sha256': 'ef' * 32,
        'otp_grant': 'directory-grant',
        'vault_grant': 'vault-grant',
      };
    });
    await expectLater(
      client.requestOtp(
        email: 'alice@example.com',
        purpose: MailerOtpPurpose.replaceMsk,
      ),
      throwsA(isA<PubkeyException>()),
    );
    await client.requestOtp(
      email: 'alice@example.com',
      purpose: MailerOtpPurpose.replaceMsk,
      mskPublicKey: publicKey,
    );
    expect(requestBody?['msk_jkt'], mailerMskJkt(publicKey));
    final grant = await client.verifyOtp(
      email: 'alice@example.com',
      otp: '0123456789A',
      purpose: MailerOtpPurpose.replaceMsk,
    );
    expect(grant.otpGrant, 'directory-grant');
    expect(grant.vaultGrant, 'vault-grant');
  });

  test('challenge sends msk_jkt and verify parses the grant', () async {
    final publicKey = Uint8List(32)..[0] = 7;
    final expectedJkt = mailerMskJkt(publicKey);
    Map<String, dynamic>? challengeBody;
    final client = clientWith((options) {
      if (options.path.contains('/challenges') &&
          !options.path.endsWith('/responses')) {
        challengeBody = Map<String, dynamic>.from(options.data as Map);
        return {
          'id': 'chal',
          'nonce': 'nonce-value',
          'expiresAt': DateTime.now()
              .toUtc()
              .add(const Duration(seconds: 300))
              .toIso8601String(),
        };
      }
      return {
        'identity_id': identity,
        'otp_grant': 'grant-token',
      };
    });
    final challenge = await client.createIdTokenChallenge(
      email: 'User@gmail.com',
      provider: MailerIdTokenProvider.google,
      purpose: MailerOtpPurpose.enroll,
      mskPublicKey: publicKey,
    );
    expect(challenge.challengeId, 'chal');
    expect(challenge.nonce, 'nonce-value');
    expect(challengeBody?['email'], 'user@gmail.com');
    expect(challengeBody?['msk_jkt'], expectedJkt);
    expect(expectedJkt, isNot(contains('=')));

    final grant = await client.verifyIdToken(
      challengeId: challenge.challengeId,
      provider: MailerIdTokenProvider.google,
      purpose: MailerOtpPurpose.enroll,
      idToken: 'header.payload.sig',
    );
    expect(grant.requireIdentityId, identity);
    expect(grant.otpGrant, 'grant-token');
    expect(grant, isA<MailerOtpGrant>());
  });

  test('verify rejects a response that contains an email', () async {
    final client = clientWith((options) {
      if (!options.path.endsWith('/responses')) {
        return {
          'id': 'chal',
          'nonce': 'nonce-value',
          'expiresAt': DateTime.now()
              .toUtc()
              .add(const Duration(seconds: 300))
              .toIso8601String(),
        };
      }
      return {
        'identity_id': identity,
        'otp_grant': 'grant-token',
        'email': 'user@gmail.com',
      };
    });
    final challenge = await client.createIdTokenChallenge(
      email: 'user@gmail.com',
      provider: MailerIdTokenProvider.google,
      purpose: MailerOtpPurpose.enroll,
      mskPublicKey: Uint8List(32),
    );
    expect(
      () => client.verifyIdToken(
        challengeId: challenge.challengeId,
        provider: MailerIdTokenProvider.google,
        purpose: MailerOtpPurpose.enroll,
        idToken: 'header.payload.sig',
      ),
      throwsA(
        isA<PubkeyException>().having(
          (error) => error.code,
          'code',
          ErrorCodes.invalidRequest,
        ),
      ),
    );
  });

  test('maps idtoken_email_mismatch from the mailer', () async {
    final dio = Dio();
    dio.interceptors.add(
      InterceptorsWrapper(
        onRequest: (options, handler) {
          handler.reject(
            DioException(
              requestOptions: options,
              type: DioExceptionType.badResponse,
              response: Response<dynamic>(
                requestOptions: options,
                statusCode: 403,
                data: {
                  'code': ErrorCodes.idTokenEmailMismatch,
                  'message':
                      'Identity token does not match the requested mailbox',
                },
              ),
            ),
          );
        },
      ),
    );
    final client = MailerClient(baseUrl: 'http://mailer.test', dio: dio);
    expect(
      () => client.createIdTokenChallenge(
        email: 'user@gmail.com',
        provider: MailerIdTokenProvider.google,
        purpose: MailerOtpPurpose.enroll,
        mskPublicKey: Uint8List(32),
      ),
      throwsA(
        isA<PubkeyException>().having(
          (error) => error.code,
          'code',
          ErrorCodes.idTokenEmailMismatch,
        ),
      ),
    );
  });

  test('an encryption reset names the MSK and its own purpose', () async {
    Map? sent;
    final client = clientWith((options) {
      sent = options.data as Map;
      return {'id': 'c1'};
    });
    const email = 'user@gmail.com';
    const purpose = MailerOtpPurpose.resetEncryption;
    await expectLater(
      client.requestOtp(email: email, purpose: purpose),
      throwsA(isA<PubkeyException>()),
    );
    await client.requestOtp(
      email: email,
      purpose: purpose,
      mskPublicKey: Uint8List(32),
    );
    expect(sent!['purpose'], endsWith('/operations/msk/reset-encryption/v1'));
    expect(sent!['msk_jkt'], mailerMskJkt(Uint8List(32)));
  });

  test('a wrong and an old code get the names the apps show', () async {
    const named = {
      ('challenge_failed', 401): 'otp_invalid',
      ('challenge_expired', 400): 'otp_expired',
      // Everything else keeps its own name.
      ('rate_limited', 429): 'rate_limited',
      ('challenge_already_used', 409): 'challenge_already_used',
    };
    for (final MapEntry(key: (code, status), value: name) in named.entries) {
      final dio = Dio();
      dio.interceptors.add(
        InterceptorsWrapper(
          onRequest: (options, handler) => handler.reject(
            DioException(
              requestOptions: options,
              type: DioExceptionType.badResponse,
              response: Response<dynamic>(
                requestOptions: options,
                statusCode: status,
                data: {
                  'error': {'code': code, 'message': 'from the server'},
                },
              ),
            ),
          ),
        ),
      );
      final client = MailerClient(baseUrl: 'http://mailer.test', dio: dio)
        ..rememberOtpChallenge(
          email: 'user@gmail.com',
          purpose: MailerOtpPurpose.enroll,
          challengeId: 'c1',
        );
      await expectLater(
        client.verifyOtp(
          email: 'user@gmail.com',
          otp: 'AbC12DeF345',
          purpose: MailerOtpPurpose.enroll,
        ),
        throwsA(
          isA<PubkeyException>()
              .having((error) => error.code, 'code', name)
              .having((error) => error.status, 'status', status)
              .having((error) => error.message, 'message', 'from the server'),
        ),
      );
    }
  });

  test('error codes are listed for user-facing mapping', () {
    expect(ErrorCodes.all, contains(ErrorCodes.idTokenNotSupported));
    expect(ErrorCodes.all, contains(ErrorCodes.idTokenChallengeInvalid));
    expect(ErrorCodes.all, contains(ErrorCodes.idTokenInvalid));
    expect(ErrorCodes.all, contains(ErrorCodes.idTokenReplayed));
    expect(ErrorCodes.all, contains(ErrorCodes.idTokenEmailUnverified));
    expect(ErrorCodes.all, contains(ErrorCodes.idTokenEmailMismatch));
    expect(ErrorCodes.all, contains(ErrorCodes.idTokenSubjectMismatch));
  });
}
