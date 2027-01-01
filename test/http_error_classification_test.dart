import 'dart:io';

import 'openssl_crypto.dart';
import 'package:dio/dio.dart';
import 'package:secmail_pubkey_sdk/src/errors.dart';
import 'package:secmail_pubkey_sdk/src/http/http.dart';
import 'package:test/test.dart';

DioException _dio({
  required DioExceptionType type,
  Object? error,
  int? status,
}) {
  return DioException(
    requestOptions: RequestOptions(path: '/v1/keys/signing'),
    type: type,
    error: error,
    message: error?.toString(),
    response: status == null
        ? null
        : Response(
            requestOptions: RequestOptions(path: '/v1/keys/signing'),
            statusCode: status,
            data: {'message': 'nope'},
          ),
  );
}

void main() {
  OpensslCryptoProvider.installDigests();
  test('TLS handshake is not a plain unreachable error', () {
    final err = _dio(
      type: DioExceptionType.unknown,
      error: 'HandshakeException: Connection terminated during handshake',
    );
    expect(isPubkeyTlsError(err), isTrue);
    expect(isPubkeyUnreachableError(err), isFalse);
  });

  test('connection refused is unreachable', () {
    final err = _dio(
      type: DioExceptionType.connectionError,
      error: 'SocketException: Connection refused',
    );
    expect(isPubkeyUnreachableError(err), isTrue);
    expect(isPubkeyTlsError(err), isFalse);
  });

  // A real socket: what dio reports here is not something to guess.
  test('an answer cut off halfway is unreachable, after retries', () async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(server.close);
    var requests = 0;
    server.listen((socket) {
      socket.listen((_) async {
        requests += 1;
        socket.write(
          'HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n'
          'content-length: 500\r\n\r\n{"scomm_key_id":',
        );
        await socket.flush();
        socket.destroy();
      }, onError: (_) {});
    });
    await expectLater(
      pubkeyRequest(createPubkeyDio(), 'http://127.0.0.1:${server.port}/v1/x'),
      throwsA(
        isA<PubkeyException>()
            .having((error) => error.code, 'code', ErrorCodes.pubkeyUnreachable)
            .having((error) => error.status, 'status', 0),
      ),
    );
    expect(requests, 4);
  });

  test('a fault of this program and a cancel are not unreachable', () {
    expect(
      isPubkeyUnreachableError(
        _dio(type: DioExceptionType.unknown, error: ArgumentError('body')),
      ),
      isFalse,
    );
    expect(
      isPubkeyUnreachableError(_dio(type: DioExceptionType.cancel)),
      isFalse,
    );
  });

  test('timeout is classified separately', () {
    final err = _dio(type: DioExceptionType.connectionTimeout);
    expect(isPubkeyTimeoutError(err), isTrue);
    expect(isPubkeyUnreachableError(err), isFalse);
  });

  test('HTTP 400 fromResponse keeps status', () {
    final parsed = PubkeyException.fromResponse(400, {
      'error': {'code': 'invalid_public_key', 'message': 'bad key'},
    });
    expect(parsed.status, 400);
    expect(parsed.code, 'invalid_public_key');
  });
}
