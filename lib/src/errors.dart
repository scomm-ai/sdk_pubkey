import 'http/trace.dart';

/// Stable machine-readable pubkey protocol error codes.
abstract final class ErrorCodes {
  static const invalidSignature = 'invalid_signature';
  static const unknownPrincipal = 'unknown_principal';
  static const masterKeyNotArmed = 'master_key_not_armed';
  static const masterKeyReplacementRequiresOtp =
      'master_key_replacement_requires_otp';
  static const timestampOutOfWindow = 'timestamp_out_of_window';
  static const nonceReplayed = 'nonce_replayed';
  static const unsupportedProtocolVersion = 'unsupported_protocol_version';
  static const unsupportedAlgorithm = 'unsupported_algorithm';
  static const invalidPublicKey = 'invalid_public_key';
  static const invalidProofOfPossession = 'invalid_proof_of_possession';
  static const keyIdConflict = 'key_id_conflict';
  static const scommKeyIdCollision = 'scomm_key_id_collision';
  static const capabilityMismatch = 'capability_mismatch';
  static const otpInvalid = 'otp_invalid';
  static const otpExpired = 'otp_expired';

  /// The directory's own names for a wrong and an old code.
  /// `MailerClient.verifyOtp` reports them as [otpInvalid] and [otpExpired].
  static const challengeFailed = 'challenge_failed';
  static const challengeExpired = 'challenge_expired';
  static const principalMismatch = 'principal_mismatch';
  static const invalidRequest = 'invalid_request';
  static const emailNotCanonical = 'email_not_canonical';
  static const invalidEmail = 'invalid_email';
  static const providerUnavailable = 'provider_unavailable';
  static const hardwareProtectionUnavailable =
      'hardware_protection_unavailable';
  static const keyNotFound = 'key_not_found';
  static const keyNotExportable = 'key_not_exportable';
  static const vaultLocked = 'vault_locked';
  static const vaultAuthenticationFailure = 'vault_authentication_failure';
  static const vaultRevisionConflict = 'vault_revision_conflict';
  static const replayRejection = 'replay_rejection';
  static const deviceNotAuthorized = 'device_not_authorized';
  static const otpNotDeviceEnrollment = 'otp_not_device_enrollment';
  static const unsupportedStructureVersion = 'unsupported_structure_version';

  /// TCP/DNS never reached the pubkey host.
  static const pubkeyUnreachable = 'pubkey_unreachable';

  /// TCP connected (or equivalent) but TLS/HTTPS handshake failed.
  static const httpsCouldNotBeEstablished = 'https_could_not_be_established';

  /// The host was contacted but the request timed out.
  static const requestTimeout = 'request_timeout';

  static const otpGrantInvalid = 'otp_grant_invalid';

  /// The directory host predates `/v1/msk/arm`.
  static const directoryUpgradeRequired = 'directory_upgrade_required';
  static const idTokenNotSupported = 'idtoken_not_supported';
  static const idTokenChallengeInvalid = 'idtoken_challenge_invalid';
  static const idTokenInvalid = 'idtoken_invalid';
  static const idTokenReplayed = 'idtoken_replayed';
  static const idTokenEmailUnverified = 'idtoken_email_unverified';
  static const idTokenEmailMismatch = 'idtoken_email_mismatch';
  static const idTokenSubjectMismatch = 'idtoken_subject_mismatch';

  static const List<String> all = [
    invalidSignature,
    unknownPrincipal,
    masterKeyNotArmed,
    masterKeyReplacementRequiresOtp,
    timestampOutOfWindow,
    nonceReplayed,
    unsupportedProtocolVersion,
    unsupportedAlgorithm,
    invalidPublicKey,
    invalidProofOfPossession,
    keyIdConflict,
    capabilityMismatch,
    otpInvalid,
    otpExpired,
    challengeFailed,
    challengeExpired,
    principalMismatch,
    invalidRequest,
    emailNotCanonical,
    invalidEmail,
    providerUnavailable,
    hardwareProtectionUnavailable,
    keyNotFound,
    keyNotExportable,
    vaultLocked,
    vaultAuthenticationFailure,
    vaultRevisionConflict,
    replayRejection,
    pubkeyUnreachable,
    httpsCouldNotBeEstablished,
    requestTimeout,
    otpGrantInvalid,
    idTokenNotSupported,
    idTokenChallengeInvalid,
    idTokenInvalid,
    idTokenReplayed,
    idTokenEmailUnverified,
    idTokenEmailMismatch,
    idTokenSubjectMismatch,
  ];
}

/// True for server codes that mean the server saw this nonce before. It spends
/// the nonce before it applies the change, so the change may be missing.
bool isPubkeyReplayRejection(String code) =>
    code == ErrorCodes.nonceReplayed || code == ErrorCodes.replayRejection;

/// Typed SDK / protocol failure with a machine-readable [code].
class PubkeyException implements Exception {
  PubkeyException(
    this.code,
    this.message, {
    this.status,
    this.serverTime,
    this.http,
  });

  final String code;
  final String message;
  final int? status;
  final Object? serverTime;

  /// Request and response for this failure, when the HTTP layer captured one.
  final PubkeyHttpExchange? http;

  bool get isReplayRejection => isPubkeyReplayRejection(code);

  factory PubkeyException.fromResponse(
    int status,
    Object? body, {
    PubkeyHttpExchange? http,
  }) {
    if (body is Map) {
      final nested = body['error'];
      if (nested is Map) {
        return PubkeyException(
          nested['code']?.toString() ??
              body['code']?.toString() ??
              'server_error',
          nested['message']?.toString() ??
              body['message']?.toString() ??
              'Discovery request failed ($status)',
          status: status,
          serverTime: nested['details'] is Map
              ? (nested['details'] as Map)['server_time'] ?? body['server_time']
              : body['server_time'],
          http: http,
        );
      }
      return PubkeyException(
        body['error']?.toString() ?? body['code']?.toString() ?? 'server_error',
        body['message']?.toString() ?? 'Discovery request failed ($status)',
        status: status,
        serverTime: body['server_time'],
        http: http,
      );
    }
    return PubkeyException(
      'server_error',
      'Discovery request failed ($status)',
      status: status,
      http: http,
    );
  }

  @override
  String toString() => 'PubkeyException($code): $message';
}
