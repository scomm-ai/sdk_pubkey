import 'constants.dart';
import 'errors.dart';

Map<String, dynamic> deviceAuthorizationPayload({
  int version = deviceAuthorizationVersion,
  required String principalId,
  required String deviceId,
  required String devicePublicKey,
  String algorithm = deviceKeyAlgorithm,
  required int createdAt,
  required String nonce,
  String? deviceName,
}) {
  if (version != deviceAuthorizationVersion) {
    throw PubkeyException(
      ErrorCodes.unsupportedStructureVersion,
      'Unsupported DeviceAuthorization version',
    );
  }
  final payload = <String, dynamic>{
    'version': version,
    'principal_id': principalId,
    'device_id': deviceId,
    'device_public_key': devicePublicKey,
    'device_key_algorithm': algorithm,
    'created_at': createdAt,
    'nonce': nonce,
  };
  if (deviceName != null) payload['device_name'] = deviceName;
  return payload;
}

bool mustNotGenerateMsk({
  required bool principalExists,
  required bool localMsk,
  required bool explicitRecovery,
}) {
  return principalExists && !localMsk && !explicitRecovery;
}
