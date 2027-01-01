/// `Authorization` header for vault reads and pepper evaluation
/// (ckvf `profiles/vault-host.md` §4).
class VaultAuthorization {
  const VaultAuthorization._(this.header);

  /// Signed `Scomm/grant/v1` vault grant (`vault_backup`,
  /// `recovery_generation`, `recovery_envelope`). Single use.
  factory VaultAuthorization.otpGrant(String grant) =>
      VaultAuthorization._('OtpGrant $grant');

  /// Token from a pairing session. Single use.
  factory VaultAuthorization.pairingRead(String token) =>
      VaultAuthorization._('PairingRead $token');

  /// `oprf_token` returned with a grant-authorized read: up to five pepper
  /// evaluations for that `vault_id` within ten minutes.
  factory VaultAuthorization.oprfToken(String token) =>
      VaultAuthorization._('OprfToken $token');

  /// Base64url JSON envelope signed by an enrolled device key.
  factory VaultAuthorization.device(String envelopeB64) =>
      VaultAuthorization._('Device $envelopeB64');

  final String header;
}
