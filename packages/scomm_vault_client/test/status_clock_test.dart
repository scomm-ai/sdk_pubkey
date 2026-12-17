import 'openssl_ckvf.dart';
import 'dart:typed_data';

import 'package:ckvf/ckvf.dart';
import 'package:scomm_vault_client/scomm_vault_client.dart';
import 'package:test/test.dart';

import 'fake_host.dart';

const identityId =
    'abababababababababababababababababababababababababababababababab';

/// Key lifecycle profile §4.1: the later stamp wins between active and
/// retired; revoked stays terminal; imports never change an existing key.
void main() {
  final crypto = OpensslCkvfCrypto();
  late FakeVaultHost host;

  setUp(() => host = FakeVaultHost(crypto));

  VaultHostBinding bind() => VaultHostBinding(
        host: host,
        identityId: identityId,
        authorize: (_, __) async => VaultAuthorization.device('test'),
      );

  Future<({KeyVault laptop, KeyVault phone, String id})> twoDevices() async {
    final laptop =
        KeyVault(MemoryLocalVaultStore(), crypto: crypto, binding: bind());
    await laptop.create(
      email: 'alice@example.com',
      device: const VaultDevice(deviceId: 'dev-laptop', name: 'Laptop'),
    );
    final pair = await crypto.ed25519Generate();
    final id = await laptop.importKey(
      family: 'smime',
      encoding: 'pkcs8',
      algorithm: 'Ed25519',
      purpose: const ['sign'],
      privateKey: buildPkcs8Ed25519(pair.privateKey, pair.publicKey),
      publicKey: buildSpkiEd25519(pair.publicKey),
      meta: {'key_id': 'dir-1'},
    );
    await laptop.setPreferred('smime', 'sign', id);
    await laptop.push();
    final phone =
        KeyVault(MemoryLocalVaultStore(), crypto: crypto, binding: bind());
    final head = await openVaultWith(
      host.records.last['container'] as Map<String, dynamic>,
      crypto: crypto,
      unwrap: (_) async => Uint8List.fromList(laptop.vault.vek),
    );
    await phone.adopt(
      head,
      device: const VaultDevice(deviceId: 'dev-phone', name: 'Phone'),
      storedOnHost: true,
    );
    await phone.push();
    await laptop.pull();
    host.offline = true;
    return (laptop: laptop, phone: phone, id: id);
  }

  /// Imports [from]'s offline backup into [into].
  Future<void> importBackup(KeyVault from, KeyVault into) async {
    final file =
        await from.exportWithPassword('correct horse battery', kdf: testArgon2id);
    await into.importExport(
        await into.openExport(file, 'correct horse battery'));
  }

  test('a later reactivation beats an earlier retire', () async {
    final d = await twoDevices();
    d.phone.nowMs = () => 1000;
    await d.phone.retire(d.id);
    d.laptop.nowMs = () => 2000;
    await d.laptop.retire(d.id);
    d.laptop.nowMs = () => 3000;
    await d.laptop.reactivate(d.id);

    await importBackup(d.phone, d.laptop);

    expect(d.laptop.key(d.id)!.status, 'active');
    expect(d.laptop.statusStamp(d.id)!.timeMs, 3000);
  });

  test('a later retire beats an earlier reactivation and drops preferred',
      () async {
    final d = await twoDevices();
    d.laptop.nowMs = () => 1000;
    await d.laptop.retire(d.id);
    d.laptop.nowMs = () => 2000;
    await d.laptop.reactivate(d.id);
    await d.laptop.setPreferred('smime', 'sign', d.id);
    d.phone.nowMs = () => 3000;
    await d.phone.retire(d.id);

    await importBackup(d.phone, d.laptop);

    expect(d.laptop.key(d.id)!.status, 'retired');
    expect(d.laptop.preferredKey('smime', 'sign'), isNull);
  });

  test('a stamp never lowers revoked', () async {
    final d = await twoDevices();
    d.phone.nowMs = () => 1000;
    await d.phone.revoke(d.id);
    d.laptop.nowMs = () => 2000;
    await d.laptop.retire(d.id);
    d.laptop.nowMs = () => 3000;
    await d.laptop.reactivate(d.id);

    await importBackup(d.phone, d.laptop);

    expect(d.laptop.key(d.id)!.status, 'revoked');
    await expectLater(
      d.laptop.reactivate(d.id),
      throwsA(isA<VaultClientException>()
          .having((e) => e.code, 'code', 'key_revoked')),
    );
  });

  test('without stamps on both sides the more severe status wins', () async {
    final d = await twoDevices();
    d.laptop.nowMs = () => 1000;
    await d.laptop.retire(d.id);
    d.laptop.nowMs = () => 2000;
    await d.laptop.reactivate(d.id);
    // The phone retires without a stamp, as an older client would.
    await d.phone.commit((v) => retireKey(v, crypto, d.id), push: false);
    final retiredUnstamped = await d.phone
        .exportWithPassword('correct horse battery', kdf: testArgon2id);

    await d.laptop.importExport(
        await d.laptop.openExport(retiredUnstamped, 'correct horse battery'));

    expect(d.laptop.key(d.id)!.status, 'retired');
  });

  test('re-importing a key keeps its status and metadata', () async {
    final d = await twoDevices();
    final record = d.laptop.key(d.id)!;
    await d.laptop.retire(d.id);
    await d.laptop.importKey(
      family: 'smime',
      encoding: 'pkcs8',
      algorithm: 'Ed25519',
      purpose: const ['sign'],
      privateKey: base64urlToBytes(record.privateKey!),
      publicKey: base64urlToBytes(record.publicKey),
      meta: {'key_id': 'other', 'locator': 'added'},
      status: 'active',
    );
    expect(d.laptop.key(d.id)!.status, 'retired');
    expect(d.laptop.keyMeta(d.id), {'key_id': 'dir-1', 'locator': 'added'});

    await d.laptop.importKey(
      family: 'smime',
      encoding: 'pkcs8',
      algorithm: 'Ed25519',
      purpose: const ['sign'],
      privateKey: base64urlToBytes(record.privateKey!),
      publicKey: base64urlToBytes(record.publicKey),
      status: 'revoked',
    );
    expect(d.laptop.key(d.id)!.status, 'retired');
  });

  test('a new stamp orders after the highest stamp in the vault', () async {
    final d = await twoDevices();
    d.laptop.nowMs = () => 5000;
    await d.laptop.retire(d.id);
    // Clock behind the last stamp seen.
    d.laptop.nowMs = () => 4000;
    await d.laptop.reactivate(d.id);
    final stamp = d.laptop.statusStamp(d.id)!;
    expect((stamp.timeMs, stamp.counter, stamp.status), (5000, 1, 'active'));
  });
}
