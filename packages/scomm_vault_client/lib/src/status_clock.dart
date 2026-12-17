import 'package:ckvf/ckvf.dart';

/// Status stamps, CKVF SComm key lifecycle profile §4.1.
///
/// Maps `absolute_key_id` to the last status change a person made. Between
/// `active` and `retired` the later stamp wins on merge; `revoked` and
/// `compromised` stay terminal.
const String statusClockExtensionId = 'priv:scomm.status-clock';

const Set<String> _terminalStatuses = {'revoked', 'compromised'};

bool isTerminalStatus(String status) => _terminalStatuses.contains(status);

/// One status change: integer milliseconds since the Unix epoch, a counter
/// for changes within one millisecond, and the writing device.
class StatusStamp implements Comparable<StatusStamp> {
  const StatusStamp({
    required this.status,
    required this.timeMs,
    required this.counter,
    required this.deviceId,
  });

  final String status;
  final int timeMs;
  final int counter;
  final String deviceId;

  /// Null when [raw] is not a well-formed stamp; such entries are ignored.
  static StatusStamp? fromJson(Object? raw) {
    if (raw is! Map) return null;
    final status = raw['status'];
    final timeMs = raw['time_ms'];
    final counter = raw['counter'];
    final deviceId = raw['device_id'];
    if (status is! String ||
        timeMs is! int ||
        counter is! int ||
        deviceId is! String ||
        timeMs < 0 ||
        counter < 0) {
      return null;
    }
    return StatusStamp(
      status: status,
      timeMs: timeMs,
      counter: counter,
      deviceId: deviceId,
    );
  }

  Map<String, dynamic> toJson() => {
        'status': status,
        'time_ms': timeMs,
        'counter': counter,
        'device_id': deviceId,
      };

  @override
  int compareTo(StatusStamp other) {
    if (timeMs != other.timeMs) return timeMs.compareTo(other.timeMs);
    if (counter != other.counter) return counter.compareTo(other.counter);
    return deviceId.compareTo(other.deviceId);
  }
}

/// The well-formed stamps in [payload], by `absolute_key_id`.
Map<String, StatusStamp> statusStamps(VaultPayload payload) {
  for (final e in payload.extensions) {
    if (e.id != statusClockExtensionId || e.data is! Map) continue;
    return {
      for (final entry in (e.data as Map).entries)
        if (StatusStamp.fromJson(entry.value) case final stamp?)
          '${entry.key}': stamp,
    };
  }
  return {};
}

/// The stamp for a change to [status] made now. The highest stamp in
/// [payload] is the latest time this device has seen, so the new stamp
/// orders after it even when the device clock is behind.
StatusStamp nextStatusStamp(
  VaultPayload payload, {
  required String status,
  required String deviceId,
  required int nowMs,
}) {
  var maxTime = -1;
  var maxCounter = -1;
  for (final s in statusStamps(payload).values) {
    if (s.timeMs > maxTime) {
      maxTime = s.timeMs;
      maxCounter = s.counter;
    } else if (s.timeMs == maxTime && s.counter > maxCounter) {
      maxCounter = s.counter;
    }
  }
  if (nowMs > maxTime) {
    return StatusStamp(
        status: status, timeMs: nowMs, counter: 0, deviceId: deviceId);
  }
  return StatusStamp(
    status: status,
    timeMs: maxTime,
    counter: maxCounter + 1,
    deviceId: deviceId,
  );
}

/// What a merge of [a] and [b] keeps for status, before the CKVF merge runs.
class StatusResolution {
  const StatusResolution({
    required this.statuses,
    required this.stamps,
    required this.retiredByStamp,
  });

  /// Status both sides must carry, for keys where a stamp decided it.
  final Map<String, String> statuses;

  /// The merged stamp extension, by `absolute_key_id`.
  final Map<String, StatusStamp> stamps;

  /// Keys a later stamp retired over an `active` side. They stop being
  /// preferred.
  final Set<String> retiredByStamp;
}

int _severity(String status) => statusSeverity[status] ?? 0;

StatusStamp? _later(StatusStamp? x, StatusStamp? y) {
  if (x == null) return y;
  if (y == null) return x;
  return x.compareTo(y) >= 0 ? x : y;
}

/// Applies the profile's merge rule to every key of [a] and [b]:
///
/// 1. Either side `revoked` or `compromised`: the greater severity.
/// 2. Both sides stamped with their own status: the later stamp.
/// 3. Otherwise: the greater severity.
StatusResolution resolveStatuses(VaultPayload a, VaultPayload b) {
  final keysA = {for (final k in a.keys) k.absoluteKeyId: k.status};
  final keysB = {for (final k in b.keys) k.absoluteKeyId: k.status};
  final stampsA = statusStamps(a);
  final stampsB = statusStamps(b);
  final statuses = <String, String>{};
  final retiredByStamp = <String>{};
  final stamps = <String, StatusStamp>{};

  final ids = {...keysA.keys, ...keysB.keys, ...stampsA.keys, ...stampsB.keys};
  for (final id in ids) {
    final sa = keysA[id];
    final sb = keysB[id];
    String? merged;
    if (sa != null && sb != null) {
      final validA = stampsA[id]?.status == sa ? stampsA[id] : null;
      final validB = stampsB[id]?.status == sb ? stampsB[id] : null;
      final greater = _severity(sa) >= _severity(sb) ? sa : sb;
      if (isTerminalStatus(sa) || isTerminalStatus(sb)) {
        merged = greater;
      } else if (validA != null && validB != null) {
        merged = validA.compareTo(validB) >= 0 ? sa : sb;
        // A later reactivation beats a retire; the CKVF merge alone would
        // keep the retire. A later retire already wins by severity.
        if (merged != greater) statuses[id] = merged;
        if (merged == 'retired' && (sa == 'active' || sb == 'active')) {
          retiredByStamp.add(id);
        }
      } else {
        merged = greater;
      }
    } else {
      merged = sa ?? sb;
    }

    StatusStamp? matching(StatusStamp? s) =>
        s != null && s.status == merged ? s : null;
    final kept = _later(matching(stampsA[id]), matching(stampsB[id])) ??
        _later(stampsA[id], stampsB[id]);
    if (kept != null) stamps[id] = kept;
  }
  return StatusResolution(
    statuses: statuses,
    stamps: stamps,
    retiredByStamp: retiredByStamp,
  );
}

/// [payload] with the statuses and stamps of [resolution] applied, and the
/// keys it retired dropped from `preferred_keys`.
VaultPayload applyStatusResolution(
  VaultPayload payload,
  StatusResolution resolution,
) {
  final data = {
    for (final e in resolution.stamps.entries) e.key: e.value.toJson(),
  };
  final extensions = [
    for (final e in payload.extensions)
      if (e.id != statusClockExtensionId) e,
    if (data.isNotEmpty)
      Extension(id: statusClockExtensionId, critical: false, data: data),
  ]..sort((x, y) => x.id.compareTo(y.id));
  final preferred = <String, Map<String, String>>{
    for (final f in payload.preferredKeys.entries)
      f.key: {
        for (final p in f.value.entries)
          if (!resolution.retiredByStamp.contains(p.value)) p.key: p.value,
      },
  }..removeWhere((_, m) => m.isEmpty);
  return VaultPayload(
    identity: payload.identity,
    msk: payload.msk,
    keys: [
      for (final k in payload.keys)
        if (resolution.statuses[k.absoluteKeyId] case final status?
            when status != k.status)
          k.copyWith(status: status)
        else
          k,
    ],
    preferredKeys: preferred,
    metadata: payload.metadata,
    tombstones: payload.tombstones,
    extensions: extensions,
    criticalExtensions: payload.criticalExtensions,
  );
}
