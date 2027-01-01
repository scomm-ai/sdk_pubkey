import 'constants.dart';

/// Primitive class inside a wire family. Hybrids are [AlgorithmClasses.pqc].
String? algorithmClassOf(Object? algorithm) {
  final n = '$algorithm'.toLowerCase();
  if (n.isEmpty || n == 'null') return null;
  if (n.contains('mlkem') ||
      n.contains('mldsa') ||
      n.contains('slhdsa') ||
      n.contains('hqc') ||
      n.startsWith('pqc-')) {
    return AlgorithmClasses.pqc;
  }
  if (n.contains('rsa')) return AlgorithmClasses.rsa;
  if (n.contains('ecdsa') ||
      n.contains('ecdh') ||
      n.contains('ed25519') ||
      n.contains('ed448') ||
      n.contains('x25519') ||
      n.contains('x448') ||
      n.contains('cv25519') ||
      n.contains('cv448') ||
      n == 'ed25519') {
    return AlgorithmClasses.ecc;
  }
  if (n.contains('dsa') || n.contains('elgamal') || n == 'smime-dh' || n.endsWith('-dh')) {
    return AlgorithmClasses.ffc;
  }
  return null;
}

const _wireFamilies = {Families.pgp, Families.smime};

bool _isPqAlgorithm(Object? algorithm) =>
    algorithmClassOf(algorithm) == AlgorithmClasses.pqc;

int algorithmPreferenceRank(Object? algorithm) => _isPqAlgorithm(algorithm) ? 1 : 0;

int familyPreferenceRank(String? family) {
  if (family == Families.smime) return 1;
  if (family == Families.pgp) return 0;
  return -1;
}

/// Select the best mutually supported artifact.
/// Families on the wire are pgp and smime only. PQC is [AlgorithmClasses.pqc].
Map<String, dynamic>? selectBestArtifact(
  List<dynamic> artifacts,
  Map<String, dynamic>? capabilities, [
  Map<String, dynamic>? preferences,
  String? purpose,
]) =>
    rankArtifacts(artifacts, capabilities, preferences, purpose).firstOrNull;

/// Every mutually supported artifact, best first: the preferred one, then
/// post-quantum before classical, S/MIME before OpenPGP, then the newest.
List<Map<String, dynamic>> rankArtifacts(
  List<dynamic> artifacts,
  Map<String, dynamic>? capabilities, [
  Map<String, dynamic>? preferences,
  String? purpose,
]) {
  final supported = <String>{};
  final families = capabilities?['families'];
  if (families is Map) {
    for (final entry in families.entries) {
      if (!_wireFamilies.contains(entry.key.toString())) continue;
      final algos = entry.value;
      if (algos is List) {
        for (final algo in algos) {
          supported.add('${entry.key}:$algo');
        }
      }
    }
  }

  final candidates = <Map<String, dynamic>>[];
  for (final raw in artifacts) {
    if (raw is! Map) continue;
    final artifact = Map<String, dynamic>.from(raw);
    final status = artifact['status'];
    if (status != null && status != 'active') {
      continue;
    }
    final family = artifact['family']?.toString();
    if (!_wireFamilies.contains(family)) continue;
    if (purpose != null &&
        artifact['purpose'] != null &&
        artifact['purpose'] != purpose) {
      continue;
    }
    if (supported.contains('${artifact['family']}:${artifact['algorithm']}')) {
      candidates.add(artifact);
    }
  }

  final listed = [...candidates];
  candidates.sort((a, b) {
    final pq =
        algorithmPreferenceRank(b['algorithm']) -
        algorithmPreferenceRank(a['algorithm']);
    if (pq != 0) return pq;
    final rank =
        familyPreferenceRank(b['family']?.toString()) -
        familyPreferenceRank(a['family']?.toString());
    if (rank != 0) return rank;
    return (_asInt(b['key_id']) ?? 0) - (_asInt(a['key_id']) ?? 0);
  });
  final preferredFamily = preferences?['preferred_family'];
  final preferredAlgorithm = preferences?['preferred_algorithm'];
  if (_wireFamilies.contains(preferredFamily)) {
    // The first as listed, not as ranked.
    for (final artifact in listed) {
      if (artifact['family'] == preferredFamily &&
          (preferredAlgorithm == null ||
              artifact['algorithm'] == preferredAlgorithm)) {
        candidates
          ..remove(artifact)
          ..insert(0, artifact);
        break;
      }
    }
  }
  return candidates;
}

int? _asInt(Object? value) {
  if (value is int) return value;
  if (value is num) return value.toInt();
  return int.tryParse('$value');
}
