import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';

import 'models.dart';

const _labelServer = 'silentsnake.api/1 server';
const _labelClient = 'silentsnake.api/1 client';

/// HMAC-SHA256(key, label || 0x00 || a || b), as in services/api/auth.go.
List<int> authMac(List<int> key, String label, List<int> a, List<int> b) =>
    Hmac(sha256, key).convert([...ascii.encode(label), 0, ...a, ...b]).bytes;

/// Constant-time comparison, so checking the server's proof leaks no timing.
bool constantTimeEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

String _hex(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

List<int>? _unhex(Object? s) {
  if (s is! String || s.length != 64 || !RegExp(r'^[0-9a-f]{64}$').hasMatch(s)) return null;
  return [for (var i = 0; i < 64; i += 2) int.parse(s.substring(i, i + 2), radix: 16)];
}

/// Client for the local REST API (docs/api/rest-api.md). Talks only to the literal
/// 127.0.0.1:8765, never "localhost" (ADV-0034). The long-term token in
/// $XDG_DATA_HOME/silentsnake/config/api-token is an HMAC key only: it never leaves this
/// process. The server must prove it knows the token before this client sends anything
/// derived from it; if the proof fails, the client stops and raises [ApiImpostorException].
class ApiClient {
  ApiClient({this.port = 8765});
  static const host = '127.0.0.1';
  final int port;
  final HttpClient _http = HttpClient()..connectionTimeout = const Duration(seconds: 3);
  final Random _rng = Random.secure();
  String? _token;
  String? _session;

  static String tokenPath() {
    final env = Platform.environment;
    var base = env['XDG_DATA_HOME'] ?? '';
    if (base.isEmpty || !base.startsWith('/')) {
      base = '${env['HOME'] ?? ''}/.local/share';
    }
    return '$base/silentsnake/config/api-token';
  }

  Future<String> _loadToken() async {
    final t = _token;
    if (t != null) return t;
    final f = File(tokenPath());
    if (!await f.exists()) {
      throw const ApiException('No API token yet. Start the API first: silentsnake-api --interface any');
    }
    final v = (await f.readAsString()).trim();
    if (v.length != 64) throw const ApiException('API token file is malformed');
    return _token = v;
  }

  Uri _uri(String path, [Map<String, String>? q]) =>
      Uri(scheme: 'http', host: host, port: port, path: path, queryParameters: q);

  Future<HttpClientResponse> _send(String path, Map<String, String>? q, String? authorization) async {
    final HttpClientRequest req;
    try {
      req = await _http.getUrl(_uri(path, q));
    } on SocketException {
      throw ApiException('Cannot reach the SilentSnake API on $host:$port. Is silentsnake-api running?');
    }
    if (authorization != null) req.headers.set(HttpHeaders.authorizationHeader, authorization);
    return req.close();
  }

  Future<Json> _readJson(HttpClientResponse res) async {
    final body = await res.transform(utf8.decoder).join();
    if (res.statusCode != HttpStatus.ok) throw ApiException('API error ${res.statusCode}: $body');
    final v = jsonDecode(body);
    if (v is! Map<String, Object?>) throw const ApiException('unexpected response');
    return v;
  }

  /// The handshake (services/api/auth.go). Returns a session bearer.
  Future<String> _login() async {
    final key = ascii.encode(await _loadToken());
    final cn = List<int>.generate(32, (_) => _rng.nextInt(256));
    final c = await _readJson(await _send('/v1/auth/challenge', {'client_nonce': _hex(cn)}, null));
    final sn = _unhex(c['server_nonce']);
    final proof = _unhex(c['server_proof']);
    if (sn == null || proof == null || !constantTimeEquals(proof, authMac(key, _labelServer, cn, sn))) {
      // Only now is it certain the peer is not the real API. Nothing secret was sent.
      throw const ApiImpostorException();
    }
    final cp = _hex(authMac(key, _labelClient, sn, cn));
    final res = await _send('/v1/auth/session', null, 'SilentSnake-HMAC nonce=${_hex(sn)}, proof=$cp');
    if (res.statusCode == HttpStatus.unauthorized) {
      await res.drain<void>();
      _token = null; // the token file may have been replaced; re-read next time
      throw const ApiException('The API rejected this client (token mismatch)');
    }
    final s = (await _readJson(res))['session'];
    if (_unhex(s) == null) throw const ApiException('unexpected session from the API');
    return _session = s as String;
  }

  Future<HttpClientResponse> _get(String path, [Map<String, String>? q]) async {
    for (var attempt = 0; attempt < 2; attempt++) {
      final session = _session ?? await _login();
      final res = await _send(path, q, 'Bearer $session');
      if (res.statusCode == HttpStatus.unauthorized) {
        // Session expired or the API restarted: log in again once.
        await res.drain<void>();
        _session = null;
        continue;
      }
      if (res.statusCode != HttpStatus.ok) {
        final body = await res.transform(utf8.decoder).join();
        throw ApiException('API error ${res.statusCode}: $body');
      }
      return res;
    }
    throw const ApiException('The API rejected the session twice');
  }

  Future<Json> getJson(String path, [Map<String, String>? q]) async {
    final res = await _get(path, q);
    final body = await res.transform(utf8.decoder).join();
    final v = jsonDecode(body);
    if (v is! Map<String, Object?>) throw const ApiException('unexpected response');
    return v;
  }

  Future<List<Connection>> connections({String state = 'all', int limit = 200}) async {
    final j = await getJson('/v1/connections', {'state': state, 'limit': '$limit'});
    final list = j['connections'];
    return list is List ? list.whereType<Map<String, Object?>>().map(Connection.from).toList() : const [];
  }

  /// Server-Sent Events from /v1/stream as (event, data) pairs.
  Stream<(String, Json)> stream() async* {
    final res = await _get('/v1/stream');
    var event = 'message';
    final data = StringBuffer();
    await for (final line in res.transform(utf8.decoder).transform(const LineSplitter())) {
      if (line.isEmpty) {
        if (data.isNotEmpty) {
          final v = jsonDecode(data.toString());
          if (v is Map<String, Object?>) yield (event, v);
        }
        event = 'message';
        data.clear();
      } else if (line.startsWith('event:')) {
        event = line.substring(6).trim();
      } else if (line.startsWith('data:')) {
        data.write(line.substring(5).trimLeft());
      }
    }
  }

  void close() => _http.close(force: true);
}

class ApiException implements Exception {
  const ApiException(this.message);
  final String message;
  @override
  String toString() => message;
}

/// The process on 127.0.0.1:8765 could not prove it knows the API token: it is not the
/// SilentSnake API (for example another user squatting the port while the API is down).
class ApiImpostorException extends ApiException {
  const ApiImpostorException()
    : super(
        'SECURITY ALERT: the service on 127.0.0.1:8765 is not the SilentSnake API '
        '(it failed the handshake). Nothing was sent to it. Check what is listening on that port.',
      );
}
