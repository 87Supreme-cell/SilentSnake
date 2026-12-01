import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:silentsnake/api.dart';

// Same vectors as TestAuthMACVectors in services/api/auth_test.go (cross-checked with
// Python's hmac module): the Dart client and the Go server must compute identical proofs.
void main() {
  final key = ascii.encode('ab' * 32);
  final cn = List<int>.filled(32, 0x0a);
  final sn = List<int>.filled(32, 0x0b);
  String hex(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

  test('server proof matches the Go implementation', () {
    expect(
      hex(authMac(key, 'silentsnake.api/1 server', cn, sn)),
      'a3ca320fa2744e803db1bb6e7d80a5a733333c73853a3feead6c2f0e1cef36c7',
    );
  });

  test('client proof matches the Go implementation', () {
    expect(
      hex(authMac(key, 'silentsnake.api/1 client', sn, cn)),
      'e0d8c806900132dcd48dd4a602f93fb2cf63f4a5e6e14b7160823c9943cea69e',
    );
  });

  test('a proof made with another key is rejected', () {
    final real = authMac(key, 'silentsnake.api/1 server', cn, sn);
    final impostor = authMac(ascii.encode('cd' * 32), 'silentsnake.api/1 server', cn, sn);
    expect(constantTimeEquals(real, real), isTrue);
    expect(constantTimeEquals(real, impostor), isFalse);
    expect(constantTimeEquals(real, real.sublist(1)), isFalse);
  });
}
