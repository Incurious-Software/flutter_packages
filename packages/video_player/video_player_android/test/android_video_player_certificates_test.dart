// Copyright 2013 The Flutter Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:video_player_android/src/android_video_player.dart';
import 'package:video_player_android/src/messages.g.dart';
import 'package:video_player_platform_interface/video_player_platform_interface.dart';

/// Captures the [CreationOptions] the player actually hands to the pigeon
/// API, so the tests exercise the real `createWithOptions` mapping instead of
/// a replica of it.
class _CapturingVideoPlayerApi extends AndroidVideoPlayerApi {
  CreationOptions? captured;

  @override
  Future<TexturePlayerIds> createForTextureView(CreationOptions options) async {
    captured = options;
    return TexturePlayerIds(playerId: 42, textureId: 7);
  }

  @override
  Future<int> createForPlatformView(CreationOptions options) async {
    captured = options;
    return 43;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  // PEM-shaped and DER-shaped payloads. The codec is encoding-agnostic;
  // PEM/DER acceptance itself is covered on the Kotlin side (SSLBuilderTest).
  final Uint8List pemLike = Uint8List.fromList(
      '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'.codeUnits);
  final Uint8List derLike =
      Uint8List.fromList(List<int>.generate(64, (int i) => i * 7 % 256));

  group('certificates reach CreationOptions through the real create path', () {
    test('network data source certificates are carried byte-identical', () async {
      final _CapturingVideoPlayerApi api = _CapturingVideoPlayerApi();
      final AndroidVideoPlayer player = AndroidVideoPlayer(pluginApi: api);

      final int? playerId = await player.create(
        DataSource(
          sourceType: DataSourceType.network,
          uri: 'https://example.com/v.mp4',
          certificates: <Uint8List>[pemLike, derLike],
        ),
      );

      expect(playerId, 42);
      final CreationOptions? options = api.captured;
      expect(options, isNotNull, reason: 'createForTextureView must be called');
      expect(options!.uri, 'https://example.com/v.mp4');
      expect(options.certificates, hasLength(2));
      expect(options.certificates![0], orderedEquals(pemLike));
      expect(options.certificates![1], orderedEquals(derLike));
    });

    test('no certificates leaves CreationOptions.certificates null (default path)', () async {
      final _CapturingVideoPlayerApi api = _CapturingVideoPlayerApi();
      final AndroidVideoPlayer player = AndroidVideoPlayer(pluginApi: api);

      await player.create(
        DataSource(
          sourceType: DataSourceType.network,
          uri: 'https://example.com/v.mp4',
        ),
      );

      expect(api.captured, isNotNull);
      expect(api.captured!.certificates, isNull);
    });

    test('platformView create path carries certificates too', () async {
      // Reviewer A could not prove this before budget cap: both view-type
      // branches build the SAME pigeonCreationOptions object, so certificates
      // ride along on platformView exactly as on textureView.
      final _CapturingVideoPlayerApi api = _CapturingVideoPlayerApi();
      final AndroidVideoPlayer player = AndroidVideoPlayer(pluginApi: api);

      final int? playerId = await player.createWithOptions(
        VideoCreationOptions(
          dataSource: DataSource(
            sourceType: DataSourceType.network,
            uri: 'https://example.com/v.mp4',
            certificates: <Uint8List>[pemLike],
          ),
          viewType: VideoViewType.platformView,
        ),
      );

      expect(playerId, 43);
      expect(api.captured, isNotNull);
      expect(api.captured!.certificates, hasLength(1));
      expect(api.captured!.certificates![0], orderedEquals(pemLike));
    });
  });

  group('CreationOptions certificate wire fidelity', () {
    test('certificates survive the real pigeonChannelCodec round trip', () {
      final CreationOptions options = CreationOptions(
        uri: 'https://example.com/video.mp4',
        formatHint: PlatformVideoFormat.hls,
        httpHeaders: <String, String>{
          'Authorization': 'Bearer unit-test-value',
          'User-Agent': 'suite/1.0',
        },
        userAgent: 'suite/1.0',
        backBufferDurationMs: 12345,
        certificates: <Uint8List>[pemLike, derLike],
      );

      // The REAL wire path: AndroidVideoPlayerApi.createForTextureView sends
      // <Object?>[options] over a BasicMessageChannel using pigeonChannelCodec.
      final ByteData envelope =
          AndroidVideoPlayerApi.pigeonChannelCodec.encodeMessage(<Object?>[options])!;
      final List<Object?>? decodedList =
          AndroidVideoPlayerApi.pigeonChannelCodec.decodeMessage(envelope) as List<Object?>?;
      final CreationOptions decoded = decodedList![0]! as CreationOptions;

      expect(decoded.uri, options.uri);
      expect(decoded.formatHint, PlatformVideoFormat.hls);
      expect(decoded.httpHeaders, options.httpHeaders);
      expect(decoded.userAgent, options.userAgent);
      expect(decoded.backBufferDurationMs, 12345);
      expect(decoded.certificates, hasLength(2));
      expect(decoded.certificates![0], isA<Uint8List>());
      expect(decoded.certificates![1], isA<Uint8List>());
      expect(decoded.certificates![0], orderedEquals(pemLike));
      expect(decoded.certificates![1], orderedEquals(derLike));
      expect(decoded, options);
    });

    test('null certificates round-trip as null (no-cert default path preserved)', () {
      final CreationOptions options = CreationOptions(
        uri: 'https://example.com/video.mp4',
        formatHint: null,
        httpHeaders: <String, String>{},
        userAgent: null,
        backBufferDurationMs: null,
      );

      final ByteData envelope = const StandardMethodCodec()
          .encodeMethodCall(MethodCall('test', options.encode()));
      final CreationOptions decoded = CreationOptions.decode(const StandardMethodCodec()
              .decodeMethodCall(envelope)!
              .arguments!
          as List<Object?>);

      expect(decoded.certificates, isNull);
      expect(decoded, options);
    });

    test('empty certificate list round-trips as empty list, not null', () {
      final CreationOptions options = CreationOptions(
        uri: 'https://example.com/v.mp4',
        httpHeaders: <String, String>{},
        certificates: <Uint8List>[],
      );

      final ByteData envelope = const StandardMethodCodec()
          .encodeMethodCall(MethodCall('test', options.encode()));
      final CreationOptions decoded = CreationOptions.decode(const StandardMethodCodec()
              .decodeMethodCall(envelope)!
              .arguments!
          as List<Object?>);

      expect(decoded.certificates, isNotNull);
      expect(decoded.certificates, isEmpty);
    });

    test('single 1-byte and large (1 MiB) certificates round-trip byte-exact', () {
      final Uint8List tiny = Uint8List.fromList(<int>[0x30]);
      final Uint8List big =
          Uint8List.fromList(List<int>.generate(1024 * 1024, (int i) => i % 251));
      final CreationOptions options = CreationOptions(
        uri: 'https://example.com/v.mp4',
        httpHeaders: <String, String>{},
        certificates: <Uint8List>[tiny, big],
      );

      final ByteData envelope = const StandardMethodCodec()
          .encodeMethodCall(MethodCall('test', options.encode()));
      final CreationOptions decoded = CreationOptions.decode(const StandardMethodCodec()
              .decodeMethodCall(envelope)!
              .arguments!
          as List<Object?>);

      expect(decoded.certificates![0], orderedEquals(tiny));
      expect(decoded.certificates![1], orderedEquals(big));
    });
  });
}