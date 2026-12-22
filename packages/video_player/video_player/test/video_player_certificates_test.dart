// Copyright 2013 The Flutter Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:video_player/video_player.dart';
import 'package:video_player_platform_interface/video_player_platform_interface.dart';

import 'video_player_test.dart' show FakeVideoPlayerPlatform;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late FakeVideoPlayerPlatform fake;

  setUp(() {
    VideoPlayerPlatform.instance = fake = FakeVideoPlayerPlatform();
  });

  group('VideoPlayerController.setTrustedCertificateBytes', () {
    test('certificates accumulate in call order and reach the network DataSource', () async {
      final Uint8List first = Uint8List.fromList(<int>[1, 2, 3]);
      final List<int> secondAsPlainList = <int>[4, 5, 6]; // deliberately NOT a Uint8List

      final VideoPlayerController controller =
          VideoPlayerController.networkUrl(Uri.parse('https://127.0.0.1/v.mp4'));
      controller.setTrustedCertificateBytes(first);
      controller.setTrustedCertificateBytes(secondAsPlainList);
      await controller.initialize();

      final DataSource dataSource = fake.dataSources.single;
      expect(dataSource.sourceType, DataSourceType.network);
      expect(
        dataSource.certificates,
        hasLength(2),
        reason: 'accumulation order must be call order',
      );
      expect(dataSource.certificates![0], orderedEquals(first));
      expect(
        dataSource.certificates![1],
        isA<Uint8List>(),
        reason: 'List<int> input must be converted to Uint8List',
      );
      expect(dataSource.certificates![1], orderedEquals(<int>[4, 5, 6]));
      await controller.dispose();
    });

    test('no certificates set leaves DataSource.certificates null (default path)', () async {
      final VideoPlayerController controller =
          VideoPlayerController.networkUrl(Uri.parse('https://127.0.0.1/v.mp4'));
      await controller.initialize();
      expect(fake.dataSources.single.certificates, isNull);
      await controller.dispose();
    });

    test('certificates are not carried on asset, file, or contentUri data sources', () async {
      final VideoPlayerController assetController = VideoPlayerController.asset('v.mp4');
      assetController.setTrustedCertificateBytes(Uint8List.fromList(<int>[9]));
      await assetController.initialize();
      expect(fake.dataSources.last.sourceType, DataSourceType.asset);
      expect(fake.dataSources.last.certificates, isNull);
      await assetController.dispose();

      final VideoPlayerController fileController = VideoPlayerController.file(File('/tmp/v.mp4'));
      fileController.setTrustedCertificateBytes(Uint8List.fromList(<int>[9]));
      await fileController.initialize();
      expect(fake.dataSources.last.sourceType, DataSourceType.file);
      expect(fake.dataSources.last.certificates, isNull);
      await fileController.dispose();

      final VideoPlayerController contentController =
          VideoPlayerController.contentUri(Uri.parse('content://v'));
      contentController.setTrustedCertificateBytes(Uint8List.fromList(<int>[9]));
      await contentController.initialize();
      expect(fake.dataSources.last.sourceType, DataSourceType.contentUri);
      expect(fake.dataSources.last.certificates, isNull);
      await contentController.dispose();
    });

    test('post-initialize call is a silent no-op for the active player', () async {
      final VideoPlayerController controller =
          VideoPlayerController.networkUrl(Uri.parse('https://127.0.0.1/v.mp4'));
      await controller.initialize();

      // Documented contract: "only works if called before initialize". It must
      // not throw, and it must not change what the active player was created
      // with.
      expect(() {
        controller.setTrustedCertificateBytes(Uint8List.fromList(<int>[7]));
      }, returnsNormally);
      expect(
        fake.dataSources.single.certificates,
        isNull,
        reason: 'the platform already received the pre-init DataSource',
      );
      await controller.dispose();
    });

    test('post-initialize call is ignored: no mutation, no mirror into the DataSource',
        () async {
      // The setter is a documented no-op after initialize(): the guard makes
      // late calls true no-ops, so the list-aliasing quirk (the internal list
      // passed by reference into the DataSource) is no longer observable
      // through this API. This replaces the earlier test that documented the
      // aliasing behavior; the guard supersedes it by design.
      final VideoPlayerController controller =
          VideoPlayerController.networkUrl(Uri.parse('https://127.0.0.1/v.mp4'));
      controller.setTrustedCertificateBytes(Uint8List.fromList(<int>[1]));
      await controller.initialize();
      final DataSource dataSource = fake.dataSources.single;
      expect(dataSource.certificates, hasLength(1));

      controller.setTrustedCertificateBytes(Uint8List.fromList(<int>[2]));
      expect(
        dataSource.certificates,
        hasLength(1),
        reason:
            'post-initialize calls are ignored, so nothing mirrors into the '
            'already-created DataSource',
      );
      await controller.dispose();
    });
  });
}