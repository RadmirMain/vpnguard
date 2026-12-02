import XCTest
import CryptoKit
@testable import VPNGuardApp

final class VPNGuardAppTests: XCTestCase {
    func testVlessParserRealityValid() {
        let uri = "vless://a3b98c76-2f1d-4e5a-8b9c-123456789abc@1.2.3.4:8443?security=reality&type=tcp&flow=xtls-rprx-vision&pbk=abc123&sni=www.microsoft.com#Germany%20VPS"
        let result = VlessPreviewParser.parse(uri: uri)
        switch result {
        case .success(let preview):
            XCTAssertEqual(preview.name, "Germany VPS")
            XCTAssertEqual(preview.host, "1.2.3.4")
            XCTAssertEqual(preview.port, 8443)
            XCTAssertEqual(preview.transport, "tcp")
            XCTAssertEqual(preview.security, "reality")
            XCTAssertEqual(preview.sni, "www.microsoft.com")
            XCTAssertEqual(preview.flow, "xtls-rprx-vision")
        case .failure(let err):
            XCTFail("Unexpected parse failure: \(err)")
        }
    }

    func testVlessParserRejectsInvalidPort() {
        let uri = "vless://a3b98c76-2f1d-4e5a-8b9c-123456789abc@1.2.3.4:99999?security=tls#BadPort"
        let result = VlessPreviewParser.parse(uri: uri)
        if case .success = result {
            XCTFail("Expected invalid port 99999 to fail")
        }
    }

    func testVlessParserJsonOutbound() {
        let json = """
        {
          "remarks": "India XHTTP",
          "outbounds": [{
            "protocol": "vless",
            "settings": { "vnext": [{ "address": "203.0.113.20", "port": 443, "users": [{"id": "00000000-0000-4000-8000-000000000002"}] }] },
            "streamSettings": { "network": "xhttp", "security": "tls", "tlsSettings": {"serverName": "cdn.example.com"} }
          }]
        }
        """
        let result = VlessPreviewParser.parse(uri: json)
        switch result {
        case .success(let preview):
            XCTAssertEqual(preview.name, "India XHTTP")
            XCTAssertEqual(preview.host, "203.0.113.20")
            XCTAssertEqual(preview.transport, "xhttp")
            XCTAssertEqual(preview.sni, "cdn.example.com")
        case .failure(let err):
            XCTFail("Unexpected JSON parse failure: \(err)")
        }
    }

    func testClashConnectionHelpers() {
        let meta = ClashMetadata(
            network: "tcp",
            destinationIP: "1.1.1.1",
            destinationPort: "443",
            host: "api.anthropic.com",
            processPath: "/Applications/Claude.app/Contents/MacOS/Claude"
        )
        let conn = ClashConnection(
            id: "1",
            metadata: meta,
            upload: 100,
            download: 200,
            start: "2026-11-25T12:00:00Z",
            chains: ["xray-upstream"]
        )
        XCTAssertTrue(conn.isProxy)
        XCTAssertEqual(conn.processName, "Claude")
        XCTAssertEqual(conn.destinationDisplay, "api.anthropic.com:443")
    }

    func testSystemStatusDecodesWithAndWithoutPauseUntil() throws {
        let baseJson = """
        {
          "isProtectionOn": false,
          "pfEnabled": false,
          "pfRulesCount": 0,
          "pfBlockedPackets": 0,
          "xrayRunning": { "running": true, "pid": 123, "gid": "889", "user": "_vpnguard_proxy" },
          "singboxRunning": { "running": false, "pid": null, "gid": null, "user": null },
          "utunInterface": null,
          "exitIp": null,
          "exitLocation": null,
          "relayIp": null,
          "activeServerId": null,
          "activeServerName": null,
          "clashApiUrl": "127.0.0.1:9090",
          "clashApiSecret": "abc"
        }
        """
        let statusWithout = try JSONDecoder().decode(SystemStatus.self, from: Data(baseJson.utf8))
        XCTAssertNil(statusWithout.pauseUntil)

        let withPauseJson = baseJson.replacingOccurrences(of: "\"clashApiSecret\": \"abc\"", with: "\"clashApiSecret\": \"abc\",\n  \"pauseUntil\": 1800000300")
        let statusWith = try JSONDecoder().decode(SystemStatus.self, from: Data(withPauseJson.utf8))
        XCTAssertEqual(statusWith.pauseUntil, 1800000300)
    }

    func testCanonicalProcessTargetAndDomainHelpers() {
        let nested = VPNGuardViewModel.canonicalProcessTarget(
            from: "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper"
        )
        XCTAssertEqual(nested.name, "Cursor")
        XCTAssertEqual(nested.path, "/Applications/Cursor.app")

        let cli = VPNGuardViewModel.canonicalProcessTarget(from: "/opt/homebrew/bin/node")
        XCTAssertEqual(cli.name, "node")
        XCTAssertEqual(cli.path, "/opt/homebrew/bin/node")

        XCTAssertTrue(VPNGuardViewModel.isValidDomainHost("api.anthropic.com"))
        XCTAssertFalse(VPNGuardViewModel.isValidDomainHost("1.1.1.1"))
        XCTAssertFalse(VPNGuardViewModel.isValidDomainHost("—"))
        XCTAssertEqual(VPNGuardViewModel.rootDomain(from: "api.anthropic.com"), "anthropic.com")
        XCTAssertNil(VPNGuardViewModel.rootDomain(from: "anthropic.com"))
    }

    func testDiagnosticsSnapshotDecoding() throws {
        let json = """
        {
          "generatedAt": "2026-11-25T18:00:00Z",
          "logs": { "singbox": "ok", "xray": "ok", "pf": "ok" },
          "system": { "pfRules": "pass", "dns": "nameserver", "utun": "utun99" }
        }
        """
        let snap = try JSONDecoder().decode(DiagnosticsLogsSnapshot.self, from: Data(json.utf8))
        XCTAssertEqual(snap.logs.singbox, "ok")
        XCTAssertEqual(snap.system.utun, "utun99")
    }

    func testServerPingAndUpdateCheckDecoding() throws {
        let pingJson = """
        [
          {"id": "s1", "name": "Fast", "host": "203.0.113.10", "ip": "203.0.113.10", "port": 443, "latencyMs": 32, "reachable": true, "error": null},
          {"id": "s2", "name": "Down", "host": "203.0.113.20", "ip": "203.0.113.20", "port": 443, "latencyMs": null, "reachable": false, "error": "timed out"}
        ]
        """
        let pings = try JSONDecoder().decode([ServerPingResult].self, from: Data(pingJson.utf8))
        XCTAssertEqual(pings.count, 2)
        XCTAssertTrue(pings[0].reachable)
        XCTAssertEqual(pings[0].latencyMs, 32)
        XCTAssertFalse(pings[1].reachable)

        let updJson = """
        {
          "updateAvailable": false,
          "backendUpdateNeeded": false,
          "frontendUpdateNeeded": false,
          "remoteAheadCount": 0,
          "localDirty": false,
          "headCommit": "8fc61f4",
          "installedBackendHash": "abcdef123456",
          "currentBackendHash": "abcdef123456",
          "installedFrontendHash": "123456abcdef",
          "currentFrontendHash": "123456abcdef"
        }
        """
        let upd = try JSONDecoder().decode(UpdateCheckResult.self, from: Data(updJson.utf8))
        XCTAssertFalse(upd.updateAvailable)
        XCTAssertEqual(upd.headCommit, "8fc61f4")
    }

    func testVGFormattersAndByteFormatter() {
        XCTAssertEqual(ByteFormatter.formatSpeed(0), "0 Б/с")
        XCTAssertEqual(ByteFormatter.format(512), "512 Б")
        XCTAssertEqual(ByteFormatter.formatSpeed(2048), "2.0 КБ/с")

        XCTAssertEqual(VGFormatters.formatPID(40868), "40868")
        XCTAssertEqual(VGFormatters.formatPID(nil), "—")

        XCTAssertEqual(VGFormatters.formatProtocol("xhttp"), "XHTTP")
        XCTAssertEqual(VGFormatters.formatProtocol("reality"), "Reality")
        XCTAssertEqual(VGFormatters.formatProtocol("tls"), "TLS")

        let ansi = "\u{001B}[32mINFO\u{001B}[0m connected"
        XCTAssertEqual(VGFormatters.stripANSI(ansi), "INFO connected")
    }

    func testGitHubReleaseSemanticVersionComparisonAndDecoding() throws {
        XCTAssertEqual(GitHubReleaseUpdater.compareSemanticVersions("3.1.0", "3.0.0"), 1)
        XCTAssertEqual(GitHubReleaseUpdater.compareSemanticVersions("3.0.0", "3.0.0"), 0)
        XCTAssertEqual(GitHubReleaseUpdater.compareSemanticVersions("3.0.10", "3.0.2"), 1)
        XCTAssertEqual(GitHubReleaseUpdater.compareSemanticVersions("2.9.9", "3.0.0"), -1)

        let json = """
        {
          "tag_name": "v3.1.0",
          "name": "VPNGuard v3.1.0",
          "html_url": "https://github.com/RadmirMain/vpnguard/releases/tag/v3.1.0",
          "assets": [
            { "name": "VPNGuard-macos-arm64.zip", "browser_download_url": "https://example.com/app.zip", "size": 5200000 },
            { "name": "VPNGuard-macos-arm64.zip.sha256", "browser_download_url": "https://example.com/app.zip.sha256", "size": 90 }
          ]
        }
        """
        let release = try JSONDecoder().decode(GitHubReleaseInfo.self, from: Data(json.utf8))
        XCTAssertEqual(release.cleanVersion, "3.1.0")
        XCTAssertEqual(release.zipAsset?.name, "VPNGuard-macos-arm64.zip")
        XCTAssertEqual(release.sha256Asset?.name, "VPNGuard-macos-arm64.zip.sha256")

        // Verify Ed25519 signature helper
        let priv = Curve25519.Signing.PrivateKey()
        let pubB64 = priv.publicKey.rawRepresentation.base64EncodedString()
        let payload = Data("VPNGuard release archive".utf8)
        let sig = try priv.signature(for: payload).base64EncodedString()
        XCTAssertTrue(GitHubReleaseUpdater.verifyEd25519Signature(data: payload, signatureBase64: sig, publicKeyBase64: pubB64))
        XCTAssertFalse(GitHubReleaseUpdater.verifyEd25519Signature(data: Data("tampered".utf8), signatureBase64: sig, publicKeyBase64: pubB64))
    }

    func testProtectionStateInvariantsAndUpdateFetchFailedDecoding() throws {
        XCTAssertFalse(ProtectionState.off.isProtectionActive)
        XCTAssertFalse(ProtectionState.off.isTogglingPower)

        XCTAssertFalse(ProtectionState.turningOn.isProtectionActive)
        XCTAssertTrue(ProtectionState.turningOn.isTogglingPower)

        let loadingState = ProtectionState.on(exitIP: .loading)
        XCTAssertTrue(loadingState.isProtectionActive)
        XCTAssertFalse(loadingState.isTogglingPower)
        XCTAssertTrue(loadingState.isResolvingExitIP)

        let resolvedState = ProtectionState.on(exitIP: .resolved("203.0.113.1"))
        XCTAssertTrue(resolvedState.isProtectionActive)
        XCTAssertFalse(resolvedState.isResolvingExitIP)

        let updJson = """
        {
          "updateAvailable": false,
          "backendUpdateNeeded": false,
          "frontendUpdateNeeded": false,
          "remoteAheadCount": 0,
          "localDirty": false,
          "headCommit": "ba4d92c",
          "installedBackendHash": "abcdef123456",
          "currentBackendHash": "abcdef123456",
          "installedFrontendHash": "123456abcdef",
          "currentFrontendHash": "123456abcdef",
          "fetchFailed": true
        }
        """
        let upd = try JSONDecoder().decode(UpdateCheckResult.self, from: Data(updJson.utf8))
        XCTAssertEqual(upd.fetchFailed, true)
    }

    func testClashConnectionSnapshotDecodesNullConnections() throws {
        let json = """
        {
          "downloadTotal": 1024,
          "uploadTotal": 256,
          "connections": null,
          "memory": 4096
        }
        """
        let snap = try JSONDecoder().decode(ClashConnectionSnapshot.self, from: Data(json.utf8))
        XCTAssertEqual(snap.downloadTotal, 1024)
        XCTAssertEqual(snap.uploadTotal, 256)
        XCTAssertTrue(snap.connections.isEmpty)
        XCTAssertEqual(snap.memory, 4096)
    }

    func testProtectionStateTunnelRecoveringAndDomainValidation() {
        let recovering = ProtectionState.tunnelRecovering
        XCTAssertFalse(recovering.isProtectionActive)
        XCTAssertTrue(recovering.isKillSwitchArmed)
        XCTAssertTrue(recovering.isTunnelRecovering)
        XCTAssertFalse(recovering.isTogglingPower)

        XCTAssertTrue(VPNGuardViewModel.isValidDomainHost("example.com"))
        XCTAssertTrue(VPNGuardViewModel.isValidDomainHost("sub.domain.ru"))
        XCTAssertTrue(VPNGuardViewModel.isValidDomainHost("xn--e1afmkfd.xn--p1ai"))

        XCTAssertFalse(VPNGuardViewModel.isValidDomainHost("*.example.com"))
        XCTAssertFalse(VPNGuardViewModel.isValidDomainHost("foo bar.com"))
        XCTAssertFalse(VPNGuardViewModel.isValidDomainHost("example.com/path"))
        XCTAssertFalse(VPNGuardViewModel.isValidDomainHost("bad..example.com"))
        XCTAssertFalse(VPNGuardViewModel.isValidDomainHost(".example.com"))
        XCTAssertFalse(VPNGuardViewModel.isValidDomainHost("-bad.example.com"))
        XCTAssertFalse(VPNGuardViewModel.isValidDomainHost("203.0.113.10"))
    }

    func testStage3FormattersCountdownAndIconCache() {
        let base = Date(timeIntervalSince1970: 1_700_000_000)
        XCTAssertEqual(VGFormatters.formatCountdown(until: base.addingTimeInterval(299), now: base), "04:59")
        XCTAssertEqual(VGFormatters.formatCountdown(until: base.addingTimeInterval(1), now: base), "00:01")
        XCTAssertNil(VGFormatters.formatCountdown(until: base.addingTimeInterval(-1), now: base))

        let rendered = VGFormatters.attributedLogs(from: "ERROR foo fail foo bar", searchQuery: "foo")
        XCTAssertEqual(String(rendered.characters), "ERROR foo fail foo bar")

        XCTAssertTrue(AppIconCache.shared.exists("/bin/ls"))
        XCTAssertFalse(AppIconCache.shared.exists("/nonexistent/vpnguard-missing-binary"))
    }

    func testAuditReportDecodesFourStateAndLegacyJSON() throws {
        let newJson = """
        {
          "passed": false,
          "total": 4,
          "passedCount": 1,
          "degradedCount": 1,
          "unknownCount": 1,
          "failedCount": 1,
          "tests": [
            {"id": 1, "name": "PF", "passed": true, "status": "pass", "details": "ok"},
            {"id": 2, "name": "NetWatch", "passed": false, "status": "degraded", "details": "offline"},
            {"id": 3, "name": "TUN", "passed": false, "status": "unknown", "details": "skipped"},
            {"id": 4, "name": "Leak", "passed": false, "status": "fail", "details": "escaped"}
          ]
        }
        """.data(using: .utf8)!
        let decoded = try JSONDecoder().decode(AuditReport.self, from: newJson)
        XCTAssertEqual(decoded.degradedCount, 1)
        XCTAssertEqual(decoded.unknownCount, 1)
        XCTAssertEqual(decoded.failedCount, 1)
        XCTAssertEqual(decoded.tests.map(\.status), [.pass, .degraded, .unknown, .fail])

        let legacyJson = """
        {
          "passed": false,
          "total": 2,
          "passedCount": 1,
          "failedCount": 1,
          "tests": [
            {"id": 1, "name": "PF", "passed": true, "details": "ok"},
            {"id": 2, "name": "TUN", "passed": false, "details": "bad"}
          ]
        }
        """.data(using: .utf8)!
        let legacy = try JSONDecoder().decode(AuditReport.self, from: legacyJson)
        XCTAssertEqual(legacy.tests.map(\.status), [.pass, .fail])
    }

    func testClashConnectionExplainChainFormatting() {
        let withRule = ClashConnection(
            id: "c1",
            metadata: ClashMetadata(network: "tcp", destinationIP: "1.1.1.1", destinationPort: "443", host: "claude.ai", dnsMode: "normal", processPath: "/Applications/Cursor.app/Contents/MacOS/Cursor"),
            upload: 100,
            download: 200,
            start: "2026-01-01T00:00:00Z",
            chains: ["xray-upstream"],
            rule: "DomainSuffix",
            rulePayload: "claude.ai"
        )
        XCTAssertEqual(withRule.ruleDisplay, "DomainSuffix: claude.ai")
        XCTAssertEqual(withRule.dnsDisplay, "normal")
        XCTAssertEqual(withRule.chainsDisplay, "xray-upstream")

        let finalConn = ClashConnection(
            id: "c2",
            metadata: ClashMetadata(network: "tcp", destinationIP: "8.8.8.8", destinationPort: "443", host: "example.org"),
            upload: 10,
            download: 20,
            start: "2026-01-01T00:00:00Z",
            chains: ["xray-upstream"],
            rule: "final",
            rulePayload: ""
        )
        XCTAssertEqual(finalConn.ruleDisplay, "final")
        XCTAssertEqual(finalConn.dnsDisplay, "—")
    }

    func testSakugaSpringWordsAndToggleSprites() {
        let spring = SakugaSpring(x: 0.0, k: 300, d: 20)
        spring.to = 1.0
        for _ in 0..<120 {
            spring.step(dt: 1.0 / 60.0)
        }
        XCTAssertTrue(spring.isSettled)
        XCTAssertEqual(spring.x, 1.0, accuracy: 0.01)

        for word in SakugaWord.allCases {
            let shape = SakugaWordShape.shape(for: word)
            XCTAssertGreaterThan(shape.width, 0)
            XCTAssertGreaterThan(shape.height, 0)
            XCTAssertFalse(shape.path.isEmpty)
        }

        XCTAssertEqual(SakugaToggleSprites.decodeAndDownsampleFrames().count, 43)
    }

    func testSakugaSpringHandlesLargeDtSpikeWithoutHangOrNaN() {
        let spring = SakugaSpring(x: 0.0, k: 300, d: 20)
        spring.to = 1.0

        let start = Date()
        for _ in 0..<100 {
            let value = spring.step(dt: 600.0)
            XCTAssertFalse(value.isNaN)
            XCTAssertFalse(value.isInfinite)
        }
        let elapsed = Date().timeIntervalSince(start)
        XCTAssertLessThan(elapsed, 0.25)
    }

    func testSakugaThemeWCAGContrastRatios() {
        func relativeLuminance(_ color: NSColor) -> Double {
            let srgb = color.usingColorSpace(.sRGB)!
            func lin(_ c: CGFloat) -> Double {
                let v = Double(c)
                return v <= 0.03928 ? v / 12.92 : pow((v + 0.055) / 1.055, 2.4)
            }
            return 0.2126 * lin(srgb.redComponent)
                + 0.7152 * lin(srgb.greenComponent)
                + 0.0722 * lin(srgb.blueComponent)
        }
        func contrastRatio(_ a: NSColor, _ b: NSColor) -> Double {
            let l1 = relativeLuminance(a)
            let l2 = relativeLuminance(b)
            return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)
        }

        let lightSurfaces = [SakugaTheme.Palette.paperBgLight, SakugaTheme.Palette.cardLight]
        let lightForegrounds = [
            SakugaTheme.Palette.dimLight,
            SakugaTheme.Palette.accentPinkFill,
            VGPrimitives.Palette.emerald700,
            VGPrimitives.Palette.amber700,
            VGPrimitives.Palette.red700
        ]
        for bg in lightSurfaces {
            for fg in lightForegrounds {
                XCTAssertGreaterThanOrEqual(contrastRatio(fg, bg), 4.5)
            }
        }

        let darkCard = SakugaTheme.Palette.cardDark
        let darkForegrounds = [
            SakugaTheme.Palette.dimDark,
            SakugaTheme.Palette.accentPink,
            VGPrimitives.Palette.emerald400,
            VGPrimitives.Palette.amber400,
            VGPrimitives.Palette.red400
        ]
        for fg in darkForegrounds {
            XCTAssertGreaterThanOrEqual(contrastRatio(fg, darkCard), 4.5)
        }
    }

    @MainActor
    func testSakugaFXEnginePopoverSafePointKeepsToggleCentered() {
        let engine = SakugaFXEngine(isPopover: true)
        engine.updateStageSize(CGSize(width: VGComponentTokens.Popover.width, height: 180))

        // SakugaToggle sits at x ≈ 198 inside the 316 pt popover (with gear + ellipsis on its right)
        let toggleCenter = CGPoint(x: 198, y: 42)
        let resolved = engine.safePoint(toggleCenter)
        XCTAssertEqual(resolved.x, toggleCenter.x, accuracy: 0.1)

        // Near right edge, safePoint clamps within [44, 316 - 44]
        let nearEdge = engine.safePoint(CGPoint(x: 308, y: 42))
        XCTAssertLessThanOrEqual(nearEdge.x, VGComponentTokens.Popover.width - 44)
    }

    func testSystemStatusDecodesNetwatchActivePresentAndAbsent() throws {
        let basePayload = """
        {
          "is_protection_on": true,
          "pf_enabled": true,
          "pf_rules_count": 12,
          "pf_blocked_packets": 0,
          "xray_running": {"running": true, "pid": 100, "gid": 889, "user": "_vpnguard_proxy"},
          "singbox_running": {"running": true, "pid": 101, "gid": 890, "user": "root"},
          "utun_interface": "utun99"
        """

        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase

        let withTrue = (basePayload + ", \"netwatch_active\": true }").data(using: .utf8)!
        let decodedTrue = try decoder.decode(SystemStatus.self, from: withTrue)
        XCTAssertEqual(decodedTrue.netwatchActive, true)

        let withFalse = (basePayload + ", \"netwatch_active\": false }").data(using: .utf8)!
        let decodedFalse = try decoder.decode(SystemStatus.self, from: withFalse)
        XCTAssertEqual(decodedFalse.netwatchActive, false)

        let withoutField = (basePayload + " }").data(using: .utf8)!
        let decodedAbsent = try decoder.decode(SystemStatus.self, from: withoutField)
        XCTAssertNil(decodedAbsent.netwatchActive)
    }

    @MainActor
    func testTrafficAggregatorFiltersSearchesGroupsAndSorts() {
        let c1 = ClashConnection(
            id: "1",
            metadata: ClashMetadata(network: "tcp", destinationIP: "203.0.113.10", destinationPort: "443", host: "api.example.com", dnsMode: "normal", processPath: "/Applications/Google Chrome.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper"),
            upload: 100,
            download: 400,
            start: "2026-01-01T00:00:00Z",
            chains: ["xray-upstream"],
            rule: "DomainSuffix",
            rulePayload: "example.com"
        )
        let c2 = ClashConnection(
            id: "2",
            metadata: ClashMetadata(network: "tcp", destinationIP: "203.0.113.10", destinationPort: "443", host: "api.example.com", dnsMode: "normal", processPath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            upload: 50,
            download: 150,
            start: "2026-01-01T00:00:01Z",
            chains: ["xray-upstream"],
            rule: "DomainSuffix",
            rulePayload: "example.com"
        )
        let c3 = ClashConnection(
            id: "3",
            metadata: ClashMetadata(network: "tcp", destinationIP: "198.51.100.20", destinationPort: "8443", host: "mail.ru", dnsMode: "normal", processPath: "/Applications/Mail.app/Contents/MacOS/Mail"),
            upload: 300,
            download: 700,
            start: "2026-01-01T00:00:02Z",
            chains: ["direct"],
            rule: "DomainSuffix",
            rulePayload: "ru"
        )

        let allRes = TrafficAggregator.aggregate(connections: [c1, c2, c3], filter: .all, searchQuery: "")
        XCTAssertEqual(allRes.filtered.count, 3)
        XCTAssertEqual(allRes.grouped.count, 2)
        // c3 has 1000 bytes, c1+c2 has 700 bytes -> c3 sorted first
        XCTAssertEqual(allRes.grouped[0].destinationHost, "mail.ru")
        XCTAssertEqual(allRes.grouped[0].totalDownload, 700)
        XCTAssertEqual(allRes.grouped[1].destinationHost, "api.example.com")
        XCTAssertEqual(allRes.grouped[1].connectionCount, 2)
        XCTAssertEqual(allRes.grouped[1].totalDownload, 550)
        XCTAssertEqual(allRes.grouped[1].totalUpload, 150)

        let proxyRes = TrafficAggregator.aggregate(connections: [c1, c2, c3], filter: .proxy, searchQuery: "")
        XCTAssertEqual(proxyRes.filtered.map(\.id), ["1", "2"])

        let directRes = TrafficAggregator.aggregate(connections: [c1, c2, c3], filter: .direct, searchQuery: "")
        XCTAssertEqual(directRes.filtered.map(\.id), ["3"])

        let portSearch = TrafficAggregator.aggregate(connections: [c1, c2, c3], filter: .all, searchQuery: "8443")
        XCTAssertEqual(portSearch.filtered.map(\.id), ["3"])

        let ipSearch = TrafficAggregator.aggregate(connections: [c1, c2, c3], filter: .all, searchQuery: "203.0.113.10")
        XCTAssertEqual(ipSearch.filtered.map(\.id), ["1", "2"])
    }

    @MainActor
    func testDomainControllersStateAndObjectWillChangeForwarding() {
        var toasts: [(String, Bool)] = []
        let store = RulesStore(
            onToast: { msg, isErr in toasts.append((msg, isErr)) },
            onRefreshStatus: {}
        )
        store.addDomain(input: "https://WWW.Claude.AI/chat", action: .proxy)
        XCTAssertEqual(store.rules.domains.count, 1)
        XCTAssertEqual(store.rules.domains[0].domain, "claude.ai")
        XCTAssertTrue(store.hasUnappliedChanges)

        // Duplicate domain is rejected with error toast
        store.addDomain(input: "claude.ai", action: .direct)
        XCTAssertEqual(store.rules.domains.count, 1)
        XCTAssertEqual(toasts.last?.1, true)

        // Discard restores lastAppliedRules
        store.discardChanges()
        XCTAssertTrue(store.rules.domains.isEmpty)
        XCTAssertFalse(store.hasUnappliedChanges)

        // DiagnosticsController markdown generation
        let diag = DiagnosticsController(
            onToast: { _, _ in },
            onNeedStateSnapshot: {
                DiagnosticsController.StateSnapshot(
                    isProtectionActive: true,
                    status: .initial,
                    activeServerName: "TestNode"
                )
            }
        )
        let md = diag.buildMarkdownReport()
        XCTAssertTrue(md.contains("# VPNGuard Diagnostic Report"))
        XCTAssertTrue(md.contains("- **Protection Active:** true"))
        XCTAssertTrue(md.contains("- **Active Server:** TestNode"))

        // PauseSessionController countdown formatting
        let pauseCtrl = PauseSessionController(
            onToast: { _, _ in },
            onAdvanceEpoch: { 1 },
            onCurrentEpoch: { 1 },
            onIsTogglingPower: { false },
            onIsProtectionActive: { false },
            onRefreshStatus: { _, _ in },
            onWakeSettled: {}
        )
        pauseCtrl.setPauseEndDate(Date().addingTimeInterval(120))
        XCTAssertTrue(pauseCtrl.isPauseActive)
        XCTAssertNotNil(pauseCtrl.menuBarPauseText)
        pauseCtrl.setPauseEndDate(nil)
        XCTAssertFalse(pauseCtrl.isPauseActive)

        // VPNGuardViewModel forwards child objectWillChange notifications
        let vm = VPNGuardViewModel()
        var forwardedChanges = 0
        let cancellable = vm.objectWillChange.sink { _ in
            forwardedChanges += 1
        }
        vm.rulesStore.addDomain(input: "openai.com", action: .proxy)
        XCTAssertGreaterThanOrEqual(forwardedChanges, 1)
        cancellable.cancel()
    }

    func testMenuBarPopoverGeometryShrinksWithPinnedTop() {
        let visible = NSRect(x: 0, y: 0, width: 1440, height: 875)
        let expandedFrame = NSRect(x: 900, y: 551, width: 316, height: 320)
        // Shrinking from 320pt down to 155pt must keep maxY anchored at 871 (875 - 4)
        let shrunk = MenuBarPopoverGeometry.anchoredFrame(
            currentFrame: expandedFrame,
            targetFrameSize: NSSize(width: 316, height: 155),
            anchorMaxY: 871,
            visibleFrame: visible
        )
        XCTAssertEqual(shrunk.origin.x, 900)
        XCTAssertEqual(shrunk.width, 316)
        XCTAssertEqual(shrunk.height, 155)
        XCTAssertEqual(shrunk.maxY, 871)
        XCTAssertEqual(shrunk.origin.y, 716)

        // Clamps to visible.minY if target height exceeds available vertical space
        let clamped = MenuBarPopoverGeometry.anchoredFrame(
            currentFrame: expandedFrame,
            targetFrameSize: NSSize(width: 316, height: 1000),
            anchorMaxY: 871,
            visibleFrame: visible
        )
        XCTAssertEqual(clamped.origin.y, 0)
        XCTAssertEqual(clamped.height, 1000)

        // Measured SwiftUI size must override stale larger AppKit fittingSize and lock width
        let resolvedFromMeasured = MenuBarPopoverGeometry.resolvedContentSize(
            measured: CGSize(width: 340, height: 154.2),
            fitting: CGSize(width: 360, height: 320),
            fixedWidth: VGComponentTokens.Popover.width
        )
        XCTAssertEqual(resolvedFromMeasured, NSSize(width: VGComponentTokens.Popover.width, height: 155))

        // Falls back to fittingSize with fixedWidth when measured size is not yet populated
        let resolvedFromFitting = MenuBarPopoverGeometry.resolvedContentSize(
            measured: .zero,
            fitting: CGSize(width: 350, height: 180.4),
            fixedWidth: VGComponentTokens.Popover.width
        )
        XCTAssertEqual(resolvedFromFitting, NSSize(width: VGComponentTokens.Popover.width, height: 181))
    }

    func testLanAllowValidatorAndStatusDecoding() throws {
        XCTAssertTrue(LanAllowValidator.isValidRFC1918HostIP("10.0.0.1"))
        XCTAssertTrue(LanAllowValidator.isValidRFC1918HostIP("172.16.0.5"))
        XCTAssertTrue(LanAllowValidator.isValidRFC1918HostIP("172.31.255.254"))
        XCTAssertTrue(LanAllowValidator.isValidRFC1918HostIP("192.168.1.1"))

        XCTAssertFalse(LanAllowValidator.isValidRFC1918HostIP("8.8.8.8"))
        XCTAssertFalse(LanAllowValidator.isValidRFC1918HostIP("127.0.0.1"))
        XCTAssertFalse(LanAllowValidator.isValidRFC1918HostIP("169.254.1.1"))
        XCTAssertFalse(LanAllowValidator.isValidRFC1918HostIP("172.32.0.1"))
        XCTAssertFalse(LanAllowValidator.isValidRFC1918HostIP("192.168.1.0/24"))
        XCTAssertFalse(LanAllowValidator.isValidRFC1918HostIP("google.com"))

        let json = """
        {
          "enabled": true,
          "hosts": [
            {"ip": "192.168.1.1", "label": "Роутер"},
            {"ip": "192.168.1.50", "label": "ТВ"}
          ],
          "activePfIps": ["192.168.1.1", "192.168.1.50"],
          "default_gateway": "192.168.1.1"
        }
        """.data(using: .utf8)!
        let decoded = try JSONDecoder().decode(LanAllowStatus.self, from: json)
        XCTAssertTrue(decoded.enabled)
        XCTAssertEqual(decoded.hosts.count, 2)
        XCTAssertEqual(decoded.defaultGateway, "192.168.1.1")
        XCTAssertEqual(decoded.activePfIps, ["192.168.1.1", "192.168.1.50"])
    }

    func testLanDiscoverResponseDecodesDevices() throws {
        let json = """
        {
          "interface": "en0",
          "subnet": "192.168.1.0/24",
          "devices": [
            {
              "ip": "192.168.1.1",
              "mac": "50:ff:20:ab:b8:90",
              "hostname": null,
              "vendor": "Keenetic",
              "services": ["Web", "SSH"],
              "suggested_label": "Роутер (Keenetic)",
              "is_gateway": true
            },
            {
              "ip": "192.168.1.50",
              "mac": "24:0a:c4:11:22:33",
              "hostname": "esp32-lamp",
              "vendor": "Espressif",
              "services": ["ADB"],
              "suggested_label": "esp32-lamp (ADB)",
              "is_gateway": false
            }
          ]
        }
        """.data(using: .utf8)!
        let decoded = try JSONDecoder().decode(LanDiscoverResponse.self, from: json)
        XCTAssertEqual(decoded.interface, "en0")
        XCTAssertEqual(decoded.subnet, "192.168.1.0/24")
        XCTAssertEqual(decoded.devices.count, 2)
        XCTAssertTrue(decoded.devices[0].isGateway)
        XCTAssertEqual(decoded.devices[0].suggestedLabel, "Роутер (Keenetic)")
        XCTAssertEqual(decoded.devices[1].hostname, "esp32-lamp")
        XCTAssertEqual(decoded.devices[1].services, ["ADB"])
    }

    func testMenuBarShieldIconStatesAndRetinaRendering() throws {
        let disconnected = MenuBarShieldIcon.render(state: .disconnected)
        XCTAssertEqual(disconnected.size, NSSize(width: 18, height: 18))
        XCTAssertTrue(disconnected.isTemplate)

        let connected = MenuBarShieldIcon.render(state: .connected)
        XCTAssertEqual(connected.size, NSSize(width: 18, height: 18))
        XCTAssertFalse(connected.isTemplate)

        let connecting0 = MenuBarShieldIcon.render(state: .connecting(frame: 0))
        let connecting1 = MenuBarShieldIcon.render(state: .connecting(frame: 1))
        let connecting2 = MenuBarShieldIcon.render(state: .connecting(frame: 2))
        XCTAssertEqual(connecting0.size, NSSize(width: 18, height: 18))
        XCTAssertTrue(connecting0.isTemplate)
        XCTAssertTrue(connecting1.isTemplate)
        XCTAssertTrue(connecting2.isTemplate)

        let error = MenuBarShieldIcon.render(state: .error)
        XCTAssertEqual(error.size, NSSize(width: 18, height: 18))
        XCTAssertFalse(error.isTemplate)

        // Render into a 2x Retina bitmap context (36x36 px) to verify crisp backing output,
        // color accuracy, and negative-space diagonal cut transparency.
        func renderRetinaRGBA(_ image: NSImage) -> [UInt8] {
            let width = 36
            let height = 36
            var pixels = [UInt8](repeating: 0, count: width * height * 4)
            let colorSpace = CGColorSpace(name: CGColorSpace.sRGB)!
            let ctx = CGContext(
                data: &pixels,
                width: width,
                height: height,
                bitsPerComponent: 8,
                bytesPerRow: width * 4,
                space: colorSpace,
                bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
            )!
            ctx.scaleBy(x: 2.0, y: 2.0)
            let nsCtx = NSGraphicsContext(cgContext: ctx, flipped: false)
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current = nsCtx
            image.draw(in: NSRect(x: 0, y: 0, width: 18, height: 18))
            NSGraphicsContext.restoreGraphicsState()
            return pixels
        }

        let connectedPixels = renderRetinaRGBA(connected)
        let errorPixels = renderRetinaRGBA(error)
        let frame0Pixels = renderRetinaRGBA(connecting0)
        let frame2Pixels = renderRetinaRGBA(connecting2)

        // Center pixel (9.0, 9.0) -> (18, 18) sits inside the negative-space diagonal cut: alpha == 0
        let centerOffset = (18 * 36 + 18) * 4
        XCTAssertEqual(connectedPixels[centerOffset + 3], 0)
        XCTAssertEqual(errorPixels[centerOffset + 3], 0)

        // Upper-left shield body (x=6.0, y=12.5 -> top-down px col=12, row=11) should have
        // emerald green in connected and dark red in error.
        let bodyOffset = (11 * 36 + 12) * 4
        XCTAssertGreaterThan(connectedPixels[bodyOffset + 1], connectedPixels[bodyOffset + 0]) // G > R
        XCTAssertGreaterThan(connectedPixels[bodyOffset + 3], 200)
        XCTAssertGreaterThan(errorPixels[bodyOffset + 0], errorPixels[bodyOffset + 1]) // R > G
        XCTAssertGreaterThan(errorPixels[bodyOffset + 3], 200)

        // Connecting frames 0 and 2 must differ as the halves close together
        XCTAssertNotEqual(frame0Pixels, frame2Pixels)
    }
}
