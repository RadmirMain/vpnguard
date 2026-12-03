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
        let jsonWithoutNetwatch = """
        {
          "generatedAt": "2026-11-25T18:00:00Z",
          "logs": { "singbox": "ok", "xray": "ok", "pf": "ok" },
          "system": { "pfRules": "pass", "dns": "nameserver", "utun": "utun99" }
        }
        """
        let snapLegacy = try JSONDecoder().decode(DiagnosticsLogsSnapshot.self, from: Data(jsonWithoutNetwatch.utf8))
        XCTAssertEqual(snapLegacy.logs.singbox, "ok")
        XCTAssertNil(snapLegacy.logs.netwatch)
        XCTAssertEqual(snapLegacy.system.utun, "utun99")

        let jsonWithNetwatch = """
        {
          "generatedAt": "2026-11-25T18:05:00Z",
          "logs": { "singbox": "ok", "xray": "ok", "pf": "ok", "netwatch": "netwatch started" },
          "system": { "pfRules": "pass", "dns": "nameserver", "utun": "utun99" }
        }
        """
        let snap = try JSONDecoder().decode(DiagnosticsLogsSnapshot.self, from: Data(jsonWithNetwatch.utf8))
        XCTAssertEqual(snap.logs.netwatch, "netwatch started")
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

        // Pre-release SemVer 2.0.0 precedence: 3.1.0-beta.1 < 3.1.0
        XCTAssertEqual(GitHubReleaseUpdater.compareSemanticVersions("3.1.0-beta.1", "3.1.0"), -1)
        XCTAssertEqual(GitHubReleaseUpdater.compareSemanticVersions("3.1.0", "3.1.0-beta.1"), 1)
        XCTAssertEqual(GitHubReleaseUpdater.compareSemanticVersions("3.1.0-alpha.1", "3.1.0-beta.1"), -1)
        XCTAssertEqual(GitHubReleaseUpdater.compareSemanticVersions("3.1.0-beta.2", "3.1.0-beta.10"), -1)
        XCTAssertEqual(GitHubReleaseUpdater.compareSemanticVersions("3.1.0-alpha", "3.1.0-alpha.1"), -1)
        XCTAssertEqual(GitHubReleaseUpdater.compareSemanticVersions("3.1.0-beta.1", "3.0.9"), 1)
        XCTAssertEqual(GitHubReleaseUpdater.compareSemanticVersions("v3.1.0+build.42", "3.1.0"), 0)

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
        // Must use standard JSONDecoder() (.useDefaultKeys) identical to VPNGuardService
        let decoder = JSONDecoder()

        let basePayload = """
        {
          "isProtectionOn": true,
          "pfActive": true,
          "utunActive": true,
          "coresAlive": true,
          "pfEnabled": true,
          "pfRulesCount": 12,
          "pfBlockedPackets": 0,
          "xrayRunning": {"running": true, "pid": 100, "gid": "889", "user": "_vpnguard_proxy"},
          "singboxRunning": {"running": true, "pid": 101, "gid": 890, "user": "root"},
          "utunInterface": "utun99"
        """

        let withTrue = (basePayload + ", \"netwatchActive\": true, \"captivePauseActive\": false }").data(using: .utf8)!
        let decodedTrue = try decoder.decode(SystemStatus.self, from: withTrue)
        XCTAssertEqual(decodedTrue.netwatchActive, true)
        XCTAssertEqual(decodedTrue.captivePauseActive, false)
        XCTAssertEqual(decodedTrue.pfActive, true)
        XCTAssertEqual(decodedTrue.utunActive, true)
        XCTAssertEqual(decodedTrue.coresAlive, true)

        let withFalse = (basePayload + ", \"netwatchActive\": false, \"captivePauseActive\": true }").data(using: .utf8)!
        let decodedFalse = try decoder.decode(SystemStatus.self, from: withFalse)
        XCTAssertEqual(decodedFalse.netwatchActive, false)
        XCTAssertEqual(decodedFalse.captivePauseActive, true)

        let withoutField = (basePayload + " }").data(using: .utf8)!
        let decodedAbsent = try decoder.decode(SystemStatus.self, from: withoutField)
        XCTAssertNil(decodedAbsent.netwatchActive)
        XCTAssertNil(decodedAbsent.captivePauseActive)

        // Transitional CLI/App skew fallback: legacy snake_case keys decode cleanly too
        let legacySkew = """
        {
          "isProtectionOn": false,
          "pf_active": true,
          "utun_active": false,
          "cores_alive": false,
          "netwatch_active": true,
          "captive_pause_active": true,
          "pfEnabled": true,
          "pfRulesCount": 5,
          "pfBlockedPackets": 0,
          "xrayRunning": {"running": false, "pid": null, "gid": null, "user": null},
          "singboxRunning": {"running": false, "pid": null, "gid": null, "user": null},
          "utunInterface": null
        }
        """.data(using: .utf8)!
        let decodedSkew = try decoder.decode(SystemStatus.self, from: legacySkew)
        XCTAssertEqual(decodedSkew.netwatchActive, true)
        XCTAssertEqual(decodedSkew.captivePauseActive, true)
        XCTAssertEqual(decodedSkew.pfActive, true)
        XCTAssertEqual(decodedSkew.utunActive, false)
        XCTAssertEqual(decodedSkew.coresAlive, false)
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

        // Cached NSImage instances must be returned by identity per normalized state
        XCTAssertTrue(MenuBarShieldIcon.render(state: .connected) === connected)
        XCTAssertTrue(MenuBarShieldIcon.render(state: .disconnected) === disconnected)
        XCTAssertTrue(MenuBarShieldIcon.render(state: .connecting(frame: 99)) === connecting2)
        XCTAssertTrue(MenuBarShieldIcon.render(state: .connecting(frame: -3)) === connecting0)
    }

    // MARK: - Phase 3 Contract, Concurrency, and Release Safety Tests

    func testPythonCmdStatusJsonContractDecodesInSwiftSystemStatus() async throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let srcPath = repoRoot.appendingPathComponent("src").path

        let pyScript = """
        import argparse, contextlib, io, json, sys
        from unittest import mock
        sys.path.insert(0, sys.argv[1])
        import vpnguard
        from vpnguard_core import diagnostics as vg_diag

        mode = sys.argv[2]
        buf = io.StringIO()
        if mode == "active":
            pf = {"enabled": True, "anchor_loaded": True, "rules_count": 14, "blocked_packets": 7}
            xr = {"running": True, "pid": 201, "group": "889", "user": "_vpnguard_proxy"}
            sb = {"running": True, "pid": 202, "gid": 890, "user": "root"}
            ut = {"active": True, "interface": "utun99"}
            nw = {"running": True, "pid": 203}
            p_until = None
            p_tok = None
        else:
            # Expired pauseUntil, surviving pause_token, captive PF anchor still loaded
            pf = {"enabled": True, "anchor_loaded": True, "rules_count": 5, "blocked_packets": 0}
            xr = {"running": False, "pid": None, "group": None, "user": None}
            sb = {"running": False, "pid": None, "gid": None, "user": None}
            ut = {"active": False, "interface": None}
            nw = {"running": False, "pid": None}
            p_until = 1000.0
            p_tok = "stale-pause-token"

        with mock.patch.object(vg_diag, "get_pf_status", return_value=pf), \
             mock.patch.object(vg_diag, "get_xray_process_status", return_value=xr), \
             mock.patch.object(vg_diag, "get_singbox_process_status", return_value=sb), \
             mock.patch.object(vg_diag, "get_utun_status", return_value=ut), \
             mock.patch.object(vg_diag, "get_netwatch_process_status", return_value=nw), \
             mock.patch.object(vg_diag, "get_active_relay_ip", return_value="203.0.113.10"), \
             mock.patch.object(vg_diag, "detect_conflicting_vpn_tunnels", return_value=[]), \
             mock.patch.object(vg_diag, "detect_foreign_system_proxies", return_value=[]), \
             mock.patch.object(vg_diag, "detect_foreign_dns_resolvers", return_value=([], [])), \
             mock.patch.object(vg_diag, "_read_pause_until", return_value=p_until), \
             mock.patch.object(vg_diag, "_read_pause_token", return_value=p_tok), \
             mock.patch("os.path.exists", return_value=False), \
             contextlib.redirect_stdout(buf):
            vpnguard.cmd_status(argparse.Namespace(json=True, fast=True))
        print(buf.getvalue(), end="")
        """

        let pyExec = CLIExecutor(executablePath: "/usr/bin/python3", argumentsPrefix: ["-EsB", "-c", pyScript, srcPath])

        let activeOut = await pyExec.execute(arguments: ["active"], timeout: 10.0)
        XCTAssertEqual(activeOut.exitCode, 0, activeOut.stderr)
        let activeStatus = try JSONDecoder().decode(SystemStatus.self, from: Data(activeOut.stdout.utf8))
        XCTAssertTrue(activeStatus.isProtectionOn)
        XCTAssertEqual(activeStatus.pfActive, true)
        XCTAssertEqual(activeStatus.utunActive, true)
        XCTAssertEqual(activeStatus.coresAlive, true)
        XCTAssertEqual(activeStatus.netwatchActive, true)
        XCTAssertEqual(activeStatus.captivePauseActive, false)

        let pausedOut = await pyExec.execute(arguments: ["expired_pause_with_token"], timeout: 10.0)
        XCTAssertEqual(pausedOut.exitCode, 0, pausedOut.stderr)
        let pausedStatus = try JSONDecoder().decode(SystemStatus.self, from: Data(pausedOut.stdout.utf8))
        XCTAssertFalse(pausedStatus.isProtectionOn)
        XCTAssertNil(pausedStatus.pauseUntil)
        XCTAssertEqual(pausedStatus.netwatchActive, false)
        XCTAssertEqual(pausedStatus.captivePauseActive, true)

        // Verify VPNGuardViewModel maps expired pauseUntil + surviving pause_token to .off (NOT .tunnelRecovering)
        let mockCli = ClosureCLIExecutor { args, _, _ in
            if args.first == "status" {
                return CLIResult(exitCode: 1, stdout: pausedOut.stdout, stderr: "")
            }
            return CLIResult(exitCode: 0, stdout: "", stderr: "")
        }
        let vm = await MainActor.run {
            VPNGuardViewModel(service: VPNGuardService(executor: mockCli), startBackgroundTasks: false)
        }
        await vm.refreshStatus(fast: true)
        await MainActor.run {
            XCTAssertEqual(vm.protectionState, .off)
            XCTAssertFalse(vm.isTunnelRecovering)
            XCTAssertEqual(vm.status.captivePauseActive, true)
        }
    }

    @MainActor
    func testRulesStoreApplyChangesUsesSnapshotWhenEditedMidFlight() async {
        let gate = AsyncGate()
        let appliedPayloads = LockedValue<[UserRules]>([])

        let mockCli = ClosureCLIExecutor { args, stdinData, _ in
            if args == ["rules", "apply", "--stdin"] {
                if let stdinData, let decoded = try? JSONDecoder().decode(UserRules.self, from: stdinData) {
                    appliedPayloads.value = appliedPayloads.value + [decoded]
                }
                await gate.wait()
                return CLIResult(exitCode: 0, stdout: "ok", stderr: "")
            }
            return CLIResult(exitCode: 0, stdout: "{}", stderr: "")
        }

        let store = RulesStore(
            service: VPNGuardService(executor: mockCli),
            onToast: { _, _ in },
            onRefreshStatus: {}
        )
        store.addDomain(input: "claude.ai", action: .proxy)
        let initialSnapshot = store.rules
        XCTAssertTrue(store.hasUnappliedChanges)

        let applyTask = Task {
            await store.applyChanges()
        }
        await gate.waitUntilArrived()

        // User adds another domain while rules apply --stdin is still running
        store.addDomain(input: "midflight.example.com", action: .direct)
        XCTAssertEqual(store.rules.domains.count, 2)

        await gate.open()
        await applyTask.value

        XCTAssertEqual(appliedPayloads.value.count, 1)
        XCTAssertEqual(appliedPayloads.value.first, initialSnapshot)
        XCTAssertEqual(store.lastAppliedRules, initialSnapshot)
        XCTAssertTrue(store.hasUnappliedChanges, "Mid-flight edits must remain marked as unapplied")

        // Second apply without mid-flight edits marks everything clean
        let secondSnapshot = store.rules
        await store.applyChanges()
        XCTAssertEqual(store.lastAppliedRules, secondSnapshot)
        XCTAssertFalse(store.hasUnappliedChanges)
    }

    @MainActor
    func testServerFailoverControllerActivateServerReentrancyGuard() async {
        let gate = AsyncGate()
        let tracker = LockedCounter()

        let mockCli = ClosureCLIExecutor { args, _, _ in
            if args == ["server", "activate", "--stdin"] {
                tracker.increment()
                await gate.wait()
                return CLIResult(exitCode: 0, stdout: "ok", stderr: "")
            }
            if args == ["server", "list", "--json"] {
                return CLIResult(exitCode: 0, stdout: "[]", stderr: "")
            }
            return CLIResult(exitCode: 0, stdout: "", stderr: "")
        }

        var epoch: UInt64 = 0
        let ctrl = ServerFailoverController(
            service: VPNGuardService(executor: mockCli),
            onToast: { _, _ in },
            onAdvanceEpoch: {
                epoch &+= 1
                return epoch
            },
            onCurrentEpoch: { epoch },
            onRefreshStatus: { _, _ in },
            onReloadRules: {},
            onNeedEnvSnapshot: {
                ServerFailoverController.EnvSnapshot(
                    isProtectionActive: true,
                    isTogglingPower: false,
                    isTogglingPause: false,
                    isUpdatingApp: false,
                    isNetworkSatisfied: true,
                    wakeGraceUntil: nil,
                    statusActiveServerId: nil
                )
            }
        )

        let firstTask = Task { await ctrl.activateServer(id: "srv-1") }
        await gate.waitUntilArrived()
        XCTAssertEqual(ctrl.activatingServerId, "srv-1")
        XCTAssertEqual(epoch, 1)

        // Concurrent call (e.g. context menu + auto-failover) must be rejected without clobbering state or epoch
        let secondResult = await ctrl.activateServer(id: "srv-2")
        XCTAssertFalse(secondResult)
        XCTAssertEqual(ctrl.activatingServerId, "srv-1")
        XCTAssertEqual(epoch, 1)
        XCTAssertEqual(tracker.value, 1)

        await gate.open()
        let firstResult = await firstTask.value
        XCTAssertTrue(firstResult)
        XCTAssertNil(ctrl.activatingServerId)
    }

    @MainActor
    func testViewModelPreservesProtectionStateOnTransientErrorAndUsesRealStatusAfterTurnOn() async {
        let activeJson = """
        {
          "isProtectionOn": true,
          "pfActive": true,
          "utunActive": true,
          "coresAlive": true,
          "netwatchActive": true,
          "captivePauseActive": false,
          "pfEnabled": true,
          "pfRulesCount": 14,
          "pfBlockedPackets": 0,
          "xrayRunning": {"running": true, "pid": 100, "gid": "889", "user": "_vpnguard_proxy"},
          "singboxRunning": {"running": true, "pid": 101, "gid": 890, "user": "root"},
          "utunInterface": "utun99",
          "exitIp": "203.0.113.42"
        }
        """
        let recoveringJson = """
        {
          "isProtectionOn": false,
          "pfActive": true,
          "utunActive": false,
          "coresAlive": false,
          "netwatchActive": true,
          "captivePauseActive": false,
          "pfEnabled": true,
          "pfRulesCount": 14,
          "pfBlockedPackets": 0,
          "xrayRunning": {"running": false, "pid": null, "gid": null, "user": null},
          "singboxRunning": {"running": false, "pid": null, "gid": null, "user": null},
          "utunInterface": null
        }
        """

        let stateBox = LockedValue<String>(activeJson)
        let shouldFailStatus = LockedValue<Bool>(false)

        let mockCli = ClosureCLIExecutor { args, _, _ in
            if args.first == "status" {
                if shouldFailStatus.value {
                    return CLIResult(exitCode: -2, stdout: "", stderr: "Команда превысила таймаут (10с)")
                }
                return CLIResult(exitCode: 0, stdout: stateBox.value, stderr: "")
            }
            if args.first == "on" || args.first == "off" {
                return CLIResult(exitCode: 0, stdout: "ok", stderr: "")
            }
            return CLIResult(exitCode: 0, stdout: "", stderr: "")
        }

        let vm = VPNGuardViewModel(service: VPNGuardService(executor: mockCli), startBackgroundTasks: false)

        // 1. Refresh into active state, then trigger transient CLI error -> must NOT reset to .off
        await vm.refreshStatus(fast: false)
        XCTAssertEqual(vm.protectionState, .on(exitIP: .resolved("203.0.113.42")))

        shouldFailStatus.value = true
        await vm.refreshStatus(fast: true)
        XCTAssertEqual(vm.protectionState, .on(exitIP: .resolved("203.0.113.42")))
        XCTAssertNotNil(vm.statusError)

        // 2. Turn off cleanly, then turn on when backend reports PF armed + cores down -> .tunnelRecovering (not unconditional .on)
        shouldFailStatus.value = false
        stateBox.value = activeJson.replacingOccurrences(of: "\"isProtectionOn\": true", with: "\"isProtectionOn\": false")
            .replacingOccurrences(of: "\"pfEnabled\": true", with: "\"pfEnabled\": false")
            .replacingOccurrences(of: "\"pfRulesCount\": 14", with: "\"pfRulesCount\": 0")
        await vm.refreshStatus(fast: true)
        XCTAssertEqual(vm.protectionState, .off)

        stateBox.value = recoveringJson
        await vm.toggleProtection()
        XCTAssertEqual(vm.protectionState, .tunnelRecovering)
    }

    func testCLIExecutorNonBlockingPipesLargeOutputStdinAndTimeoutWithoutFDLeak() async throws {
        let shExec = CLIExecutor(executablePath: "/bin/sh", argumentsPrefix: ["-c"])

        // 1. Large stdout + stdin round-trip (> 200 KB crosses multiple pipe buffers)
        let largeInput = Data(repeating: UInt8(ascii: "A"), count: 220_000)
        let echoRes = await shExec.execute(arguments: ["cat"], stdinData: largeInput, timeout: 5.0)
        XCTAssertEqual(echoRes.exitCode, 0)
        XCTAssertEqual(echoRes.stdout.utf8.count, 220_000)

        // 2. Timeout when child ignores SIGTERM and holds stdout/stderr open
        func openFDCount() -> Int {
            let maxFD = Int(getdtablesize())
            var count = 0
            for fd in 0..<min(maxFD, 4096) {
                if fcntl(Int32(fd), F_GETFD) != -1 {
                    count += 1
                }
            }
            return count
        }

        let fdsBefore = openFDCount()
        let start = Date()
        for _ in 0..<3 {
            let res = await shExec.execute(
                arguments: ["trap '' TERM; printf 'partial-out'; sleep 1.2"],
                timeout: 0.12
            )
            XCTAssertEqual(res.exitCode, -2)
            XCTAssertTrue(res.stderr.contains("таймаут"))
        }
        let elapsed = Date().timeIntervalSince(start)
        // 3 sequential 0.12s timeouts must return in << 1.2s (not waiting for the 1.2s sleep!)
        XCTAssertLessThan(elapsed, 1.0)

        // Allow Foundation internal dispatch cleanup a brief moment, then verify pipe FDs did not leak
        try await Task.sleep(nanoseconds: 100_000_000)
        let fdsAfter = openFDCount()
        XCTAssertLessThanOrEqual(fdsAfter, fdsBefore + 2, "Expected no pipe FD leak across repeated CLI timeouts")
    }

    @MainActor
    func testGitHubReleaseReplaceAndRelaunchFailsGracefullyWithoutTerminating() throws {
        let stagedDir = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("vpnguard-staged-test-\(UUID().uuidString).app")
        try FileManager.default.createDirectory(at: stagedDir, withIntermediateDirectories: true)

        let updater = GitHubReleaseUpdater.shared
        updater.installStage = .relaunching

        let ok = updater.replaceAndRelaunch(
            stagedAppPath: stagedDir.path,
            nohupPath: "/nonexistent/nohup-binary",
            terminateOnSuccess: false
        )
        XCTAssertFalse(ok)
        XCTAssertFalse(FileManager.default.fileExists(atPath: stagedDir.path), "Staged bundle must be cleaned up on launch failure")
        if case .failed = updater.installStage {
            // expected
        } else {
            XCTFail("Expected installStage to become .failed, got \(updater.installStage)")
        }
        updater.installStage = .idle
    }

    // MARK: - Phase 4A Tests (P2-5 & P2-7)

    func testLaunchAtLoginManagerSerializesXMLPlistSafelyAndSurfacesErrors() throws {
        let fm = FileManager.default
        let tmpDir = fm.temporaryDirectory.appendingPathComponent("vpnguard-login-\(UUID().uuidString)")
        try fm.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer {
            try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tmpDir.path)
            try? fm.removeItem(at: tmpDir)
        }

        let plistURL = tmpDir.appendingPathComponent("com.vpnguard.app.plist")
        let trickyAppPath = "/Users/O'Brien & Co <Dev>/VPNGuard.app"
        let enabled = try LaunchAtLoginManager.shared.updateEnabled(true, plistURL: plistURL, appPath: trickyAppPath)
        XCTAssertTrue(enabled)
        XCTAssertTrue(LaunchAtLoginManager.shared.isEnabled(plistURL: plistURL))

        let rawData = try Data(contentsOf: plistURL)
        let parsed = try PropertyListSerialization.propertyList(from: rawData, options: [], format: nil) as? [String: Any]
        XCTAssertEqual(parsed?["Label"] as? String, "com.vpnguard.app")
        XCTAssertEqual(parsed?["ProgramArguments"] as? [String], ["/usr/bin/open", "-a", trickyAppPath])
        XCTAssertEqual(parsed?["RunAtLoad"] as? Bool, true)

        let disabled = try LaunchAtLoginManager.shared.updateEnabled(false, plistURL: plistURL)
        XCTAssertFalse(disabled)
        XCTAssertFalse(fm.fileExists(atPath: plistURL.path))

        // Disabling again when already absent must succeed cleanly (no-op)
        XCTAssertNoThrow(try LaunchAtLoginManager.shared.updateEnabled(false, plistURL: plistURL))

        // Read-only directory must throw instead of silently swallowing the error
        try fm.setAttributes([.posixPermissions: 0o555], ofItemAtPath: tmpDir.path)
        XCTAssertThrowsError(try LaunchAtLoginManager.shared.updateEnabled(true, plistURL: plistURL, appPath: trickyAppPath))
        XCTAssertNotNil(LaunchAtLoginManager.shared.lastError)
    }

    func testLocalRepoUpdaterEnforcesScriptTimeoutAndTerminatesProcess() async throws {
        let fm = FileManager.default
        let tmpDir = fm.temporaryDirectory.appendingPathComponent("vpnguard-updater-\(UUID().uuidString)")
        try fm.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tmpDir) }

        let scriptURL = tmpDir.appendingPathComponent("update.sh")
        let hungScript = """
        #!/bin/bash
        sleep 30
        """
        try hungScript.write(to: scriptURL, atomically: true, encoding: .utf8)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptURL.path)

        let started = Date()
        do {
            _ = try await LocalRepoUpdater.shared.runUpdateScript(repoPath: tmpDir.path, timeout: 0.25)
            XCTFail("Expected hung update.sh to throw timeout error")
        } catch {
            let elapsed = Date().timeIntervalSince(started)
            XCTAssertLessThan(elapsed, 3.0)
            XCTAssertTrue(error.localizedDescription.contains("Превышено время ожидания"), "Unexpected error: \(error.localizedDescription)")
        }
    }

    func testTrafficAggregatorAsyncAndBundledSpriteResource() async {
        XCTAssertNotNil(SakugaToggleSprites.spriteSheetURL(), "Bundled WebP sprite sheet must resolve via Bundle.module / Resources")

        let c1 = ClashConnection(
            id: "a1",
            metadata: ClashMetadata(network: "tcp", destinationIP: "203.0.113.10", destinationPort: "443", host: "openai.com", dnsMode: "normal", processPath: "/Applications/Cursor.app/Contents/MacOS/Cursor"),
            upload: 256,
            download: 1024,
            start: "2026-01-01T00:00:00Z",
            chains: ["xray-upstream"],
            rule: "DomainSuffix",
            rulePayload: "openai.com"
        )
        let res = await TrafficAggregator.aggregateAsync(connections: [c1], filter: .proxy, searchQuery: "openai")
        XCTAssertEqual(res.filtered.count, 1)
        XCTAssertEqual(res.grouped.count, 1)
        XCTAssertEqual(res.grouped[0].processName, "Cursor")
    }

    @MainActor
    func testPhase4BDomainRulesServerProtocolLanAllowAndNotificationSafety() async throws {
        // 1. Leading-dot TLD rules (.ru, .by, .su, .рф, .xn--p1ai) allowed; invalid leading-dot multi-label rejected
        XCTAssertTrue(VPNGuardViewModel.isValidDomainHost(".ru"))
        XCTAssertTrue(VPNGuardViewModel.isValidDomainHost(".by"))
        XCTAssertTrue(VPNGuardViewModel.isValidDomainHost(".su"))
        XCTAssertTrue(VPNGuardViewModel.isValidDomainHost(".рф"))
        XCTAssertTrue(VPNGuardViewModel.isValidDomainHost(".xn--p1ai"))
        XCTAssertFalse(VPNGuardViewModel.isValidDomainHost(".example.com"))
        XCTAssertFalse(VPNGuardViewModel.isValidDomainHost(".123"))
        XCTAssertFalse(VPNGuardViewModel.isValidDomainHost(".a"))

        // 2. Compound public suffixes in rootDomain
        XCTAssertNil(VPNGuardViewModel.rootDomain(from: ".ru"))
        XCTAssertNil(VPNGuardViewModel.rootDomain(from: "bbc.co.uk"))
        XCTAssertEqual(VPNGuardViewModel.rootDomain(from: "news.bbc.co.uk"), "bbc.co.uk")
        XCTAssertNil(VPNGuardViewModel.rootDomain(from: "example.org.ru"))
        XCTAssertEqual(VPNGuardViewModel.rootDomain(from: "sub.example.org.ru"), "example.org.ru")
        XCTAssertEqual(VPNGuardViewModel.rootDomain(from: "mail.ya.ru"), "ya.ru")

        // 3. ServerProfile protocol & allowInsecure + VlessPreviewParser port & allowInsecure checks
        let trojanJson = """
        {
          "id": "srv-1",
          "name": "Trojan Edge",
          "protocol": "trojan",
          "host": "203.0.113.20",
          "port": 443,
          "transport": "tcp",
          "security": "tls",
          "allowInsecure": true,
          "isActive": false
        }
        """
        let decodedSrv = try JSONDecoder().decode(ServerProfile.self, from: Data(trojanJson.utf8))
        XCTAssertEqual(decodedSrv.protocol.uppercased(), "TROJAN")
        XCTAssertTrue(decodedSrv.allowInsecure)

        let previewRes = VlessPreviewParser.parse(
            uri: "vless://a3b98c76-2f1d-4e5a-8b9c-123456789abc@203.0.113.11:443?security=tls&allowInsecure=1#Warn"
        )
        if case .success(let parsed) = previewRes {
            XCTAssertTrue(parsed.allowInsecure)
            XCTAssertEqual(parsed.protocol, "vless")
        } else {
            XCTFail("Expected valid VLESS URI preview")
        }

        let badPortJson = #"{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":"203.0.113.10","port":70000}]}}]}"#
        if case .success = VlessPreviewParser.parse(uri: badPortJson) {
            XCTFail("Expected out-of-range port 70000 to be rejected")
        }

        // 4. LanAllowController.addHost returns false on CLI failure so UI fields stay intact
        let failingExec = ClosureCLIExecutor { _, _, _ in
            CLIResult(exitCode: 1, stdout: "", stderr: "apply failed")
        }
        let lanCtrl = LanAllowController(service: VPNGuardService(executor: failingExec), onToast: { _, _ in })
        let addedOnFail = await lanCtrl.addHost(ip: "192.168.1.50", label: "NAS")
        XCTAssertFalse(addedOnFail)

        // 5. Notification center guard never crashes under swift test / XCTest
        XCTAssertFalse(VPNGuardService.canUseUserNotificationCenter)
        VPNGuardService.shared.sendUserNotification(title: "Test", message: "Safe under XCTest")
    }
}

// MARK: - Test Concurrency Helpers

private final class ClosureCLIExecutor: CLIExecuting, @unchecked Sendable {
    private let handler: @Sendable ([String], Data?, TimeInterval) async -> CLIResult

    init(_ handler: @escaping @Sendable ([String], Data?, TimeInterval) async -> CLIResult) {
        self.handler = handler
    }

    func execute(arguments: [String], stdinData: Data?, timeout: TimeInterval) async -> CLIResult {
        await handler(arguments, stdinData, timeout)
    }
}

private actor AsyncGate {
    private var isOpen = false
    private var arrived = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private var arrivalWaiters: [CheckedContinuation<Void, Never>] = []

    func wait() async {
        arrived = true
        for cont in arrivalWaiters {
            cont.resume()
        }
        arrivalWaiters.removeAll()

        if isOpen { return }
        await withCheckedContinuation { cont in
            waiters.append(cont)
        }
    }

    func waitUntilArrived() async {
        if arrived { return }
        await withCheckedContinuation { cont in
            arrivalWaiters.append(cont)
        }
    }

    func open() {
        isOpen = true
        let pending = waiters
        waiters.removeAll()
        for cont in pending {
            cont.resume()
        }
    }
}

private final class LockedCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    func increment() {
        lock.lock()
        count += 1
        lock.unlock()
    }

    var value: Int {
        lock.lock()
        defer { lock.unlock() }
        return count
    }
}

private final class LockedValue<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: T

    init(_ initial: T) {
        self.storage = initial
    }

    var value: T {
        get {
            lock.lock()
            defer { lock.unlock() }
            return storage
        }
        set {
            lock.lock()
            storage = newValue
            lock.unlock()
        }
    }
}
