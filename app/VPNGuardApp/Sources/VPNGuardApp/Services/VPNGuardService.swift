import Foundation
import Darwin
import OSLog
import UserNotifications

public enum VPNGuardError: LocalizedError {
    case commandFailed(String)
    case decodingError(String)
    case invalidConfig(String)

    public var errorDescription: String? {
        switch self {
        case .commandFailed(let msg): return msg
        case .decodingError(let msg): return "Ошибка обработки данных: \(msg)"
        case .invalidConfig(let msg): return "Некорректная конфигурация: \(msg)"
        }
    }
}

public final class VPNGuardService {
    public static let shared = VPNGuardService()

    private let executor: any CLIExecuting
    private let jsonDecoder = JSONDecoder()
    private let jsonEncoder: JSONEncoder = {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        return enc
    }()

    internal init(executor: any CLIExecuting = CLIExecutor.shared) {
        self.executor = executor
    }

    // MARK: - Native Local Helpers (No sudo)
    public func isUtunInterfaceUp(name: String = "utun99") -> Bool {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else {
            return false
        }
        defer { freeifaddrs(ifaddr) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let cur = ptr {
            let flags = Int32(cur.pointee.ifa_flags)
            let isUp = (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING)
            if isUp, let cName = cur.pointee.ifa_name {
                let ifName = String(cString: cName)
                if ifName == name {
                    return true
                }
            }
            ptr = cur.pointee.ifa_next
        }
        return false
    }

    public func readLocalApiSecret() -> String? {
        let path = "/usr/local/etc/vpnguard/api_secret"
        guard let raw = try? String(contentsOfFile: path, encoding: .utf8) else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    public func readLocalPauseUntil() -> Date? {
        let path = "/var/run/vpnguard/pause_until"
        guard let raw = try? String(contentsOfFile: path, encoding: .utf8),
              let ts = TimeInterval(raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              ts > Date().timeIntervalSince1970 else {
            return nil
        }
        return Date(timeIntervalSince1970: ts)
    }

    private static let cliLogger = Logger(subsystem: "com.vpnguard.app", category: "CLI")

    // MARK: - Error Sanitization
    public static func sanitizeCLIError(_ raw: String, fallback: String) -> String {
        let trimmedRaw = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedRaw.isEmpty {
            cliLogger.error("CLI error output: \(trimmedRaw, privacy: .private)")
        }

        // Strip ANSI escape codes
        let ansiStripped = raw.replacingOccurrences(
            of: #"\x1B\[[0-9;]*[A-Za-z]"#,
            with: "",
            options: .regularExpression
        )
        let lines = ansiStripped
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        guard !lines.isEmpty else { return fallback }

        // If a Python traceback slipped through, surface only the final exception line
        if ansiStripped.contains("Traceback (most recent call last):") {
            if let lastLine = lines.last, !lastLine.hasPrefix("File \"") {
                return String(lastLine.prefix(240))
            }
            return fallback
        }

        // Prefer explicit [!] error lines if present
        if let errLine = lines.last(where: { $0.hasPrefix("[!]") }) {
            let cleaned = errLine.replacingOccurrences(of: "[!]", with: "").trimmingCharacters(in: .whitespaces)
            if !cleaned.isEmpty {
                return String(cleaned.prefix(240))
            }
        }

        let joined = lines.prefix(3).joined(separator: " ")
        return String(joined.prefix(240))
    }

    // MARK: - Status
    public func fetchStatus(fast: Bool = false) async throws -> SystemStatus {
        let args = fast ? ["status", "--json", "--fast"] : ["status", "--json"]
        let result = await executor.execute(arguments: args, timeout: fast ? 10.0 : 20.0)
        guard !result.stdout.isEmpty else {
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(result.stderr, fallback: "Команда status не вернула данных"))
        }

        guard let data = result.stdout.data(using: .utf8) else {
            throw VPNGuardError.decodingError("Не удалось прочитать вывод как UTF-8")
        }

        do {
            return try jsonDecoder.decode(SystemStatus.self, from: data)
        } catch {
            throw VPNGuardError.decodingError(error.localizedDescription)
        }
    }

    // MARK: - Power & DNS Control
    public func turnOn(force: Bool = false) async throws {
        let args = force ? ["on", "--force"] : ["on"]
        let result = await executor.execute(arguments: args, timeout: 45.0)
        if !result.isSuccess {
            let details = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(details, fallback: "Не удалось включить защиту"))
        }
    }

    public func turnOff() async throws {
        let result = await executor.execute(arguments: ["off"], timeout: 30.0)
        if !result.isSuccess {
            let details = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(details, fallback: "Не удалось отключить защиту"))
        }
    }

    public func syncDns() async throws {
        let result = await executor.execute(arguments: ["dns-sync"], timeout: 20.0)
        if !result.isSuccess {
            let details = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(details, fallback: "Не удалось синхронизировать DNS"))
        }
    }

    public func pauseProtection(seconds: Int = 300) async throws -> Date {
        let allowed = (seconds == 900) ? "900" : "300"
        let result = await executor.execute(arguments: ["pause", allowed], timeout: 30.0)
        guard result.isSuccess else {
            let details = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(details, fallback: "Не удалось поставить защиту на паузу"))
        }
        if let data = result.stdout.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let ts = obj["pauseUntil"] as? TimeInterval {
            return Date(timeIntervalSince1970: ts)
        }
        return Date().addingTimeInterval(TimeInterval(seconds))
    }

    public func resumeIfExpired() async throws {
        let result = await executor.execute(arguments: ["resume-if-expired"], timeout: 45.0)
        if !result.isSuccess {
            let details = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(details, fallback: "Не удалось восстановить защиту"))
        }
    }

    // MARK: - Sandbox Launchers (Direct user execution, NEVER sudo)
    public func findSupportedChromiumBrowser() -> String? {
        BrowserLauncherService.shared.findSupportedChromiumBrowser()
    }

    public func launchProtectedBrowser() async throws {
        try await BrowserLauncherService.shared.launchProtectedBrowser()
    }

    // MARK: - Native App & Backend Updater
    public func checkForUpdates(repoPath: String) async throws -> UpdateCheckResult {
        try await LocalRepoUpdater.shared.checkForUpdates(repoPath: repoPath)
    }

    public func runUpdateScript(repoPath: String, forceApp: Bool = false, forceBackend: Bool = false) async throws -> String {
        try await LocalRepoUpdater.shared.runUpdateScript(repoPath: repoPath, forceApp: forceApp, forceBackend: forceBackend)
    }

    // MARK: - Rules (via stdin)
    public func fetchRules() async throws -> UserRules {
        let result = await executor.execute(arguments: ["rules", "get"], timeout: 15.0)
        guard result.isSuccess, let data = result.stdout.data(using: .utf8) else {
            throw VPNGuardError.commandFailed(result.stderr.isEmpty ? "Не удалось получить список правил" : result.stderr)
        }

        do {
            return try jsonDecoder.decode(UserRules.self, from: data)
        } catch {
            throw VPNGuardError.decodingError("Ошибка парсинга rules.json: \(error.localizedDescription)")
        }
    }

    public func applyRules(_ rules: UserRules) async throws {
        let data = try jsonEncoder.encode(rules)
        let result = await executor.execute(arguments: ["rules", "apply", "--stdin"], stdinData: data, timeout: 40.0)
        if !result.isSuccess {
            let errorDetails = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(errorDetails, fallback: "Не удалось применить правила"))
        }
    }

    // MARK: - GID 888 LAN Allowlist (via stdin)
    public func fetchLanAllowStatus() async throws -> LanAllowStatus {
        let result = await executor.execute(arguments: ["lan", "status", "--json"], timeout: 15.0)
        guard result.isSuccess, let data = result.stdout.data(using: .utf8) else {
            throw VPNGuardError.commandFailed(
                Self.sanitizeCLIError(result.stderr.isEmpty ? result.stdout : result.stderr, fallback: "Не удалось получить статус LAN-доступа")
            )
        }
        do {
            return try jsonDecoder.decode(LanAllowStatus.self, from: data)
        } catch {
            throw VPNGuardError.decodingError("Ошибка парсинга lan status: \(error.localizedDescription)")
        }
    }

    public func applyLanAllow(_ payload: LanAllowApplyPayload) async throws -> LanAllowApplyResponse {
        let data = try jsonEncoder.encode(payload)
        let result = await executor.execute(arguments: ["lan", "apply", "--stdin"], stdinData: data, timeout: 20.0)
        guard result.isSuccess, let respData = result.stdout.data(using: .utf8) else {
            let errorDetails = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(errorDetails, fallback: "Не удалось обновить LAN-доступ"))
        }
        do {
            return try jsonDecoder.decode(LanAllowApplyResponse.self, from: respData)
        } catch {
            return LanAllowApplyResponse(status: "ok", enabled: payload.enabled, hosts: payload.hosts, activePfIps: [])
        }
    }

    public func discoverLanDevices() async throws -> LanDiscoverResponse {
        let result = await executor.execute(arguments: ["lan", "discover", "--json"], timeout: 10.0)
        guard result.isSuccess, let data = result.stdout.data(using: .utf8) else {
            let errorDetails = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(
                Self.sanitizeCLIError(errorDetails, fallback: "Не удалось выполнить поиск устройств в Wi-Fi")
            )
        }
        do {
            return try jsonDecoder.decode(LanDiscoverResponse.self, from: data)
        } catch {
            throw VPNGuardError.decodingError("Ошибка парсинга lan discover: \(error.localizedDescription)")
        }
    }

    // MARK: - Server Update (via stdin)
    public func updateServer(xrayConfigText: String) async throws -> String {
        guard let data = xrayConfigText.data(using: .utf8),
              let _ = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw VPNGuardError.invalidConfig("Введенный текст не является валидным JSON")
        }

        let result = await executor.execute(arguments: ["server", "update", "--stdin"], stdinData: data, timeout: 40.0)
        if !result.isSuccess {
            let errorDetails = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(errorDetails, fallback: "Не удалось обновить сервер"))
        }

        return result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    // MARK: - Server Profiles (via stdin)
    public func listServers() async throws -> [ServerProfile] {
        let result = await executor.execute(arguments: ["server", "list", "--json"], timeout: 15.0)
        guard result.isSuccess else {
            let errorDetails = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(errorDetails, fallback: "Не удалось получить список серверов"))
        }
        guard let data = result.stdout.data(using: .utf8) else {
            throw VPNGuardError.commandFailed("Пустой ответ от сервера")
        }
        do {
            return try jsonDecoder.decode([ServerProfile].self, from: data)
        } catch {
            throw VPNGuardError.decodingError("Ошибка парсинга списка серверов: \(error.localizedDescription)")
        }
    }

    public func importVless(uriText: String) async throws -> ServerProfile {
        let trimmed = uriText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let data = trimmed.data(using: .utf8) else {
            throw VPNGuardError.invalidConfig("Ссылка VLESS не может быть пустой")
        }

        let result = await executor.execute(arguments: ["server", "import-vless", "--stdin"], stdinData: data, timeout: 25.0)
        guard result.isSuccess else {
            let errorDetails = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(errorDetails, fallback: "Не удалось импортировать профиль"))
        }

        guard let outData = result.stdout.data(using: .utf8) else {
            throw VPNGuardError.commandFailed("Не удалось прочитать ответ добавления сервера")
        }

        let response = try jsonDecoder.decode(ImportVlessResponse.self, from: outData)
        guard let server = response.server else {
            throw VPNGuardError.commandFailed(response.message ?? "Не удалось импортировать профиль")
        }
        return server
    }

    public func activateServer(id: String) async throws {
        guard let data = id.data(using: .utf8) else {
            throw VPNGuardError.invalidConfig("Некорректный ID сервера")
        }
        let result = await executor.execute(arguments: ["server", "activate", "--stdin"], stdinData: data, timeout: 40.0)
        guard result.isSuccess else {
            let errorDetails = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(errorDetails, fallback: "Не удалось активировать сервер"))
        }
    }

    public func deleteServer(id: String) async throws {
        guard let data = id.data(using: .utf8) else {
            throw VPNGuardError.invalidConfig("Некорректный ID сервера")
        }
        let result = await executor.execute(arguments: ["server", "delete", "--stdin"], stdinData: data, timeout: 15.0)
        guard result.isSuccess else {
            let errorDetails = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(errorDetails, fallback: "Не удалось удалить сервер"))
        }
    }

    public func pingServers() async throws -> [ServerPingResult] {
        let result = await executor.execute(arguments: ["server", "ping", "--json"], timeout: 20.0)
        guard result.isSuccess, let data = result.stdout.data(using: .utf8), !data.isEmpty else {
            let errorDetails = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(errorDetails, fallback: "Не удалось выполнить пинг серверов"))
        }
        do {
            return try jsonDecoder.decode([ServerPingResult].self, from: data)
        } catch {
            throw VPNGuardError.decodingError("Ошибка разбора результатов пинга: \(error.localizedDescription)")
        }
    }

    public func syncPfEgress() async throws {
        let result = await executor.execute(arguments: ["server", "sync-pf"], timeout: 25.0)
        if !result.isSuccess {
            let details = result.stderr.isEmpty ? result.stdout : result.stderr
            throw VPNGuardError.commandFailed(Self.sanitizeCLIError(details, fallback: "Не удалось обновить vpnguard/egress"))
        }
    }

    private lazy var healthProbeSession: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 4.0
        config.timeoutIntervalForResource = 5.0
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.urlCache = nil
        config.httpMaximumConnectionsPerHost = 1
        config.connectionProxyDictionary = [
            kCFNetworkProxiesHTTPEnable as String: true,
            kCFNetworkProxiesHTTPProxy as String: "127.0.0.1",
            kCFNetworkProxiesHTTPPort as String: 18089,
            kCFNetworkProxiesHTTPSEnable as String: true,
            kCFNetworkProxiesHTTPSProxy as String: "127.0.0.1",
            kCFNetworkProxiesHTTPSPort as String: 18089
        ]
        return URLSession(configuration: config)
    }()

    // MARK: - Real Upstream Tunnel Health Probe (via 127.0.0.1:18089)
    public func measureTunnelHealth() async -> (ok: Bool, latencyMs: Int?, error: String?) {
        let probeUrls = [
            "https://cp.cloudflare.com/generate_204",
            "https://www.gstatic.com/generate_204"
        ]

        let session = healthProbeSession

        var lastError: String? = nil
        for rawUrl in probeUrls {
            guard let url = URL(string: rawUrl) else { continue }
            var req = URLRequest(url: url)
            req.httpMethod = "GET"
            req.timeoutInterval = 4.0
            req.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            req.setValue("close", forHTTPHeaderField: "Connection")

            let started = Date()
            do {
                let (_, response) = try await session.data(for: req)
                let ms = max(1, Int(round(Date().timeIntervalSince(started) * 1000.0)))
                if let http = response as? HTTPURLResponse, (200...399).contains(http.statusCode) {
                    return (true, ms, nil)
                }
                let code = (response as? HTTPURLResponse)?.statusCode ?? -1
                lastError = "HTTP \(code)"
            } catch {
                lastError = error.localizedDescription
            }
        }
        return (false, nil, lastError ?? "Tunnel health probe failed")
    }

    internal static var canUseUserNotificationCenter: Bool {
        guard NSClassFromString("XCTestCase") == nil else { return false }
        let bundleURL = Bundle.main.bundleURL
        guard bundleURL.pathExtension.lowercased() == "app" else { return false }
        guard let bundleId = Bundle.main.bundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines),
              !bundleId.isEmpty else {
            return false
        }
        return true
    }

    private static func postOsascriptNotification(title: String, message: String) {
        DispatchQueue.global(qos: .utility).async {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            process.arguments = [
                "-e",
                "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run",
                title,
                message
            ]
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            try? process.run()
        }
    }

    public func sendUserNotification(title: String, message: String) {
        guard NSClassFromString("XCTestCase") == nil else { return }
        if Self.canUseUserNotificationCenter {
            let center = UNUserNotificationCenter.current()
            center.requestAuthorization(options: [.alert, .sound]) { granted, authError in
                guard granted, authError == nil else {
                    Self.postOsascriptNotification(title: title, message: message)
                    return
                }
                let content = UNMutableNotificationContent()
                content.title = title
                content.body = message
                content.sound = .default
                let request = UNNotificationRequest(
                    identifier: UUID().uuidString,
                    content: content,
                    trigger: nil
                )
                center.add(request) { addError in
                    if addError != nil {
                        Self.postOsascriptNotification(title: title, message: message)
                    }
                }
            }
        } else {
            Self.postOsascriptNotification(title: title, message: message)
        }
    }

    // MARK: - Audit Test
    public func runAudit() async throws -> AuditReport {
        let result = await executor.execute(arguments: ["test", "--json"], timeout: 60.0)
        guard let data = result.stdout.data(using: .utf8), !data.isEmpty else {
            let msg = result.stderr.isEmpty ? "Не удалось получить результат тестирования" : result.stderr
            throw VPNGuardError.commandFailed(msg)
        }

        do {
            return try jsonDecoder.decode(AuditReport.self, from: data)
        } catch {
            throw VPNGuardError.decodingError("Ошибка парсинга аудита: \(error.localizedDescription)")
        }
    }

    // MARK: - Sanitized Diagnostics & Logs
    public func fetchDiagnosticLogs() async throws -> DiagnosticsLogsSnapshot {
        let result = await executor.execute(arguments: ["logs", "--json"], timeout: 20.0)
        guard result.isSuccess, let data = result.stdout.data(using: .utf8), !data.isEmpty else {
            let msg = result.stderr.isEmpty ? "Не удалось получить диагностические логи" : result.stderr
            throw VPNGuardError.commandFailed(msg.trimmingCharacters(in: .whitespacesAndNewlines))
        }

        do {
            return try jsonDecoder.decode(DiagnosticsLogsSnapshot.self, from: data)
        } catch {
            throw VPNGuardError.decodingError("Ошибка парсинга логов: \(error.localizedDescription)")
        }
    }
}
