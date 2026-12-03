import Foundation

@MainActor
public final class ServerFailoverController: ObservableObject {
    @Published public var servers: [ServerProfile] = []
    @Published public var isLoadingServers: Bool = false
    @Published public var activatingServerId: String? = nil
    @Published public var isUpdatingServer: Bool = false

    @Published public var serverLatencies: [String: ServerPingResult] = [:]
    @Published public var isPingingServers: Bool = false
    @Published public var tunnelHealthOk: Bool? = nil
    @Published public var tunnelLatencyMs: Int? = nil
    @Published public var lastHealthCheckAt: Date? = nil
    @Published public var autoFailoverEnabled: Bool {
        didSet {
            UserDefaults.standard.set(autoFailoverEnabled, forKey: Self.autoFailoverKey)
            if !autoFailoverEnabled {
                failoverAttemptedServerIds.removeAll()
                failoverCooldownUntil = nil
            }
        }
    }
    @Published public var failoverCooldownUntil: Date? = nil
    @Published public var isRunningFailover: Bool = false

    public var activeServer: ServerProfile? {
        servers.first(where: { $0.isActive })
    }

    private static let autoFailoverKey = "autoFailoverEnabled"

    public struct EnvSnapshot {
        public let isProtectionActive: Bool
        public let isTogglingPower: Bool
        public let isTogglingPause: Bool
        public let isUpdatingApp: Bool
        public let isNetworkSatisfied: Bool
        public let wakeGraceUntil: Date?
        public let statusActiveServerId: String?
    }

    private var isCheckingHealth: Bool = false
    private var failoverAttemptedServerIds: Set<String> = []

    private let service: VPNGuardService
    private let onToast: (String, Bool) -> Void
    private let onAdvanceEpoch: () -> UInt64
    private let onCurrentEpoch: () -> UInt64
    private let onRefreshStatus: (Bool, UInt64?) async -> Void
    private let onReloadRules: () async -> Void
    private let onNeedEnvSnapshot: () -> EnvSnapshot

    public init(
        service: VPNGuardService = .shared,
        onToast: @escaping (String, Bool) -> Void,
        onAdvanceEpoch: @escaping () -> UInt64,
        onCurrentEpoch: @escaping () -> UInt64,
        onRefreshStatus: @escaping (Bool, UInt64?) async -> Void,
        onReloadRules: @escaping () async -> Void,
        onNeedEnvSnapshot: @escaping () -> EnvSnapshot
    ) {
        self.service = service
        self.onToast = onToast
        self.onAdvanceEpoch = onAdvanceEpoch
        self.onCurrentEpoch = onCurrentEpoch
        self.onRefreshStatus = onRefreshStatus
        self.onReloadRules = onReloadRules
        self.onNeedEnvSnapshot = onNeedEnvSnapshot
        self.autoFailoverEnabled = UserDefaults.standard.bool(forKey: Self.autoFailoverKey)
    }

    public func updateServerConfig(jsonText: String) async -> Bool {
        guard !isUpdatingServer else { return false }
        isUpdatingServer = true
        defer { isUpdatingServer = false }

        do {
            _ = try await service.updateServer(xrayConfigText: jsonText)
            onToast("Сервер обновлен и проверен", false)
            await onRefreshStatus(false, nil)
            await onReloadRules()
            await loadServers()
            return true
        } catch {
            onToast(error.localizedDescription, true)
            return false
        }
    }

    public func loadServers() async {
        isLoadingServers = true
        defer { isLoadingServers = false }
        do {
            let list = try await service.listServers()
            self.servers = list
        } catch {
            print("[ServerFailoverController] Failed to load servers: \(error)")
        }
    }

    public func importVless(uri: String, activateImmediately: Bool) async -> Bool {
        do {
            let created = try await service.importVless(uriText: uri)
            onToast("Сервер «\(created.name)» добавлен", false)
            if activateImmediately {
                _ = await activateServer(id: created.id)
            } else {
                await loadServers()
            }
            return true
        } catch {
            onToast("Ошибка импорта: \(error.localizedDescription)", true)
            return false
        }
    }

    public func activateServer(id: String) async -> Bool {
        guard activatingServerId == nil else { return false }
        activatingServerId = id
        defer { activatingServerId = nil }

        let opEpoch = onAdvanceEpoch()

        do {
            try await service.activateServer(id: id)
            guard opEpoch == onCurrentEpoch() else { return false }
            onToast("Сервер переключен успешно", false)
            await loadServers()
            await onRefreshStatus(false, opEpoch)
            await onReloadRules()
            return true
        } catch {
            guard opEpoch == onCurrentEpoch() else { return false }
            onToast("Ошибка активации: \(error.localizedDescription)", true)
            await loadServers()
            await onRefreshStatus(true, opEpoch)
            return false
        }
    }

    public func deleteServer(id: String) async -> Bool {
        do {
            try await service.deleteServer(id: id)
            onToast("Профиль сервера удален", false)
            await loadServers()
            return true
        } catch {
            onToast("Ошибка удаления: \(error.localizedDescription)", true)
            return false
        }
    }

    public func pingAllServers(silent: Bool = false) async {
        guard !isPingingServers else { return }
        isPingingServers = true
        defer { isPingingServers = false }

        do {
            let results = try await service.pingServers()
            var map: [String: ServerPingResult] = [:]
            for item in results {
                map[item.id] = item
            }
            self.serverLatencies = map
            if !silent {
                let reachableCount = results.filter(\.reachable).count
                onToast("Пинг завершён: доступно \(reachableCount) из \(results.count)", false)
            }
        } catch {
            if !silent {
                onToast("Ошибка пинга серверов: \(error.localizedDescription)", true)
            }
        }
    }

    public func sortServersByPing() {
        servers.sort { a, b in
            if a.isActive != b.isActive {
                return a.isActive
            }
            let latA = serverLatencies[a.id]?.latencyMs ?? Int.max
            let latB = serverLatencies[b.id]?.latencyMs ?? Int.max
            if latA != latB {
                return latA < latB
            }
            return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedAscending
        }
    }

    public func resetHealthIndicators() {
        tunnelHealthOk = nil
        tunnelLatencyMs = nil
    }

    public func runTunnelHealthCheck(allowFailover: Bool) async {
        let env = onNeedEnvSnapshot()
        guard env.isProtectionActive, !env.isTogglingPower, !env.isTogglingPause, !env.isUpdatingApp else {
            if !env.isProtectionActive {
                resetHealthIndicators()
            }
            return
        }
        if let wakeGrace = env.wakeGraceUntil, wakeGrace.timeIntervalSinceNow > 0 {
            return
        }
        guard !isCheckingHealth else { return }
        isCheckingHealth = true
        defer { isCheckingHealth = false }

        let probe = await service.measureTunnelHealth()
        lastHealthCheckAt = Date()
        if probe.ok {
            tunnelHealthOk = true
            tunnelLatencyMs = probe.latencyMs
            failoverAttemptedServerIds.removeAll()
            return
        }

        tunnelHealthOk = false
        tunnelLatencyMs = nil

        guard allowFailover,
              autoFailoverEnabled,
              env.isNetworkSatisfied,
              !isRunningFailover,
              servers.count > 1 else {
            return
        }

        if let cooldown = failoverCooldownUntil {
            if cooldown.timeIntervalSinceNow > 0 {
                return
            }
            failoverCooldownUntil = nil
            failoverAttemptedServerIds.removeAll()
        }

        await performAutoFailoverSequence()
    }

    private func performAutoFailoverSequence() async {
        isRunningFailover = true
        defer { isRunningFailover = false }

        for _ in 0..<2 {
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            let env = onNeedEnvSnapshot()
            guard env.isProtectionActive, env.isNetworkSatisfied, !env.isTogglingPower, !env.isTogglingPause else { return }
            let retry = await service.measureTunnelHealth()
            if retry.ok {
                tunnelHealthOk = true
                tunnelLatencyMs = retry.latencyMs
                return
            }
        }

        try? await service.syncPfEgress()
        let afterResync = await service.measureTunnelHealth()
        if afterResync.ok {
            tunnelHealthOk = true
            tunnelLatencyMs = afterResync.latencyMs
            onToast("IP релея обновлён в PF, связь восстановлена", false)
            return
        }

        let envBeforePing = onNeedEnvSnapshot()
        if let activeId = activeServer?.id ?? envBeforePing.statusActiveServerId {
            failoverAttemptedServerIds.insert(activeId)
        }

        await pingAllServers(silent: true)
        let candidates = servers
            .filter { !failoverAttemptedServerIds.contains($0.id) }
            .compactMap { srv -> (server: ServerProfile, latency: Int)? in
                guard let ping = serverLatencies[srv.id], ping.reachable, let lat = ping.latencyMs else {
                    return nil
                }
                return (srv, lat)
            }
            .sorted { $0.latency < $1.latency }

        guard let best = candidates.first else {
            failoverCooldownUntil = Date().addingTimeInterval(300)
            failoverAttemptedServerIds.removeAll()
            let msg = "Доступных резервных серверов не найдено. Kill-Switch остаётся активным; автопереключение на паузе 5 мин."
            onToast(msg, true)
            service.sendUserNotification(title: "VPNGuard Auto-Failover", message: msg)
            return
        }

        let envAfterPing = onNeedEnvSnapshot()
        guard envAfterPing.isProtectionActive, envAfterPing.isNetworkSatisfied, !envAfterPing.isTogglingPower, !envAfterPing.isTogglingPause else {
            return
        }

        onToast("Переключение на резервный сервер «\(best.server.name)» (\(best.latency) мс)...", false)
        let switched = await activateServer(id: best.server.id)
        if switched {
            let verify = await service.measureTunnelHealth()
            tunnelHealthOk = verify.ok
            tunnelLatencyMs = verify.latencyMs
            service.sendUserNotification(
                title: "VPNGuard Auto-Failover",
                message: "Переключено на «\(best.server.name)» (\(best.latency) мс)"
            )
        }
    }
}
