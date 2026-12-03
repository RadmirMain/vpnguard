import Foundation
import SwiftUI
import AppKit
import Combine
import Network

@MainActor
public final class VPNGuardViewModel: ObservableObject {
    // MARK: - Domain Controllers
    public private(set) var diagnosticsController: DiagnosticsController!
    public private(set) var pauseController: PauseSessionController!
    public private(set) var rulesStore: RulesStore!
    public private(set) var serverFailoverController: ServerFailoverController!
    public private(set) var lanAllowController: LanAllowController!

    // MARK: - Published Core State
    @Published public var status: SystemStatus = .initial
    @Published public private(set) var protectionState: ProtectionState = .off
    @Published public var statusError: String? = nil

    public var isProtectionActive: Bool { protectionState.isProtectionActive }
    public var isKillSwitchArmed: Bool { protectionState.isKillSwitchArmed }
    public var isTunnelRecovering: Bool { protectionState.isTunnelRecovering }
    public var isTogglingPower: Bool { protectionState.isTogglingPower }
    public var isResolvingExitIP: Bool { protectionState.isResolvingExitIP }

    // Navigation & UI Messages
    @Published public var requestedNavigationSection: NavigationSection? = nil
    @Published public var requestedOpenUpdateSheet: Bool = false
    @Published public var toastMessage: String? = nil
    @Published public var toastIsError: Bool = false

    // System Integration & Browser
    @Published public var launchAtLogin: Bool = false
    @Published public var isLaunchingBrowser: Bool = false
    @Published public var hasSupportedBrowser: Bool = true

    // Self-Update State (stored in UserDefaults so ad-hoc signature stays intact)
    private static let sourceRepoPathKey = "sourceRepoPath"
    @Published public var sourceRepoPath: String
    @Published public var isUpdatingApp: Bool = false
    @Published public var isCheckingUpdates: Bool = false
    @Published public var updateCheckResult: UpdateCheckResult? = nil
    @Published public var updateLogOutput: String? = nil

    // Forwarded Domain State (kept as computed properties for View compatibility)
    public var isApplyingRules: Bool { rulesStore.isApplyingRules }
    public var rules: UserRules {
        get { rulesStore.rules }
        set { rulesStore.rules = newValue }
    }
    public var hasUnappliedChanges: Bool {
        get { rulesStore.hasUnappliedChanges }
        set { rulesStore.hasUnappliedChanges = newValue }
    }
    public var lastAppliedRules: UserRules { rulesStore.lastAppliedRules }

    public var isRunningAudit: Bool { diagnosticsController.isRunningAudit }
    public var auditReport: AuditReport? { diagnosticsController.auditReport }
    public var diagnosticsSnapshot: DiagnosticsLogsSnapshot? { diagnosticsController.diagnosticsSnapshot }
    public var isLoadingDiagnostics: Bool { diagnosticsController.isLoadingDiagnostics }

    public var pauseEndDate: Date? { pauseController.pauseEndDate }
    public var isTogglingPause: Bool { pauseController.isTogglingPause }
    public var isPauseActive: Bool { pauseController.isPauseActive }
    public var menuBarPauseText: String? { pauseController.menuBarPauseText }

    public var servers: [ServerProfile] {
        get { serverFailoverController.servers }
        set { serverFailoverController.servers = newValue }
    }
    public var isLoadingServers: Bool { serverFailoverController.isLoadingServers }
    public var activatingServerId: String? { serverFailoverController.activatingServerId }
    public var isUpdatingServer: Bool { serverFailoverController.isUpdatingServer }
    public var activeServer: ServerProfile? { serverFailoverController.activeServer }
    public var serverLatencies: [String: ServerPingResult] { serverFailoverController.serverLatencies }
    public var isPingingServers: Bool { serverFailoverController.isPingingServers }
    public var tunnelHealthOk: Bool? { serverFailoverController.tunnelHealthOk }
    public var tunnelLatencyMs: Int? { serverFailoverController.tunnelLatencyMs }
    public var lastHealthCheckAt: Date? { serverFailoverController.lastHealthCheckAt }
    public var autoFailoverEnabled: Bool {
        get { serverFailoverController.autoFailoverEnabled }
        set { serverFailoverController.autoFailoverEnabled = newValue }
    }
    public var failoverCooldownUntil: Date? { serverFailoverController.failoverCooldownUntil }
    public var isRunningFailover: Bool { serverFailoverController.isRunningFailover }

    public var lanAllowStatus: LanAllowStatus { lanAllowController.status }
    public var isApplyingLanAllow: Bool { lanAllowController.isApplying }
    public var discoveredLanDevices: [LanDiscoveredDevice] { lanAllowController.discoveredDevices }
    public var discoveredLanSubnet: String? { lanAllowController.discoveredSubnet }
    public var isDiscoveringLanDevices: Bool { lanAllowController.isDiscovering }
    public var hasDiscoveredLanDevices: Bool { lanAllowController.hasDiscoveredOnce }

    // Services & Timers
    private let service: VPNGuardService
    private var cancellables: Set<AnyCancellable> = []
    private var nativeProbeCancellable: AnyCancellable?
    private var periodicSyncCancellable: AnyCancellable?
    private var healthProbeCancellable: AnyCancellable?
    private var pathMonitor: NWPathMonitor?
    private var lastPathSignature: String? = nil
    private var networkChangeTask: Task<Void, Never>?
    private var statusTask: Task<Void, Never>?
    private var exitIpTask: Task<Void, Never>?
    private var stateEpoch: UInt64 = 0
    private var isNetworkSatisfied: Bool = true
    private var wakeGraceUntil: Date? = nil
    private var isControlCenterVisible: Bool = false
    private var isPopoverVisible: Bool = false
    private var lastPeriodicSyncAt: Date = .distantPast
    private var lastHealthPollAt: Date = .distantPast

    public var isAnyUIVisible: Bool {
        isControlCenterVisible || isPopoverVisible
    }

    public convenience init() {
        self.init(service: .shared, startBackgroundTasks: true)
    }

    internal init(service: VPNGuardService, startBackgroundTasks: Bool = true) {
        self.service = service
        let home = FileManager.default.homeDirectoryForCurrentUser
        var candidates: [String] = []
        if let envRepo = ProcessInfo.processInfo.environment["VPNGUARD_REPO_PATH"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !envRepo.isEmpty {
            candidates.append(envRepo)
        }
        candidates.append(contentsOf: [
            home.appendingPathComponent("Developer/vpnguard").path,
            home.appendingPathComponent("Developer/VPNGuard").path,
            home.appendingPathComponent("Projects/vpnguard").path,
            home.appendingPathComponent("vpnguard").path
        ])
        let defaultRepo = candidates.first(where: {
            FileManager.default.fileExists(atPath: ($0 as NSString).appendingPathComponent("update.sh"))
        }) ?? home.appendingPathComponent("Developer/vpnguard").path
        let storedRepo = UserDefaults.standard.string(forKey: Self.sourceRepoPathKey)
        if let storedRepo, !storedRepo.isEmpty,
           FileManager.default.fileExists(atPath: (storedRepo as NSString).appendingPathComponent("update.sh")) {
            self.sourceRepoPath = storedRepo
        } else {
            self.sourceRepoPath = defaultRepo
        }
        self.hasSupportedBrowser = (service.findSupportedChromiumBrowser() != nil)

        self.diagnosticsController = DiagnosticsController(
            service: service,
            onToast: { [weak self] msg, isError in
                self?.showToast(msg, isError: isError)
            },
            onNeedStateSnapshot: { [weak self] in
                guard let self else {
                    return DiagnosticsController.StateSnapshot(
                        isProtectionActive: false,
                        status: .initial,
                        activeServerName: nil
                    )
                }
                return DiagnosticsController.StateSnapshot(
                    isProtectionActive: self.isProtectionActive,
                    status: self.status,
                    activeServerName: self.activeServer?.name
                )
            }
        )

        self.pauseController = PauseSessionController(
            service: service,
            onToast: { [weak self] msg, isError in
                self?.showToast(msg, isError: isError)
            },
            onAdvanceEpoch: { [weak self] in
                guard let self else { return 0 }
                self.stateEpoch &+= 1
                self.statusTask?.cancel()
                self.exitIpTask?.cancel()
                return self.stateEpoch
            },
            onCurrentEpoch: { [weak self] in
                self?.stateEpoch ?? 0
            },
            onIsTogglingPower: { [weak self] in
                self?.isTogglingPower ?? false
            },
            onIsProtectionActive: { [weak self] in
                self?.isProtectionActive ?? false
            },
            onRefreshStatus: { [weak self] fast, expectedEpoch in
                await self?.refreshStatus(fast: fast, expectedEpoch: expectedEpoch)
            },
            onWakeSettled: { [weak self] in
                guard let self else { return }
                self.wakeGraceUntil = Date().addingTimeInterval(6.0)
                try? await Task.sleep(nanoseconds: 6_200_000_000)
                await self.runTunnelHealthCheck(allowFailover: true)
            }
        )

        self.rulesStore = RulesStore(
            service: service,
            onToast: { [weak self] msg, isError in
                self?.showToast(msg, isError: isError)
            },
            onRefreshStatus: { [weak self] in
                await self?.refreshStatus(fast: true)
            }
        )

        self.serverFailoverController = ServerFailoverController(
            service: service,
            onToast: { [weak self] msg, isError in
                self?.showToast(msg, isError: isError)
            },
            onAdvanceEpoch: { [weak self] in
                guard let self else { return 0 }
                self.stateEpoch &+= 1
                self.statusTask?.cancel()
                self.exitIpTask?.cancel()
                return self.stateEpoch
            },
            onCurrentEpoch: { [weak self] in
                self?.stateEpoch ?? 0
            },
            onRefreshStatus: { [weak self] fast, expectedEpoch in
                await self?.refreshStatus(fast: fast, expectedEpoch: expectedEpoch)
            },
            onReloadRules: { [weak self] in
                await self?.loadRules()
            },
            onNeedEnvSnapshot: { [weak self] in
                guard let self else {
                    return ServerFailoverController.EnvSnapshot(
                        isProtectionActive: false,
                        isTogglingPower: false,
                        isTogglingPause: false,
                        isUpdatingApp: false,
                        isNetworkSatisfied: false,
                        wakeGraceUntil: nil,
                        statusActiveServerId: nil
                    )
                }
                return ServerFailoverController.EnvSnapshot(
                    isProtectionActive: self.isProtectionActive,
                    isTogglingPower: self.isTogglingPower,
                    isTogglingPause: self.isTogglingPause,
                    isUpdatingApp: self.isUpdatingApp,
                    isNetworkSatisfied: self.isNetworkSatisfied,
                    wakeGraceUntil: self.wakeGraceUntil,
                    statusActiveServerId: self.status.activeServerId
                )
            }
        )

        self.lanAllowController = LanAllowController(
            service: service,
            onToast: { [weak self] msg, isError in
                self?.showToast(msg, isError: isError)
            }
        )

        // Forward child ObservableObject changes so SwiftUI views observing VPNGuardViewModel re-render reliably
        diagnosticsController.objectWillChange
            .sink { [weak self] _ in self?.objectWillChange.send() }
            .store(in: &cancellables)
        pauseController.objectWillChange
            .sink { [weak self] _ in self?.objectWillChange.send() }
            .store(in: &cancellables)
        rulesStore.objectWillChange
            .sink { [weak self] _ in self?.objectWillChange.send() }
            .store(in: &cancellables)
        serverFailoverController.objectWillChange
            .sink { [weak self] _ in self?.objectWillChange.send() }
            .store(in: &cancellables)
        lanAllowController.objectWillChange
            .sink { [weak self] _ in self?.objectWillChange.send() }
            .store(in: &cancellables)

        GitHubReleaseUpdater.shared.setDevRepoActive(hasLocalUpdateScript)
        checkLaunchAtLoginStatus()
        pauseController.bootstrapFromLocalPauseIfNeeded()

        if startBackgroundTasks {
            if let localSecret = service.readLocalApiSecret() {
                TrafficMonitorService.shared.configure(url: "127.0.0.1:9090", secret: localSecret)
            }

            Task { [weak self] in
                guard let self else { return }
                await self.refreshStatus(fast: true)
                async let rulesTask: () = self.loadRules()
                async let serversTask: () = self.loadServers()
                async let lanTask: () = self.loadLanAllowStatus()
                async let healthTask: () = self.runTunnelHealthCheck(allowFailover: false)
                async let updateTask: () = GitHubReleaseUpdater.shared.checkIfDailyDue()
                _ = await (rulesTask, serversTask, lanTask, healthTask, updateTask)
                if self.isProtectionActive {
                    self.scheduleBackgroundExitIPResolution()
                }
            }
            startTimers()
            startNetworkMonitor()
            pauseController.startWorkspaceObservers()
        }
    }

    deinit {
        nativeProbeCancellable?.cancel()
        periodicSyncCancellable?.cancel()
        healthProbeCancellable?.cancel()
        networkChangeTask?.cancel()
        statusTask?.cancel()
        exitIpTask?.cancel()
        pathMonitor?.cancel()
    }

    // MARK: - Hybrid Status Polling (Visibility-Aware, Zero Background Spam)
    public func setControlCenterVisible(_ visible: Bool) {
        let wasVisible = isAnyUIVisible
        isControlCenterVisible = visible
        handleUIVisibilityTransition(wasVisible: wasVisible, isNowVisible: isAnyUIVisible)
    }

    public func setPopoverVisible(_ visible: Bool) {
        let wasVisible = isAnyUIVisible
        isPopoverVisible = visible
        handleUIVisibilityTransition(wasVisible: wasVisible, isNowVisible: isAnyUIVisible)
    }

    private func handleUIVisibilityTransition(wasVisible: Bool, isNowVisible: Bool) {
        guard !wasVisible && isNowVisible else { return }
        guard !isTogglingPower, !isTogglingPause else { return }
        if Date().timeIntervalSince(lastPeriodicSyncAt) >= 10.0 {
            scheduleStatusRefresh(fast: true)
        }
    }

    private func reconcileUtunPresence(_ utunUp: Bool) {
        if !utunUp && isProtectionActive && !isTogglingPower && !isTogglingPause {
            stateEpoch &+= 1
            exitIpTask?.cancel()
            protectionState = .tunnelRecovering
            serverFailoverController.resetHealthIndicators()
            scheduleStatusRefresh(fast: true)
        } else if utunUp && !isProtectionActive && !isTogglingPower && !isTogglingPause {
            scheduleStatusRefresh(fast: true)
        }
    }

    public func startTimers() {
        nativeProbeCancellable?.cancel()
        periodicSyncCancellable?.cancel()
        healthProbeCancellable?.cancel()

        // NWPathMonitor handles immediate utun99/interface transitions; keep only a low-rate fallback check
        nativeProbeCancellable = Timer.publish(every: 15.0, on: .main, in: .common)
            .autoconnect()
            .sink { [weak self] _ in
                guard let self else { return }
                guard self.isAnyUIVisible || self.isTunnelRecovering || self.isProtectionActive else { return }
                let utunUp = self.service.isUtunInterfaceUp(name: "utun99")
                self.reconcileUtunPresence(utunUp)
            }

        periodicSyncCancellable = Timer.publish(every: 45.0, on: .main, in: .common)
            .autoconnect()
            .sink { [weak self] now in
                guard let self, !self.isTogglingPower, !self.isTogglingPause else { return }
                let minInterval: TimeInterval = self.isAnyUIVisible ? 44.0 : 180.0
                guard now.timeIntervalSince(self.lastPeriodicSyncAt) >= minInterval else { return }
                if !self.isAnyUIVisible && !self.isKillSwitchArmed && !self.isPauseActive {
                    return
                }
                self.scheduleStatusRefresh(fast: true)
            }

        healthProbeCancellable = Timer.publish(every: 30.0, on: .main, in: .common)
            .autoconnect()
            .sink { [weak self] now in
                guard let self else { return }
                if !self.isAnyUIVisible {
                    // When all windows/popovers are closed, run HTTPS probe only if background auto-failover can act
                    guard self.autoFailoverEnabled && self.servers.count > 1 && self.isProtectionActive else {
                        return
                    }
                    guard now.timeIntervalSince(self.lastHealthPollAt) >= 90.0 else { return }
                }
                self.lastHealthPollAt = now
                Task { [weak self] in
                    await self?.runTunnelHealthCheck(allowFailover: true)
                }
            }
    }

    // MARK: - NWPathMonitor for UI Network-Switch & utun99 State Refresh
    private func startNetworkMonitor() {
        let monitor = NWPathMonitor()
        self.pathMonitor = monitor
        monitor.pathUpdateHandler = { [weak self] path in
            let utun99Present = path.availableInterfaces.contains { $0.name == "utun99" }
            let interfaces = path.availableInterfaces
                .filter { !$0.name.hasPrefix("utun") }
                .map { "\($0.name):\($0.type)" }
                .sorted()
                .joined(separator: ",")
            let gateways = path.gateways.map(\.debugDescription).sorted().joined(separator: ",")
            let signature = "\(path.status)|\(interfaces)|\(gateways)|utun99=\(utun99Present)"
            let satisfied = (path.status == .satisfied)

            Task { @MainActor [weak self] in
                guard let self else { return }
                self.isNetworkSatisfied = satisfied
                if self.lastPathSignature == nil {
                    self.lastPathSignature = signature
                    return
                }
                guard signature != self.lastPathSignature else { return }
                self.lastPathSignature = signature

                // React immediately to utun99 drop or recovery without polling getifaddrs every 2.5s
                self.reconcileUtunPresence(utun99Present || self.service.isUtunInterfaceUp(name: "utun99"))

                guard satisfied else { return }
                self.networkChangeTask?.cancel()
                self.networkChangeTask = Task { @MainActor [weak self] in
                    let graceDelay = max(0.0, self?.wakeGraceUntil?.timeIntervalSinceNow ?? 0.0)
                    let totalNs = UInt64(max(3.5, graceDelay) * 1_000_000_000.0)
                    try? await Task.sleep(nanoseconds: totalNs)
                    guard let self, !Task.isCancelled, self.isNetworkSatisfied else { return }
                    if self.isProtectionActive || self.service.isUtunInterfaceUp(name: "utun99") {
                        await self.refreshStatus(fast: false)
                        await self.runTunnelHealthCheck(allowFailover: false)
                    }
                }
            }
        }
        monitor.start(queue: DispatchQueue.global(qos: .utility))
    }

    private func scheduleStatusRefresh(fast: Bool) {
        statusTask?.cancel()
        statusTask = Task { @MainActor [weak self] in
            await self?.refreshStatus(fast: fast)
        }
    }

    private func scheduleBackgroundExitIPResolution() {
        exitIpTask?.cancel()
        let epoch = stateEpoch
        exitIpTask = Task { @MainActor [weak self] in
            guard let self else { return }
            await self.refreshStatus(fast: false, expectedEpoch: epoch)
        }
    }

    public func refreshStatus(fast: Bool = true, expectedEpoch: UInt64? = nil) async {
        let epoch = expectedEpoch ?? stateEpoch
        do {
            let newStatus = try await service.fetchStatus(fast: fast)
            guard epoch == stateEpoch, !Task.isCancelled else { return }

            if fast, newStatus.exitIp == nil, self.status.isProtectionOn == newStatus.isProtectionOn,
               newStatus.isProtectionOn, let prevIp = self.status.exitIp {
                self.status = SystemStatus(
                    isProtectionOn: newStatus.isProtectionOn,
                    pfActive: newStatus.pfActive,
                    utunActive: newStatus.utunActive,
                    coresAlive: newStatus.coresAlive,
                    pfEnabled: newStatus.pfEnabled,
                    pfRulesCount: newStatus.pfRulesCount,
                    pfBlockedPackets: newStatus.pfBlockedPackets,
                    xrayRunning: newStatus.xrayRunning,
                    singboxRunning: newStatus.singboxRunning,
                    utunInterface: newStatus.utunInterface,
                    conflictingTunnels: newStatus.conflictingTunnels,
                    foreignSystemProxies: newStatus.foreignSystemProxies,
                    conflictingDns: newStatus.conflictingDns,
                    dnsWarnings: newStatus.dnsWarnings,
                    exitIp: prevIp,
                    exitLocation: self.status.exitLocation,
                    relayIp: newStatus.relayIp,
                    activeServerId: newStatus.activeServerId,
                    activeServerName: newStatus.activeServerName,
                    clashApiUrl: newStatus.clashApiUrl,
                    clashApiSecret: newStatus.clashApiSecret,
                    pauseUntil: newStatus.pauseUntil,
                    netwatchActive: newStatus.netwatchActive,
                    captivePauseActive: newStatus.captivePauseActive
                )
            } else {
                self.status = newStatus
            }

            let activePauseEnd: Date?
            if newStatus.isProtectionOn {
                activePauseEnd = nil
            } else if let ts = newStatus.pauseUntil, ts > Date().timeIntervalSince1970 {
                activePauseEnd = Date(timeIntervalSince1970: ts)
            } else if newStatus.captivePauseActive != false, let localEnd = service.readLocalPauseUntil() {
                activePauseEnd = localEnd
            } else {
                activePauseEnd = nil
            }

            let isCaptivePaused = !newStatus.isProtectionOn
                && (activePauseEnd != nil || newStatus.captivePauseActive == true)

            if newStatus.isProtectionOn {
                if let resolvedIp = self.status.exitIp, !resolvedIp.isEmpty {
                    self.protectionState = .on(exitIP: .resolved(resolvedIp))
                } else if fast {
                    self.protectionState = .on(exitIP: .loading)
                } else {
                    self.protectionState = .on(exitIP: .failed)
                }
            } else if isCaptivePaused {
                self.protectionState = .off
            } else if newStatus.pfEnabled && newStatus.pfRulesCount > 0 {
                self.protectionState = .tunnelRecovering
            } else {
                self.protectionState = .off
            }

            self.statusError = nil
            self.lastPeriodicSyncAt = Date()
            pauseController.setPauseEndDate(activePauseEnd)
            TrafficMonitorService.shared.configure(url: newStatus.clashApiUrl, secret: newStatus.clashApiSecret)
        } catch {
            guard epoch == stateEpoch, !Task.isCancelled else { return }
            // Preserve previous protectionState on transient CLI/lock errors instead of falsely showing .off.
            self.statusError = error.localizedDescription
        }
    }

    // MARK: - Power Toggle (Two-Phase Activation + stateEpoch)
    public func toggleProtection(force: Bool = false) async {
        guard !isTogglingPower else { return }
        let previousState = protectionState
        let targetState = force ? true : !isKillSwitchArmed
        stateEpoch &+= 1
        let opEpoch = stateEpoch
        statusTask?.cancel()
        exitIpTask?.cancel()
        protectionState = targetState ? .turningOn : .turningOff

        do {
            if targetState {
                showToast("Включение защиты VPNGuard...", isError: false)
                try await service.turnOn(force: force)
                guard opEpoch == stateEpoch else { return }
                pauseController.setPauseEndDate(nil)
                await refreshStatus(fast: true, expectedEpoch: opEpoch)
                guard opEpoch == stateEpoch else { return }
                if isTogglingPower {
                    // Fallback if fetchStatus transiently failed right after a successful turnOn()
                    protectionState = service.isUtunInterfaceUp(name: "utun99")
                        ? .on(exitIP: .loading)
                        : .tunnelRecovering
                }
                if isProtectionActive {
                    showToast("Защита VPNGuard активирована", isError: false)
                    scheduleBackgroundExitIPResolution()
                } else if isTunnelRecovering {
                    showToast("PF Kill-Switch включён, туннель запускается…", isError: true)
                } else {
                    showToast("Не удалось подтвердить запуск туннеля", isError: true)
                }
            } else {
                showToast("Отключение защиты...", isError: false)
                try await service.turnOff()
                guard opEpoch == stateEpoch else { return }
                pauseController.setPauseEndDate(nil)
                await refreshStatus(fast: true, expectedEpoch: opEpoch)
                guard opEpoch == stateEpoch else { return }
                if isTogglingPower {
                    protectionState = .off
                }
                if !isKillSwitchArmed {
                    showToast("Защита отключена", isError: false)
                } else {
                    showToast("Не удалось подтвердить отключение защиты", isError: true)
                }
            }
        } catch {
            guard opEpoch == stateEpoch else { return }
            showToast(error.localizedDescription, isError: true)
            protectionState = previousState
            await refreshStatus(fast: true, expectedEpoch: opEpoch)
        }
    }

    // MARK: - Wi-Fi Captive Portal Pause (Delegated)
    public func pauseForWifi(seconds: Int = 300) async {
        await pauseController.pauseForWifi(seconds: seconds)
    }

    public func resumeFromPauseNow() async {
        await pauseController.resumeFromPauseNow()
    }

    // MARK: - Sandbox Browser Launcher (Non-root GID 888)
    public func refreshBrowserAvailability() {
        hasSupportedBrowser = (service.findSupportedChromiumBrowser() != nil)
    }

    public func launchProtectedBrowser() async {
        guard !isLaunchingBrowser else { return }
        refreshBrowserAvailability()
        guard hasSupportedBrowser else {
            showToast("Не найден Chromium-браузер (Chrome, Brave, Edge, Arc, Vivaldi или Chromium)", isError: true)
            return
        }
        isLaunchingBrowser = true
        defer { isLaunchingBrowser = false }

        do {
            showToast("Запуск защищённого браузера (GID 888)...", isError: false)
            try await service.launchProtectedBrowser()
        } catch {
            showToast(error.localizedDescription, isError: true)
        }
    }

    // MARK: - Self-Update (UserDefaults sourceRepoPath)
    public func setSourceRepoPath(_ path: String) {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        sourceRepoPath = trimmed
        UserDefaults.standard.set(trimmed, forKey: Self.sourceRepoPathKey)
        updateCheckResult = nil
        GitHubReleaseUpdater.shared.setDevRepoActive(hasLocalUpdateScript)
    }

    public var hasLocalUpdateScript: Bool {
        let scriptPath = (sourceRepoPath as NSString).appendingPathComponent("update.sh")
        return FileManager.default.fileExists(atPath: scriptPath)
    }

    public func checkForUpdates() async {
        guard !isCheckingUpdates && !isUpdatingApp else { return }
        guard hasLocalUpdateScript else {
            updateCheckResult = nil
            return
        }
        isCheckingUpdates = true
        defer { isCheckingUpdates = false }

        do {
            let check = try await service.checkForUpdates(repoPath: sourceRepoPath)
            updateCheckResult = check
        } catch {
            updateCheckResult = nil
            updateLogOutput = error.localizedDescription
        }
    }

    public func triggerAppUpdate(forceApp: Bool = false, forceBackend: Bool = false) async {
        guard !isUpdatingApp else { return }
        isUpdatingApp = true
        updateLogOutput = "Проверка и обновление из \(sourceRepoPath)..."

        do {
            let output = try await service.runUpdateScript(
                repoPath: sourceRepoPath,
                forceApp: forceApp,
                forceBackend: forceBackend
            )
            updateLogOutput = output
            if output.contains("VPNGUARD_RELAUNCH_SCHEDULED") {
                showToast("Обновление собрано. Перезапуск VPNGuard...", isError: false)
                try? await Task.sleep(nanoseconds: 400_000_000)
                NSApp.terminate(nil)
            } else if output.contains("VPNGUARD_UP_TO_DATE") {
                isUpdatingApp = false
                GitHubReleaseUpdater.shared.checkBundledBackendSync()
                await checkForUpdates()
                showToast("Актуальная версия уже установлена", isError: false)
            } else {
                isUpdatingApp = false
                GitHubReleaseUpdater.shared.checkBundledBackendSync()
                await checkForUpdates()
                await refreshStatus(fast: true)
                showToast("Обновление завершено", isError: false)
            }
        } catch {
            updateLogOutput = error.localizedDescription
            showToast("Ошибка обновления: \(error.localizedDescription)", isError: true)
            isUpdatingApp = false
        }
    }

    // MARK: - GID 888 LAN Allowlist (Delegated)
    public func loadLanAllowStatus() async {
        await lanAllowController.loadStatus()
    }

    public func setLanAllowEnabled(_ enabled: Bool) async {
        await lanAllowController.setEnabled(enabled)
    }

    @discardableResult
    public func addLanAllowHost(ip: String, label: String) async -> Bool {
        await lanAllowController.addHost(ip: ip, label: label)
    }

    public func removeLanAllowHost(ip: String) async {
        await lanAllowController.removeHost(ip: ip)
    }

    public func addDefaultGatewayToLanAllow() async {
        await lanAllowController.addDefaultGateway()
    }

    public func discoverLanDevices() async {
        await lanAllowController.discoverDevices()
    }

    public func clearDiscoveredLanDevices() {
        lanAllowController.clearDiscoveredDevices()
    }

    // MARK: - Rules Management (Delegated)
    public func loadRules() async {
        await rulesStore.loadRules()
    }

    public func applyChanges() async {
        await rulesStore.applyChanges()
    }

    public func discardChanges() {
        rulesStore.discardChanges()
    }

    public func addApp(name: String, bundlePath: String, action: RuleAction = .proxy) {
        rulesStore.addApp(name: name, bundlePath: bundlePath, action: action)
    }

    public func removeApp(at indexSet: IndexSet) {
        rulesStore.removeApp(at: indexSet)
    }

    public func removeApp(id: String) {
        rulesStore.removeApp(id: id)
    }

    public func addDomain(input: String, action: RuleAction = .proxy) {
        rulesStore.addDomain(input: input, action: action)
    }

    public func removeDomain(id: String) {
        rulesStore.removeDomain(id: id)
    }

    public func removeDomain(at indexSet: IndexSet) {
        rulesStore.removeDomain(at: indexSet)
    }

    public func sanitizeDomain(_ input: String) -> String {
        rulesStore.sanitizeDomain(input)
    }

    nonisolated public static func canonicalProcessTarget(from processPath: String) -> (name: String, path: String) {
        RulesStore.canonicalProcessTarget(from: processPath)
    }

    nonisolated public static func isValidDomainHost(_ host: String) -> Bool {
        RulesStore.isValidDomainHost(host)
    }

    nonisolated public static func rootDomain(from host: String) -> String? {
        RulesStore.rootDomain(from: host)
    }

    public func upsertDomainRule(domain input: String, action: RuleAction, applyImmediately: Bool = true) async {
        await rulesStore.upsertDomainRule(domain: input, action: action, applyImmediately: applyImmediately)
    }

    public func upsertAppRule(processPath: String, action: RuleAction, applyImmediately: Bool = true) async {
        await rulesStore.upsertAppRule(processPath: processPath, action: action, applyImmediately: applyImmediately)
    }

    // MARK: - Server Profiles & Failover (Delegated)
    public func updateServerConfig(jsonText: String) async -> Bool {
        await serverFailoverController.updateServerConfig(jsonText: jsonText)
    }

    public func loadServers() async {
        await serverFailoverController.loadServers()
    }

    public func importVless(uri: String, activateImmediately: Bool) async -> Bool {
        await serverFailoverController.importVless(uri: uri, activateImmediately: activateImmediately)
    }

    public func activateServer(id: String) async -> Bool {
        await serverFailoverController.activateServer(id: id)
    }

    public func deleteServer(id: String) async -> Bool {
        await serverFailoverController.deleteServer(id: id)
    }

    public func pingAllServers(silent: Bool = false) async {
        await serverFailoverController.pingAllServers(silent: silent)
    }

    public func sortServersByPing() {
        serverFailoverController.sortServersByPing()
    }

    public func runTunnelHealthCheck(allowFailover: Bool) async {
        await serverFailoverController.runTunnelHealthCheck(allowFailover: allowFailover)
    }

    // MARK: - Audit & Diagnostics (Delegated)
    public func runSecurityAudit() async {
        await diagnosticsController.runSecurityAudit()
    }

    public func loadDiagnosticsLogs(silent: Bool = false) async {
        await diagnosticsController.loadDiagnosticsLogs(silent: silent)
    }

    public func copyDiagnosticsMarkdownReport() {
        diagnosticsController.copyDiagnosticsMarkdownReport()
    }

    // MARK: - Launch At Login (Single LaunchAgent mechanism for ad-hoc builds)
    public func checkLaunchAtLoginStatus() {
        self.launchAtLogin = LaunchAtLoginManager.shared.isEnabled()
    }

    public func setLaunchAtLogin(_ enabled: Bool) {
        do {
            self.launchAtLogin = try LaunchAtLoginManager.shared.updateEnabled(enabled)
            showToast(
                enabled ? "Автозапуск при входе включен" : "Автозапуск при входе выключен",
                isError: false
            )
        } catch {
            self.launchAtLogin = LaunchAtLoginManager.shared.isEnabled()
            showToast("Не удалось обновить LaunchAgent: \(error.localizedDescription)", isError: true)
        }
    }

    // MARK: - Toast Helpers
    public func dismissToast() {
        self.toastMessage = nil
        self.toastIsError = false
    }

    public func showToast(_ message: String, isError: Bool = false) {
        self.toastMessage = message
        self.toastIsError = isError

        DispatchQueue.main.asyncAfter(deadline: .now() + 4.0) { [weak self] in
            if self?.toastMessage == message {
                self?.toastMessage = nil
            }
        }
    }
}
