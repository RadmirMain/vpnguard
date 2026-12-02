import Foundation
import SystemConfiguration
import IOKit
import IOKit.pwr_mgt

private final class NetWatchDaemon {
    static let shared = NetWatchDaemon()

    private let desiredStatePath = "/var/db/vpnguard/desired_state"
    private let pauseTokenPath = "/var/run/vpnguard/pause_token"
    private let pauseUntilPath = "/var/run/vpnguard/pause_until"
    private let vpnguardCLIPath = "/usr/local/bin/vpnguard"
    private let launchctlPath = "/bin/launchctl"
    private let logPath = "/var/log/vpnguard-netwatch.log"
    private let logMaxBytes: UInt64 = 4 * 1024 * 1024
    private let managedDaemons = ["com.vpnguard.xray", "com.vpnguard.singbox"]

    private let syncQueue = DispatchQueue(label: "com.vpnguard.netwatch.sync", qos: .utility)
    private var debounceWorkItem: DispatchWorkItem?
    // Accessed ONLY on syncQueue (no locks needed, no data race).
    private var lastSyncCompletedAt: Date?

    private var dynamicStore: SCDynamicStore?
    private var rootPowerPort: io_connect_t = 0
    private var powerNotifyPort: IONotificationPortRef?
    private var powerNotifier: io_object_t = 0

    func start() {
        setupDynamicStore()
        setupPowerNotifications()
        log("vpnguard-netwatch started (SCDynamicStore + IORegisterForSystemPower)")
        CFRunLoopRun()
    }

    private func log(_ message: String) {
        rotateLogIfNeeded()
        let ts = ISO8601DateFormatter().string(from: Date())
        print("[\(ts)] \(message)")
        fflush(stdout)
    }

    /// launchd owns the stdout/stderr descriptor, so rotate by copy + truncate (keeps one `.1` backup).
    private func rotateLogIfNeeded() {
        let fm = FileManager.default
        guard let attrs = try? fm.attributesOfItem(atPath: logPath),
              let size = (attrs[.size] as? NSNumber)?.uint64Value,
              size > logMaxBytes else { return }
        let backup = logPath + ".1"
        try? fm.removeItem(atPath: backup)
        if (try? fm.copyItem(atPath: logPath, toPath: backup)) != nil {
            chmod(backup, 0o644)
            truncate(logPath, 0)
        }
    }

    private static let secretPatterns: [NSRegularExpression] = {
        let patterns = [
            "(?i)(vless|trojan|ss|vmess)://\\S+",
            "(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            "(?i)bearer\\s+\\S+",
            "(?i)\"?(password|psk|privateKey|token|auth|secret)\"?\\s*[:=]\\s*\"?[^\\s\",}]+"
        ]
        return patterns.compactMap { try? NSRegularExpression(pattern: $0) }
    }()

    private func sanitized(_ text: String) -> String {
        var out = String(text.prefix(600))
        for re in Self.secretPatterns {
            out = re.stringByReplacingMatches(in: out, range: NSRange(out.startIndex..., in: out), withTemplate: "[REDACTED]")
        }
        return out.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    // MARK: - SCDynamicStore (Network Roaming / DNS / IPv4 Changes)
    private func setupDynamicStore() {
        var context = SCDynamicStoreContext(
            version: 0,
            info: UnsafeMutableRawPointer(Unmanaged.passUnretained(self).toOpaque()),
            retain: nil,
            release: nil,
            copyDescription: nil
        )

        let callback: SCDynamicStoreCallBack = { _, changedKeys, info in
            guard let info else { return }
            let daemon = Unmanaged<NetWatchDaemon>.fromOpaque(info).takeUnretainedValue()
            let keys = (changedKeys as NSArray?) as? [String] ?? []
            daemon.handleDynamicStoreChange(keys: keys)
        }

        guard let store = SCDynamicStoreCreate(nil, "com.vpnguard.netwatch" as CFString, callback, &context) else {
            log("Error: failed to create SCDynamicStore")
            return
        }

        let watchedKeys = [
            "State:/Network/Global/IPv4",
            "State:/Network/Global/DNS"
        ] as CFArray

        if !SCDynamicStoreSetNotificationKeys(store, watchedKeys, nil) {
            log("Error: failed to set SCDynamicStore notification keys")
            return
        }

        guard let runLoopSource = SCDynamicStoreCreateRunLoopSource(nil, store, 0) else {
            log("Error: failed to create SCDynamicStore run loop source")
            return
        }

        CFRunLoopAddSource(CFRunLoopGetMain(), runLoopSource, .commonModes)
        self.dynamicStore = store
    }

    private func handleDynamicStoreChange(keys: [String]) {
        let dnsOnly = !keys.isEmpty && keys.allSatisfy { $0 == "State:/Network/Global/DNS" }
        // lastSyncCompletedAt is confined to syncQueue: read the cooldown there, never on the run loop.
        syncQueue.async { [weak self] in
            guard let self else { return }
            if dnsOnly, let lastSync = self.lastSyncCompletedAt, Date().timeIntervalSince(lastSync) < 5.0 {
                // Cooldown: ignore DNS change notifications caused by our own dns-sync
                return
            }
            self.scheduleSyncOnQueue(delay: 2.5, reason: "network-change(\(keys.joined(separator: ",")))", isWake: false)
        }
    }

    // MARK: - IOKit System Power (Sleep / Wake)
    private func setupPowerNotifications() {
        let callback: IOServiceInterestCallback = { refcon, _, messageType, messageArgument in
            guard let refcon else { return }
            let daemon = Unmanaged<NetWatchDaemon>.fromOpaque(refcon).takeUnretainedValue()
            daemon.handlePowerMessage(messageType: messageType, messageArgument: messageArgument)
        }

        var notifyPort: IONotificationPortRef?
        let refcon = UnsafeMutableRawPointer(Unmanaged.passUnretained(self).toOpaque())
        rootPowerPort = IORegisterForSystemPower(refcon, &notifyPort, callback, &powerNotifier)
        guard rootPowerPort != 0, let notifyPort else {
            log("Error: IORegisterForSystemPower failed")
            return
        }

        self.powerNotifyPort = notifyPort
        CFRunLoopAddSource(CFRunLoopGetMain(), IONotificationPortGetRunLoopSource(notifyPort).takeUnretainedValue(), .commonModes)
    }

    private func handlePowerMessage(messageType: natural_t, messageArgument: UnsafeMutableRawPointer?) {
        // IOKit power messages (IOMessage.h)
        let kIOMsgCanSystemSleep: natural_t = 0xe0000270
        let kIOMsgSystemWillSleep: natural_t = 0xe0000280
        let kIOMsgSystemHasPoweredOn: natural_t = 0xe0000300

        switch messageType {
        case kIOMsgCanSystemSleep, kIOMsgSystemWillSleep:
            if rootPowerPort != 0, let arg = messageArgument {
                IOAllowPowerChange(rootPowerPort, Int(bitPattern: arg))
            }
        case kIOMsgSystemHasPoweredOn:
            scheduleSync(delay: 2.5, reason: "wake", isWake: true)
        default:
            break
        }
    }

    // MARK: - Guarded Sync Execution
    private func scheduleSync(delay: TimeInterval, reason: String, isWake: Bool) {
        syncQueue.async { [weak self] in
            self?.scheduleSyncOnQueue(delay: delay, reason: reason, isWake: isWake)
        }
    }

    /// Must be called on syncQueue.
    private func scheduleSyncOnQueue(delay: TimeInterval, reason: String, isWake: Bool) {
        debounceWorkItem?.cancel()
        let work = DispatchWorkItem { [weak self] in
            if isWake { self?.recoverAfterWake() }
            self?.performSyncIfEligible(reason: reason)
        }
        debounceWorkItem = work
        syncQueue.asyncAfter(deadline: .now() + delay, execute: work)
    }

    private func hasPauseState() -> Bool {
        let fm = FileManager.default
        return fm.fileExists(atPath: pauseTokenPath) || fm.fileExists(atPath: pauseUntilPath)
    }

    private func isDaemonRunning(_ label: String) -> Bool {
        let result = runProcess(launchctlPath, ["print", "system/\(label)"], timeout: 5, logFailures: false)
        guard result.status == 0 else { return false }
        return result.output.contains("state = running") || result.output.range(of: "pid = [0-9]+", options: .regularExpression) != nil
    }

    /// Runs on syncQueue after a wake event: re-arm expired captive pause or revive crashed daemons.
    private func recoverAfterWake() {
        guard FileManager.default.isExecutableFile(atPath: vpnguardCLIPath) else { return }
        if hasPauseState() {
            log("Wake: pause state present, running resume-if-expired")
            _ = runCLI(["resume-if-expired"], timeout: 30)
            return
        }
        guard isDesiredStateOn() else { return }
        for label in managedDaemons where !isDaemonRunning(label) {
            log("Wake: \(label) is not running, restarting")
            _ = runProcess(launchctlPath, ["kickstart", "system/\(label)"], timeout: 10, logFailures: true)
        }
    }

    private func isDesiredStateOn() -> Bool {
        guard let raw = try? String(contentsOfFile: desiredStatePath, encoding: .utf8) else {
            return false
        }
        return raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "on"
    }

    private func isCaptivePauseActive() -> Bool {
        let fm = FileManager.default
        if fm.fileExists(atPath: pauseTokenPath) {
            return true
        }
        if let raw = try? String(contentsOfFile: pauseUntilPath, encoding: .utf8),
           let ts = TimeInterval(raw.trimmingCharacters(in: .whitespacesAndNewlines)),
           ts > Date().timeIntervalSince1970 {
            return true
        }
        return false
    }

    private func performSyncIfEligible(reason: String) {
        guard isDesiredStateOn() else { return }
        guard !isCaptivePauseActive() else {
            log("Skipping sync (\(reason)): Captive Portal pause is active")
            return
        }
        guard FileManager.default.isExecutableFile(atPath: vpnguardCLIPath) else { return }

        log("Running headless sync (\(reason))...")
        _ = runCLI(["dns-sync"], timeout: 15)
        _ = runCLI(["server", "sync-pf"], timeout: 15)
        lastSyncCompletedAt = Date()
    }

    private func runCLI(_ args: [String], timeout: TimeInterval) -> Int32 {
        return runProcess(vpnguardCLIPath, args, timeout: timeout, logFailures: true).status
    }

    /// Runs a command with a bounded timeout (SIGTERM, 1s grace, then SIGKILL) and logs failures.
    private func runProcess(_ path: String, _ args: [String], timeout: TimeInterval, logFailures: Bool) -> (status: Int32, output: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        let lock = NSLock()
        var outData = Data()
        var errData = Data()
        outPipe.fileHandleForReading.readabilityHandler = { h in
            let d = h.availableData
            lock.lock(); if outData.count < 65536 { outData.append(d) }; lock.unlock()
        }
        errPipe.fileHandleForReading.readabilityHandler = { h in
            let d = h.availableData
            lock.lock(); if errData.count < 65536 { errData.append(d) }; lock.unlock()
        }

        let sem = DispatchSemaphore(value: 0)
        proc.terminationHandler = { _ in sem.signal() }

        let label = args.joined(separator: " ")
        do {
            try proc.run()
        } catch {
            log("Failed to launch \(label): \(error.localizedDescription)")
            outPipe.fileHandleForReading.readabilityHandler = nil
            errPipe.fileHandleForReading.readabilityHandler = nil
            return (-1, "")
        }

        var timedOut = false
        if sem.wait(timeout: .now() + timeout) == .timedOut {
            timedOut = true
            proc.terminate() // SIGTERM
            if sem.wait(timeout: .now() + 1.0) == .timedOut {
                kill(proc.processIdentifier, SIGKILL)
                _ = sem.wait(timeout: .now() + 1.0)
            }
        }
        outPipe.fileHandleForReading.readabilityHandler = nil
        errPipe.fileHandleForReading.readabilityHandler = nil

        lock.lock()
        let output = String(decoding: outData, as: UTF8.self)
        let stderrText = String(decoding: errData, as: UTF8.self)
        lock.unlock()

        if timedOut {
            log("Timed out running \(label) after \(Int(timeout))s")
            return (-1, output)
        }
        let status = proc.terminationStatus
        if status != 0 && logFailures {
            let detail = sanitized(stderrText)
            log("Command failed: \(label) exit=\(status)\(detail.isEmpty ? "" : " stderr=\(detail)")")
        }
        return (status, output)
    }
}

NetWatchDaemon.shared.start()
