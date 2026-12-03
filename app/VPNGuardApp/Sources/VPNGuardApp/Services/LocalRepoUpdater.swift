import Foundation
import Darwin

private final class ScriptPipeState: @unchecked Sendable {
    private let lock = NSLock()
    private let outHandle: FileHandle
    private let errHandle: FileHandle
    private let outFd: Int32
    private let errFd: Int32
    private var outData = Data()
    private var errData = Data()
    private var outClosed = false
    private var errClosed = false
    private var finished = false

    init(outPipe: Pipe, errPipe: Pipe) {
        self.outHandle = outPipe.fileHandleForReading
        self.errHandle = errPipe.fileHandleForReading
        self.outFd = outHandle.fileDescriptor
        self.errFd = errHandle.fileDescriptor
        for fd in [outFd, errFd] {
            let fl = fcntl(fd, F_GETFL)
            if fl >= 0 {
                _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK)
            }
        }
    }

    func startReading() {
        outHandle.readabilityHandler = { [weak self] fh in
            guard let self else {
                fh.readabilityHandler = nil
                return
            }
            if self.drainOut() {
                fh.readabilityHandler = nil
            }
        }
        errHandle.readabilityHandler = { [weak self] fh in
            guard let self else {
                fh.readabilityHandler = nil
                return
            }
            if self.drainErr() {
                fh.readabilityHandler = nil
            }
        }
    }

    private func drainOut() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return Self.drain(fd: outFd, into: &outData, closed: &outClosed, handle: outHandle)
    }

    private func drainErr() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return Self.drain(fd: errFd, into: &errData, closed: &errClosed, handle: errHandle)
    }

    private static func drain(fd: Int32, into buf: inout Data, closed: inout Bool, handle: FileHandle) -> Bool {
        if closed { return true }
        var scratch = [UInt8](repeating: 0, count: 65_536)
        while true {
            let count = scratch.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return 0 }
                return Darwin.read(fd, base, raw.count)
            }
            if count > 0 {
                buf.append(scratch, count: count)
            } else if count == 0 {
                closed = true
                try? handle.close()
                return true
            } else {
                let err = errno
                if err == EINTR { continue }
                if err == EAGAIN || err == EWOULDBLOCK { return false }
                closed = true
                try? handle.close()
                return true
            }
        }
    }

    /// Atomically claims completion once, drains/closes pipes, and returns `(claimed, stdout, stderr)`.
    func claimCompletionAndClose() -> (claimed: Bool, out: Data, err: Data) {
        outHandle.readabilityHandler = nil
        errHandle.readabilityHandler = nil
        lock.lock()
        defer { lock.unlock() }
        if finished {
            return (false, Data(), Data())
        }
        finished = true
        _ = Self.drain(fd: outFd, into: &outData, closed: &outClosed, handle: outHandle)
        _ = Self.drain(fd: errFd, into: &errData, closed: &errClosed, handle: errHandle)
        if !outClosed {
            outClosed = true
            try? outHandle.close()
        }
        if !errClosed {
            errClosed = true
            try? errHandle.close()
        }
        return (true, outData, errData)
    }
}

public final class LocalRepoUpdater: @unchecked Sendable {
    public static let shared = LocalRepoUpdater()

    public static let defaultCheckTimeout: TimeInterval = 30.0
    public static let defaultUpdateTimeout: TimeInterval = 300.0

    private let jsonDecoder = JSONDecoder()

    private init() {}

    public func checkForUpdates(
        repoPath: String,
        timeout: TimeInterval = LocalRepoUpdater.defaultCheckTimeout
    ) async throws -> UpdateCheckResult {
        let scriptPath = (repoPath as NSString).appendingPathComponent("update.sh")
        try ensureScriptAccessible(scriptPath)

        let output = try await runUserScript(
            executable: "/bin/bash",
            arguments: [scriptPath, "--check"],
            timeout: timeout
        )
        guard let data = output.data(using: .utf8) else {
            throw VPNGuardError.decodingError("Пустой ответ от update.sh --check")
        }
        do {
            return try jsonDecoder.decode(UpdateCheckResult.self, from: data)
        } catch {
            throw VPNGuardError.decodingError("Ошибка разбора статуса обновления: \(error.localizedDescription)")
        }
    }

    public func runUpdateScript(
        repoPath: String,
        forceApp: Bool = false,
        forceBackend: Bool = false,
        timeout: TimeInterval = LocalRepoUpdater.defaultUpdateTimeout
    ) async throws -> String {
        let scriptPath = (repoPath as NSString).appendingPathComponent("update.sh")
        try ensureScriptAccessible(scriptPath)

        let currentPid = ProcessInfo.processInfo.processIdentifier
        var args = [scriptPath, "--from-app-pid", "\(currentPid)"]
        if forceApp {
            args.append("--force-app")
        }
        if forceBackend {
            args.append("--force-backend")
        }
        return try await runUserScript(executable: "/bin/bash", arguments: args, timeout: timeout)
    }

    internal func runUserScript(
        executable: String,
        arguments: [String],
        timeout: TimeInterval
    ) async throws -> String {
        return try await withCheckedThrowingContinuation { continuation in
            let process = Process()
            process.executableURL = URL(fileURLWithPath: executable)
            process.arguments = arguments
            var env = ProcessInfo.processInfo.environment
            env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
            process.environment = env
            process.standardInput = FileHandle.nullDevice

            let outPipe = Pipe()
            let errPipe = Pipe()
            process.standardOutput = outPipe
            process.standardError = errPipe

            let pipeState = ScriptPipeState(outPipe: outPipe, errPipe: errPipe)
            pipeState.startReading()

            let timeoutWork = DispatchWorkItem {
                let outcome = pipeState.claimCompletionAndClose()
                guard outcome.claimed else { return }

                process.terminationHandler = nil
                if process.isRunning {
                    let pid = process.processIdentifier
                    process.terminate()
                    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 0.5) {
                        if kill(pid, 0) == 0 {
                            _ = kill(pid, SIGKILL)
                        }
                    }
                }

                let timeoutText = timeout >= 1.0 ? "\(Int(timeout)) сек" : String(format: "%.2f сек", timeout)
                continuation.resume(
                    throwing: VPNGuardError.commandFailed(
                        "Превышено время ожидания выполнения update.sh (\(timeoutText)). Процесс остановлен."
                    )
                )
            }

            process.terminationHandler = { proc in
                timeoutWork.cancel()
                let outcome = pipeState.claimCompletionAndClose()
                guard outcome.claimed else { return }

                let outStr = String(decoding: outcome.out, as: UTF8.self)
                let errStr = String(decoding: outcome.err, as: UTF8.self)
                let combined = [outStr, errStr].filter { !$0.isEmpty }.joined(separator: "\n")

                if proc.terminationStatus == 0 {
                    continuation.resume(returning: outStr.isEmpty ? combined : outStr)
                } else if combined.localizedCaseInsensitiveContains("Operation not permitted") {
                    let scriptPath = arguments.first ?? ""
                    continuation.resume(throwing: VPNGuardError.commandFailed(Self.tccPermissionMessage(for: scriptPath)))
                } else {
                    continuation.resume(
                        throwing: VPNGuardError.commandFailed(
                            combined.isEmpty ? "Ошибка выполнения скрипта (код \(proc.terminationStatus))" : combined
                        )
                    )
                }
            }

            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + max(0.05, timeout), execute: timeoutWork)

            do {
                try process.run()
            } catch {
                timeoutWork.cancel()
                process.terminationHandler = nil
                let outcome = pipeState.claimCompletionAndClose()
                try? outPipe.fileHandleForWriting.close()
                try? errPipe.fileHandleForWriting.close()
                if outcome.claimed {
                    continuation.resume(throwing: VPNGuardError.commandFailed(error.localizedDescription))
                }
            }
        }
    }

    private func ensureScriptAccessible(_ scriptPath: String) throws {
        guard FileManager.default.fileExists(atPath: scriptPath) else {
            throw VPNGuardError.commandFailed("Скрипт обновления не найден по пути: \(scriptPath)")
        }
        // Trigger native macOS TCC prompt directly from VPNGuardApp before spawning /bin/bash
        do {
            let handle = try FileHandle(forReadingFrom: URL(fileURLWithPath: scriptPath))
            _ = try? handle.read(upToCount: 1)
            try? handle.close()
        } catch let nsErr as NSError {
            if nsErr.domain == NSPOSIXErrorDomain && nsErr.code == Int(EPERM) ||
               nsErr.domain == NSCocoaErrorDomain && nsErr.code == NSFileReadNoPermissionError {
                throw VPNGuardError.commandFailed(Self.tccPermissionMessage(for: scriptPath))
            }
            throw VPNGuardError.commandFailed("Не удалось прочитать \(scriptPath): \(nsErr.localizedDescription)")
        }
        guard FileManager.default.isExecutableFile(atPath: scriptPath) else {
            throw VPNGuardError.commandFailed("Скрипт обновления не является исполняемым: \(scriptPath)")
        }
    }

    private static func tccPermissionMessage(for scriptPath: String) -> String {
        return """
        Нет доступа macOS (TCC) к \(scriptPath) (Operation not permitted).
        Причина: репозиторий находится в защищённой папке (Desktop), а при пересборке приложения с ad-hoc подписью macOS сбрасывает разрешение TCC.
        Решение:
        1) Выдайте доступ в «Системные настройки → Конфиденциальность и безопасность → Файлы и папки → VPNGuard» (или выполните: tccutil reset SystemPolicyDesktopFolder com.vpnguard.app),
        2) либо перенесите репозиторий в ~/Developer/vpnguard (не требует TCC), или запустите ./update.sh --no-pull из терминала.
        """
    }
}
