import Foundation

public final class LocalRepoUpdater: @unchecked Sendable {
    public static let shared = LocalRepoUpdater()

    private let jsonDecoder = JSONDecoder()

    private init() {}

    public func checkForUpdates(repoPath: String) async throws -> UpdateCheckResult {
        let scriptPath = (repoPath as NSString).appendingPathComponent("update.sh")
        guard FileManager.default.isExecutableFile(atPath: scriptPath) else {
            throw VPNGuardError.commandFailed("Скрипт обновления не найден по пути: \(scriptPath)")
        }

        let output = try await runUserScript(executable: "/bin/bash", arguments: [scriptPath, "--check"])
        guard let data = output.data(using: .utf8) else {
            throw VPNGuardError.decodingError("Пустой ответ от update.sh --check")
        }
        do {
            return try jsonDecoder.decode(UpdateCheckResult.self, from: data)
        } catch {
            throw VPNGuardError.decodingError("Ошибка разбора статуса обновления: \(error.localizedDescription)")
        }
    }

    public func runUpdateScript(repoPath: String, forceApp: Bool = false, forceBackend: Bool = false) async throws -> String {
        let scriptPath = (repoPath as NSString).appendingPathComponent("update.sh")
        guard FileManager.default.isExecutableFile(atPath: scriptPath) else {
            throw VPNGuardError.commandFailed("Скрипт обновления не найден по пути: \(scriptPath)")
        }

        let currentPid = ProcessInfo.processInfo.processIdentifier
        var args = [scriptPath, "--from-app-pid", "\(currentPid)"]
        if forceApp {
            args.append("--force-app")
        }
        if forceBackend {
            args.append("--force-backend")
        }
        return try await runUserScript(executable: "/bin/bash", arguments: args)
    }

    private func runUserScript(executable: String, arguments: [String]) async throws -> String {
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: executable)
                process.arguments = arguments
                var env = ProcessInfo.processInfo.environment
                env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
                process.environment = env

                let outPipe = Pipe()
                let errPipe = Pipe()
                process.standardOutput = outPipe
                process.standardError = errPipe

                do {
                    try process.run()
                } catch {
                    continuation.resume(throwing: VPNGuardError.commandFailed(error.localizedDescription))
                    return
                }

                let lock = NSLock()
                var outData = Data()
                var errData = Data()
                let ioGroup = DispatchGroup()

                ioGroup.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    let d = outPipe.fileHandleForReading.readDataToEndOfFile()
                    lock.lock()
                    outData = d
                    lock.unlock()
                    ioGroup.leave()
                }

                ioGroup.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    let d = errPipe.fileHandleForReading.readDataToEndOfFile()
                    lock.lock()
                    errData = d
                    lock.unlock()
                    ioGroup.leave()
                }

                process.waitUntilExit()
                ioGroup.wait()

                let outStr = String(data: outData, encoding: .utf8) ?? ""
                let errStr = String(data: errData, encoding: .utf8) ?? ""
                let combined = [outStr, errStr].filter { !$0.isEmpty }.joined(separator: "\n")

                if process.terminationStatus == 0 {
                    continuation.resume(returning: outStr.isEmpty ? combined : outStr)
                } else {
                    continuation.resume(throwing: VPNGuardError.commandFailed(combined.isEmpty ? "Ошибка выполнения скрипта (код \(process.terminationStatus))" : combined))
                }
            }
        }
    }
}
