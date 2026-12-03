import Foundation
import AppKit

@MainActor
public final class DiagnosticsController: ObservableObject {
    @Published public var auditReport: AuditReport? = nil
    @Published public var isRunningAudit: Bool = false
    @Published public var diagnosticsSnapshot: DiagnosticsLogsSnapshot? = nil
    @Published public var isLoadingDiagnostics: Bool = false

    public struct StateSnapshot {
        public let isProtectionActive: Bool
        public let status: SystemStatus
        public let activeServerName: String?
    }

    private let service: VPNGuardService
    private let onToast: (String, Bool) -> Void
    private let onNeedStateSnapshot: () -> StateSnapshot

    public init(
        service: VPNGuardService = .shared,
        onToast: @escaping (String, Bool) -> Void,
        onNeedStateSnapshot: @escaping () -> StateSnapshot
    ) {
        self.service = service
        self.onToast = onToast
        self.onNeedStateSnapshot = onNeedStateSnapshot
    }

    public func runSecurityAudit() async {
        guard !isRunningAudit else { return }
        isRunningAudit = true
        auditReport = nil

        do {
            let report = try await service.runAudit()
            self.auditReport = report
            if report.passed {
                onToast("Все проверки пройдены: Утечек нет!", false)
            } else if report.failedCount > 0 {
                onToast("Обнаружены критические ошибки/утечки (\(report.failedCount))", true)
            } else {
                onToast("Аудит: \(report.passedCount) PASS, \(report.degradedCount) DEGRADED, \(report.unknownCount) UNKNOWN", false)
            }
        } catch {
            onToast("Ошибка запуска аудита: \(error.localizedDescription)", true)
        }
        isRunningAudit = false
    }

    public func loadDiagnosticsLogs(silent: Bool = false) async {
        guard !isLoadingDiagnostics else { return }
        isLoadingDiagnostics = true
        defer { isLoadingDiagnostics = false }

        do {
            diagnosticsSnapshot = try await service.fetchDiagnosticLogs()
        } catch {
            if !silent {
                onToast("Ошибка чтения логов: \(error.localizedDescription)", true)
            }
        }
    }

    public func buildMarkdownReport() -> String {
        let snapState = onNeedStateSnapshot()
        let status = snapState.status
        var lines: [String] = []
        lines.append("# VPNGuard Diagnostic Report")
        lines.append("")
        lines.append("- **Generated:** \(diagnosticsSnapshot?.generatedAt ?? ISO8601DateFormatter().string(from: Date()))")
        lines.append("- **Protection Active:** \(snapState.isProtectionActive)")
        lines.append("- **PF Enabled:** \(status.pfEnabled) (Rules: \(status.pfRulesCount), Blocked packets: \(status.pfBlockedPackets))")
        lines.append("- **Xray:** running=\(status.xrayRunning.running), pid=\(status.xrayRunning.pid.map(String.init) ?? "none")")
        lines.append("- **sing-box:** running=\(status.singboxRunning.running), pid=\(status.singboxRunning.pid.map(String.init) ?? "none"), utun=\(status.utunInterface ?? "none")")
        lines.append("- **Active Server:** \(snapState.activeServerName ?? status.activeServerName ?? "none")")
        lines.append("")

        if let report = auditReport {
            lines.append("## \(report.total)-Point Leak Audit (\(report.passedCount)/\(report.total))")
            for item in report.tests {
                lines.append("- [\(item.passed ? "x" : " ")] **\(item.name)** — \(item.details)")
            }
            lines.append("")
        }

        if let snap = diagnosticsSnapshot {
            lines.append("## PF Rules")
            lines.append("```")
            lines.append(snap.system.pfRules)
            lines.append("```")
            lines.append("")
            lines.append("## utun99")
            lines.append("```")
            lines.append(snap.system.utun)
            lines.append("```")
            lines.append("")
            lines.append("## DNS (scutil --dns)")
            lines.append("```")
            lines.append(snap.system.dns)
            lines.append("```")
            lines.append("")
            lines.append("## sing-box Log (tail 150)")
            lines.append("```")
            lines.append(snap.logs.singbox)
            lines.append("```")
            lines.append("")
            lines.append("## Xray Log (tail 150)")
            lines.append("```")
            lines.append(snap.logs.xray)
            lines.append("```")
            lines.append("")
            lines.append("## PF / Boot Log (tail 150)")
            lines.append("```")
            lines.append(snap.logs.pf)
            lines.append("```")
            if let netwatchLog = snap.logs.netwatch, !netwatchLog.isEmpty {
                lines.append("")
                lines.append("## NetWatch Log (tail 150)")
                lines.append("```")
                lines.append(netwatchLog)
                lines.append("```")
            }
        }

        return lines.joined(separator: "\n")
    }

    public func copyDiagnosticsMarkdownReport() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(buildMarkdownReport(), forType: .string)
        onToast("Markdown-отчёт скопирован в буфер", false)
    }
}
