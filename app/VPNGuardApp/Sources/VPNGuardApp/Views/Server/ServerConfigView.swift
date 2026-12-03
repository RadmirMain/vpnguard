import SwiftUI
import AppKit

public struct ServerConfigView: View {
    @ObservedObject var vm: VPNGuardViewModel

    @State private var showingAddSheet: Bool = false
    @State private var serverToDelete: ServerProfile? = nil
    @State private var showingDeleteConfirmation: Bool = false

    public var body: some View {
        VStack(spacing: 0) {
            VGPageHeader(
                title: "Серверы",
                subtitle: "Профили Upstream-серверов (VLESS, Reality, TLS, XHTTP) и Auto-Failover"
            ) {
                HStack(spacing: 8) {
                    SakugaButton("Пинг", systemImage: "speedometer", variant: .secondary, impact: .medium, isLoading: vm.isPingingServers) {
                        Task { await vm.pingAllServers() }
                    }
                    .disabled(vm.isPingingServers || vm.servers.isEmpty)
                    .help("Измерить задержку до всех серверов через GID 890")

                    SakugaButton("Обновить", systemImage: "arrow.clockwise", variant: .secondary, impact: .medium, isLoading: vm.isLoadingServers) {
                        Task {
                            await vm.loadServers()
                            await vm.refreshStatus(fast: false)
                        }
                    }
                    .disabled(vm.isLoadingServers)

                    SakugaButton("Добавить сервер", systemImage: "plus", variant: .primary, impact: .medium) {
                        showingAddSheet = true
                    }
                }
            }

            ScrollView {
                VStack(alignment: .leading, spacing: VGTokens.Spacing.sectionGap) {
                    // Auto-Failover Compact Card
                    autoFailoverSection

                    // Unified Server Profiles List
                    if vm.isLoadingServers && vm.servers.isEmpty {
                        VGCard(padding: VGTokens.Spacing.cardPadding) {
                            VGLoadingStateView("Загрузка профилей серверов…")
                        }
                    } else if vm.servers.isEmpty {
                        VGCard(padding: VGTokens.Spacing.cardPadding) {
                            VGEmptyStateView(
                                icon: "server.rack",
                                title: "Нет сохранённых серверов",
                                message: "Добавьте профиль по ссылке vless:// или через JSON-конфигурацию Xray.",
                                actionTitle: "Добавить сервер"
                            ) {
                                showingAddSheet = true
                            }
                        }
                    } else {
                        VStack(alignment: .leading, spacing: 12) {
                            VGSectionHeader("Серверы (\(vm.servers.count))") {
                                if let active = vm.servers.first(where: { $0.isActive }) {
                                    VGStatusBadge("Активен: \(active.name)", tone: .protected, showDot: true)
                                }
                            }

                            LazyVStack(spacing: 10) {
                                ForEach(vm.servers) { server in
                                    serverCard(server: server)
                                }
                            }
                        }
                    }
                }
                .padding(VGTokens.Spacing.pagePadding)
            }
        }
        .sheet(isPresented: $showingAddSheet) {
            AddServerSheet(vm: vm)
        }
        .confirmationDialog(
            "Удалить профиль сервера?",
            isPresented: $showingDeleteConfirmation,
            presenting: serverToDelete
        ) { server in
            Button("Удалить «\(server.name)»", role: .destructive) {
                Task { await vm.deleteServer(id: server.id) }
            }
            Button("Отмена", role: .cancel) {}
        } message: { server in
            Text("Вы уверены, что хотите удалить сервер «\(server.name)» (\(server.host):\(server.port))?")
        }
    }

    // MARK: - Auto-Failover Section
    private var autoFailoverSection: some View {
        let isFailed = vm.tunnelHealthOk == false
        return VGCard(padding: 14) {
            HStack(spacing: 14) {
                ZStack {
                    RoundedRectangle(cornerRadius: VGTokens.Radius.control, style: .continuous)
                        .fill((isFailed ? VGTokens.Colors.statusDanger : VGTokens.Colors.statusProtected).opacity(0.14))
                        .frame(width: 34, height: 34)
                    Image(systemName: vm.isRunningFailover ? "arrow.triangle.2.circlepath" : "waveform.path.ecg")
                        .font(VGTokens.Typography.iconMedium)
                        .foregroundStyle(isFailed ? VGTokens.Colors.statusDanger : VGTokens.Colors.statusProtected)
                        .accessibilityHidden(true)
                }

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 8) {
                        Text("Автопереключение при обрыве (Auto-Failover)")
                            .font(VGTokens.Typography.cardTitle)
                            .foregroundStyle(VGTokens.Colors.textPrimary)

                        if let ok = vm.tunnelHealthOk {
                            VGStatusBadge(
                                ok ? "Туннель ОК · \(vm.tunnelLatencyMs ?? 0) мс" : "Туннель не отвечает",
                                tone: ok ? .protected : .danger,
                                showDot: true
                            )
                        }
                    }

                    if let cooldown = vm.failoverCooldownUntil, cooldown.timeIntervalSinceNow > 0 {
                        TimelineView(.periodic(from: .now, by: 1.0)) { context in
                            let remaining = cooldown.timeIntervalSince(context.date)
                            if remaining > 0 {
                                let secs = Int(ceil(remaining))
                                Text("Пауза цикла failover (\(secs)с). PF Kill-Switch остаётся активным.")
                                    .font(VGTokens.Typography.caption)
                                    .monospacedDigit()
                                    .foregroundStyle(VGTokens.Colors.statusWarning)
                            } else {
                                Text("При 3 сбоях подряд: ре-синк PF, затем выбор самого быстрого доступного сервера")
                                    .font(VGTokens.Typography.caption)
                                    .foregroundStyle(VGTokens.Colors.textSecondary)
                            }
                        }
                    } else {
                        Text("При 3 сбоях подряд: ре-синк PF, затем выбор самого быстрого доступного сервера")
                            .font(VGTokens.Typography.caption)
                            .foregroundStyle(VGTokens.Colors.textSecondary)
                    }
                }

                Spacer()

                SakugaCompactToggle(
                    isOn: $vm.autoFailoverEnabled,
                    label: "Автопереключение при обрыве (Auto-Failover)"
                )
                .disabled(vm.servers.count < 2)
                .help(vm.servers.count < 2 ? "Добавьте минимум 2 сервера для автопереключения" : "Включить автопереключение при обрыве")
            }
        }
    }

    // MARK: - Unified Server Card
    private func serverCard(server: ServerProfile) -> some View {
        let iconTint = server.isActive ? VGTokens.Colors.statusProtected : VGTokens.Colors.accentPrimary
        return VGCard(
            padding: VGTokens.Spacing.cardPadding,
            accentBorder: server.isActive ? VGTokens.Colors.statusProtected.opacity(0.4) : nil
        ) {
            VStack(alignment: .leading, spacing: VGTokens.Spacing.gridGap) {
                HStack(alignment: .center, spacing: VGTokens.Spacing.gridGap) {
                    ZStack {
                        RoundedRectangle(cornerRadius: VGTokens.Radius.control, style: .continuous)
                            .fill(iconTint.opacity(VGComponentTokens.Badge.fillOpacity))
                            .frame(width: 36, height: 36)
                        if let code = serverCountryCode(for: server) {
                            Text(code)
                                .font(VGTokens.Typography.monoCaption.weight(.bold))
                                .foregroundStyle(iconTint)
                        } else {
                            Image(systemName: server.isActive ? "checkmark.shield.fill" : "server.rack")
                                .font(VGTokens.Typography.cardTitle)
                                .foregroundStyle(iconTint)
                        }
                    }
                    .accessibilityHidden(true)

                    VStack(alignment: .leading, spacing: VGPrimitives.Space.s2) {
                        Text(server.name)
                            .font(VGTokens.Typography.cardTitle)
                            .foregroundStyle(VGTokens.Colors.textPrimary)
                            .lineLimit(1)

                        Text("\(server.host):\(server.port)")
                            .font(VGTokens.Typography.monoCaption.weight(.medium))
                            .monospacedDigit()
                            .foregroundStyle(VGTokens.Colors.textSecondary)
                    }

                    Spacer(minLength: VGTokens.Spacing.gridGap)

                    if server.allowInsecure {
                        VGStatusBadge("allowInsecure", tone: .warning)
                            .help("Проверка TLS-сертификата сервера отключена (allowInsecure=true) — уязвимо к MITM")
                    }

                    if let ping = vm.serverLatencies[server.id] {
                        latencyBadge(for: ping)
                    }

                    if server.isActive {
                        VGStatusBadge("Активен", tone: .protected, showDot: true)
                    } else {
                        HStack(spacing: VGTokens.Spacing.inlineGap) {
                            SakugaButton(
                                "Подключить",
                                systemImage: "bolt.fill",
                                variant: .primary,
                                impact: .medium,
                                isLoading: vm.activatingServerId == server.id
                            ) {
                                Task { await vm.activateServer(id: server.id) }
                            }
                            .disabled(vm.activatingServerId != nil)

                            Button {
                                serverToDelete = server
                                showingDeleteConfirmation = true
                            } label: {
                                Image(systemName: "trash")
                                    .font(VGTokens.Typography.body)
                            }
                            .buttonStyle(VGIconButtonStyle(isDestructive: true))
                            .help("Удалить профиль сервера")
                            .accessibilityLabel("Удалить сервер \(server.name)")
                        }
                    }
                }

                Divider().opacity(0.45)

                Text(serverMetadataLine(for: server))
                    .font(VGTokens.Typography.monoCaption)
                    .foregroundStyle(VGTokens.Colors.textSecondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
        }
        .contextMenu {
            if !server.isActive {
                Button {
                    Task { await vm.activateServer(id: server.id) }
                } label: {
                    Label("Подключить", systemImage: "bolt.fill")
                }
            }

            Button {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString("\(server.host):\(server.port)", forType: .string)
                vm.showToast("Адрес сервера скопирован", isError: false)
            } label: {
                Label("Копировать адрес", systemImage: "doc.on.doc")
            }

            if !server.isActive {
                Divider()
                Button(role: .destructive) {
                    serverToDelete = server
                    showingDeleteConfirmation = true
                } label: {
                    Label("Удалить профиль", systemImage: "trash")
                }
            }
        }
    }

    @ViewBuilder
    private func latencyBadge(for ping: ServerPingResult) -> some View {
        if ping.reachable, let ms = ping.latencyMs {
            let tone: VGStatusBadge.Tone = ms < 150 ? .protected : (ms < 400 ? .warning : .danger)
            VGStatusBadge("\(ms) мс", tone: tone)
        } else {
            VGStatusBadge("Недоступен", tone: .danger)
        }
    }

    private func serverMetadataLine(for server: ServerProfile) -> String {
        var parts = [
            server.protocol.uppercased(),
            VGFormatters.formatProtocol(server.transport),
            VGFormatters.formatProtocol(server.security)
        ]
        if let flow = server.flow, !flow.isEmpty {
            parts.append(VGFormatters.formatProtocol(flow))
        }
        if let sni = server.sni, !sni.isEmpty {
            parts.append("SNI: \(sni)")
        }
        if server.allowInsecure {
            parts.append("TLS без проверки (allowInsecure)")
        }
        return parts.joined(separator: " · ")
    }

    private func serverCountryCode(for server: ServerProfile) -> String? {
        let text = server.name.lowercased()
        if text.contains("индия") || text.contains("india") { return "IN" }
        if text.contains("россия") || text.contains("russia") { return "RU" }
        if text.contains("германия") || text.contains("germany") { return "DE" }
        if text.contains("сша") || text.contains("usa") || text.contains("united states") { return "US" }
        return nil
    }
}

// MARK: - Add Server Sheet (VLESS URI + Advanced JSON)
private struct AddServerSheet: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var vm: VPNGuardViewModel

    enum ImportMode: String, CaseIterable, Identifiable {
        case vless = "VLESS-ссылка"
        case json = "JSON-конфиг"

        var id: String { rawValue }
    }

    @State private var mode: ImportMode = .vless
    @State private var vlessInput: String = ""
    @State private var isImporting: Bool = false
    @State private var serverJsonText: String = ""
    @State private var showingRawJsonConfirmation: Bool = false

    private var parsedPreview: Result<VlessParsedPreview, VlessParseError>? {
        let trimmed = vlessInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        // Avoid premature error feedback while the user is still typing the scheme prefix
        guard trimmed.contains("://") || trimmed.count >= 10 else { return nil }
        return VlessPreviewParser.parse(uri: trimmed)
    }

    private var isValidVless: Bool {
        if case .success = parsedPreview { return true }
        return false
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Добавить сервер")
                        .font(VGTokens.Typography.sheetTitle)
                    Text("Импорт профиля VLESS или ручная конфигурация Xray")
                        .font(VGTokens.Typography.caption)
                        .foregroundStyle(VGTokens.Colors.textSecondary)
                }

                Spacer()

                SakugaTabs(
                    items: ImportMode.allCases.map { SakugaTabItem(id: $0, title: $0.rawValue) },
                    selection: $mode,
                    compact: true
                )
                .fixedSize()
            }
            .padding(VGTokens.Spacing.sheetPadding)

            Divider().opacity(0.6)

            Group {
                if mode == .vless {
                    vlessContent
                } else {
                    jsonContent
                }
            }
            .padding(VGTokens.Spacing.sheetPadding)

            Divider().opacity(0.6)

            HStack {
                SakugaButton("Закрыть", variant: .secondary, impact: .light, compact: true) {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)

                Spacer()

                if mode == .vless {
                    SakugaButton("Добавить", variant: .secondary, impact: .medium, compact: true) {
                        importVlessAction(activateImmediately: false)
                    }
                    .disabled(!isValidVless || isImporting)

                    SakugaButton(
                        "Добавить и подключить",
                        variant: .primary,
                        impact: .high,
                        compact: true,
                        isLoading: isImporting
                    ) {
                        importVlessAction(activateImmediately: true)
                    }
                    .disabled(!isValidVless || isImporting)
                } else {
                    SakugaButton(
                        "Проверить и применить",
                        variant: .primary,
                        impact: .high,
                        compact: true,
                        isLoading: vm.isUpdatingServer
                    ) {
                        showingRawJsonConfirmation = true
                    }
                    .disabled(serverJsonText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || vm.isUpdatingServer)
                }
            }
            .padding(VGTokens.Spacing.sheetPadding)
        }
        .frame(width: 560)
        .background(SakugaTheme.background)
        .confirmationDialog(
            "Применить новую конфигурацию сервера?",
            isPresented: $showingRawJsonConfirmation,
            titleVisibility: .visible
        ) {
            Button("Проверить и обновить") {
                Task {
                    let success = await vm.updateServerConfig(jsonText: serverJsonText)
                    if success {
                        serverJsonText = ""
                        dismiss()
                    }
                }
            }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("Конфиг будет протестирован через Xray test. В случае успеха демоны Xray и sing-box будут безопасно перезапущены.")
        }
    }

    private var vlessContent: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                TextField("vless://<uuid>@<host>:<port>?security=reality…", text: $vlessInput)
                    .font(VGTokens.Typography.monoCaption)
                    .textFieldStyle(.plain)
                    .padding(9)
                    .background(SakugaTheme.surface2, in: RoundedRectangle(cornerRadius: VGTokens.Radius.control, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: VGTokens.Radius.control, style: .continuous)
                            .strokeBorder(SakugaTheme.ink, lineWidth: VGComponentTokens.Card.borderWidth)
                    )

                SakugaButton("Вставить", systemImage: "doc.on.clipboard", variant: .secondary, impact: .light, compact: true) {
                    if let clip = NSPasteboard.general.string(forType: .string) {
                        vlessInput = clip.trimmingCharacters(in: .whitespacesAndNewlines)
                    }
                }
            }

            if let preview = parsedPreview {
                switch preview {
                case .success(let parsed):
                    VGCard(padding: 12, accentBorder: VGTokens.Colors.statusProtected.opacity(0.6)) {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundStyle(VGTokens.Colors.statusProtected)
                                    .accessibilityHidden(true)
                                Text(parsed.name)
                                    .font(VGTokens.Typography.cardTitle)
                                    .foregroundStyle(VGTokens.Colors.textPrimary)
                                Spacer()
                                Text("\(parsed.host):\(parsed.port)")
                                    .font(VGTokens.Typography.monoCaptionEmphasis)
                                    .monospacedDigit()
                                    .foregroundStyle(VGTokens.Colors.textSecondary)
                            }

                            HStack(spacing: 6) {
                                VGStatusBadge(parsed.protocol.uppercased(), tone: .neutral)
                                VGStatusBadge(VGFormatters.formatProtocol(parsed.transport), tone: .neutral)
                                VGStatusBadge(VGFormatters.formatProtocol(parsed.security), tone: .neutral)
                                if !parsed.flow.isEmpty {
                                    VGStatusBadge(VGFormatters.formatProtocol(parsed.flow), tone: .neutral)
                                }
                                if !parsed.sni.isEmpty {
                                    VGStatusBadge("SNI: \(parsed.sni)", tone: .neutral)
                                }
                                if parsed.allowInsecure {
                                    VGStatusBadge("allowInsecure", tone: .warning)
                                }
                            }

                            if parsed.allowInsecure {
                                HStack(spacing: 6) {
                                    Image(systemName: "exclamationmark.triangle.fill")
                                        .foregroundStyle(VGTokens.Colors.statusWarning)
                                        .accessibilityHidden(true)
                                    Text("Внимание: allowInsecure=1 отключает проверку TLS-сертификата и делает соединение уязвимым к перехвату (MITM).")
                                        .font(VGTokens.Typography.caption)
                                        .foregroundStyle(VGTokens.Colors.statusWarning)
                                }
                            }
                        }
                    }

                case .failure(let error):
                    VGCard(padding: 12, accentBorder: VGTokens.Colors.statusWarning.opacity(0.6)) {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(VGTokens.Colors.statusWarning)
                                .accessibilityHidden(true)
                            Text(error.localizedDescription)
                                .font(VGTokens.Typography.caption)
                                .foregroundStyle(VGTokens.Colors.textSecondary)
                            Spacer()
                        }
                    }
                }
            } else {
                Text("Поддерживаются Reality, TLS поверх TCP, XHTTP, WS и gRPC.")
                    .font(VGTokens.Typography.caption)
                    .foregroundStyle(VGTokens.Colors.textSecondary)
            }
        }
    }

    private var jsonContent: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Вставьте JSON-конфиг Xray-core. Прямые маршруты (freedom/direct) будут удалены автоматически.")
                .font(VGTokens.Typography.caption)
                .foregroundStyle(VGTokens.Colors.textSecondary)

            TextEditor(text: $serverJsonText)
                .font(VGTokens.Typography.monoCaption)
                .scrollContentBackground(.hidden)
                .padding(8)
                .frame(height: 180)
                .background(SakugaTheme.surface2, in: RoundedRectangle(cornerRadius: VGTokens.Radius.control, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: VGTokens.Radius.control, style: .continuous)
                        .strokeBorder(SakugaTheme.ink, lineWidth: VGComponentTokens.Card.borderWidth)
                )
        }
    }

    private func importVlessAction(activateImmediately: Bool) {
        guard !vlessInput.isEmpty else { return }
        isImporting = true
        let uri = vlessInput
        Task {
            let success = await vm.importVless(uri: uri, activateImmediately: activateImmediately)
            isImporting = false
            if success {
                dismiss()
            }
        }
    }
}
