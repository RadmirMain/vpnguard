import SwiftUI
import AppKit

public enum NavigationSection: String, CaseIterable, Identifiable {
    case dashboard = "Обзор"
    case apps = "Приложения"
    case websites = "Сайты и домены"
    case traffic = "Монитор трафика"
    case server = "Сервер"
    case diagnostics = "Диагностика и логи"

    public var id: String { rawValue }

    public var iconName: String {
        switch self {
        case .dashboard: return "shield.lefthalf.filled"
        case .apps: return "app.badge.checkmark"
        case .websites: return "globe"
        case .traffic: return "waveform.path.ecg"
        case .server: return "server.rack"
        case .diagnostics: return "stethoscope"
        }
    }
}

public struct MainContainerView: View {
    @ObservedObject var vm: VPNGuardViewModel
    @ObservedObject private var releaseUpdater = GitHubReleaseUpdater.shared
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @AppStorage("sakugaQuietMode") private var quietMode: Bool = false
    @State private var selectedSection: NavigationSection = .dashboard
    @State private var showingUpdateSheet: Bool = false

    public init(vm: VPNGuardViewModel) {
        self.vm = vm
    }

    public var body: some View {
        SakugaStageContainer(isPopover: false) {
            NavigationSplitView {
            VStack(spacing: 0) {
                // Brand Header
                HStack(spacing: VGTokens.Spacing.inlineGap) {
                    Image(systemName: "shield.lefthalf.filled")
                        .font(VGTokens.Typography.cardTitle)
                        .foregroundStyle(vm.isProtectionActive ? VGTokens.Colors.statusProtected : VGTokens.Colors.textSecondary)
                        .accessibilityHidden(true)
                    Text("VPNGuard")
                        .font(VGTokens.Typography.cardTitle)
                        .foregroundStyle(VGTokens.Colors.textPrimary)
                    Spacer()
                }
                .padding(.horizontal, VGTokens.Spacing.cardPadding)
                .padding(.top, VGPrimitives.Space.s14)
                .padding(.bottom, VGPrimitives.Space.s10)

                // Native macOS Sidebar with keyboard arrow navigation & VoiceOver support
                List(
                    NavigationSection.allCases,
                    selection: Binding<NavigationSection?>(
                        get: { selectedSection },
                        set: { next in
                            if let next {
                                withAnimation(VGTokens.Motion.snappy(reduceMotion: reduceMotion)) {
                                    selectedSection = next
                                }
                            }
                        }
                    )
                ) { section in
                    Label(section.rawValue, systemImage: section.iconName)
                        .font(selectedSection == section ? VGTokens.Typography.bodyEmphasis : VGTokens.Typography.body)
                        .tag(section)
                }
                .listStyle(.sidebar)
                .scrollContentBackground(.hidden)

                Divider().opacity(0.6)

                // Sidebar Footer: Status + Launch at Login + Updates
                VStack(alignment: .leading, spacing: VGPrimitives.Space.s10) {
                    HStack(spacing: VGPrimitives.Space.s6) {
                        Circle()
                            .fill(vm.isProtectionActive ? VGTokens.Colors.statusProtected : ((vm.isPauseActive || vm.isTunnelRecovering) ? VGTokens.Colors.statusWarning : VGTokens.Colors.statusDanger))
                            .frame(width: 7, height: 7)
                            .accessibilityHidden(true)

                        if let pauseEnd = vm.pauseEndDate, vm.isPauseActive {
                            TimelineView(.periodic(from: .now, by: 1.0)) { context in
                                let countdown = VGFormatters.formatCountdown(until: pauseEnd, now: context.date) ?? "00:00"
                                Text("Пауза Wi-Fi (\(countdown))")
                                    .font(VGTokens.Typography.captionEmphasis)
                                    .monospacedDigit()
                                    .foregroundStyle(VGTokens.Colors.statusWarning)
                            }
                        } else if vm.isTunnelRecovering {
                            Text("Kill-Switch активен")
                                .font(VGTokens.Typography.captionEmphasis)
                                .foregroundStyle(VGTokens.Colors.statusWarning)
                        } else {
                            Text(vm.isProtectionActive ? "Защита активна" : "Защита отключена")
                                .font(VGTokens.Typography.captionEmphasis)
                                .foregroundStyle(VGTokens.Colors.textPrimary)
                        }
                        Spacer()
                    }

                    SakugaCheckbox(
                        isChecked: Binding(
                            get: { vm.launchAtLogin },
                            set: { vm.setLaunchAtLogin($0) }
                        ),
                        label: "Запуск при входе",
                        lightMode: true
                    )

                    SakugaCheckbox(
                        isChecked: $quietMode,
                        label: "Тихий режим",
                        lightMode: true
                    )
                    .help("Отключить частицы и манга-надписи, оставив бумажный стиль и мягкие пружины")

                    let hasUpdate = releaseUpdater.isUpdateAvailable || releaseUpdater.backendSyncNeeded || (vm.updateCheckResult?.updateAvailable == true)
                    Button {
                        showingUpdateSheet = true
                    } label: {
                        HStack(spacing: VGPrimitives.Space.s6) {
                            Image(systemName: "arrow.triangle.2.circlepath")
                                .font(VGTokens.Typography.caption)
                                .accessibilityHidden(true)
                            Text(hasUpdate ? "Доступно обновление" : "Обновление…")
                                .font(hasUpdate ? VGTokens.Typography.captionEmphasis : VGTokens.Typography.caption)
                            Spacer()
                            if hasUpdate {
                                Circle()
                                    .fill(VGTokens.Colors.accentPrimary)
                                    .frame(width: 7, height: 7)
                                    .accessibilityHidden(true)
                            }
                        }
                        .foregroundStyle(hasUpdate ? VGTokens.Colors.textPrimary : VGTokens.Colors.textSecondary)
                        .padding(.horizontal, VGTokens.Spacing.inlineGap)
                        .padding(.vertical, VGPrimitives.Space.s6)
                    }
                    .buttonStyle(VGSurfaceButtonStyle(isHighlighted: hasUpdate, highlightTint: VGTokens.Colors.accentPrimary))
                }
                .padding(VGPrimitives.Space.s14)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .background(SakugaTheme.background)
            .navigationSplitViewColumnWidth(min: 204, ideal: 220, max: 256)
        } detail: {
            ZStack(alignment: .bottom) {
                Group {
                    switch selectedSection {
                    case .dashboard:
                        DashboardView(vm: vm)
                    case .apps:
                        AppsManagementView(vm: vm)
                    case .websites:
                        WebsitesManagementView(vm: vm)
                    case .traffic:
                        TrafficMonitorView(vm: vm)
                    case .server:
                        ServerConfigView(vm: vm)
                    case .diagnostics:
                        DiagnosticsView(vm: vm)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(VGTheme.backgroundContent)

                // Floating Toast (offset above VGUnsavedChangesBar when visible)
                if let toast = vm.toastMessage {
                    ToastView(message: toast, isError: vm.toastIsError)
                        .padding(.bottom, vm.hasUnappliedChanges ? 76 : VGTokens.Spacing.sectionGap)
                        .transition(VGTokens.Motion.toastTransition(reduceMotion: reduceMotion))
                }
            }
            .animation(VGTokens.Motion.snappy(reduceMotion: reduceMotion), value: vm.toastMessage)
            .animation(VGTokens.Motion.snappy(reduceMotion: reduceMotion), value: vm.hasUnappliedChanges)
        }
        .frame(minWidth: 820, minHeight: 560)
        .onChange(of: vm.requestedNavigationSection) { _, next in
            if let next {
                withAnimation(VGTokens.Motion.snappy(reduceMotion: reduceMotion)) {
                    selectedSection = next
                }
                vm.requestedNavigationSection = nil
            }
        }
        .onChange(of: vm.requestedOpenUpdateSheet) { _, open in
            if open {
                showingUpdateSheet = true
                vm.requestedOpenUpdateSheet = false
            }
        }
        .onDisappear {
            TrafficMonitorService.shared.stopMonitoring()
        }
        .sheet(isPresented: $showingUpdateSheet) {
            AppUpdateSheetView(vm: vm)
        }
        }
    }
}

private struct AppUpdateSheetView: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var vm: VPNGuardViewModel
    @ObservedObject private var releaseUpdater = GitHubReleaseUpdater.shared
    @State private var showDevTools: Bool = false
    @State private var showGitHubEmptyInfo: Bool = false

    private var preferLocalChannel: Bool {
        releaseUpdater.status == .noReleasesYet && vm.hasLocalUpdateScript && vm.updateCheckResult != nil
    }

    var body: some View {
        VStack(spacing: 0) {
            // Header
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Обновление и обслуживание")
                        .font(VGTokens.Typography.sheetTitle)
                    Text("Версия \(releaseUpdater.currentVersion) • Проверка релизов GitHub и локальной сборки")
                        .font(VGTokens.Typography.caption)
                        .monospacedDigit()
                        .foregroundStyle(VGTokens.Colors.textSecondary)
                }
                Spacer()
            }
            .padding(VGTheme.sheetPadding)

            Divider().opacity(0.6)

            // Body
            VStack(alignment: .leading, spacing: 14) {
                if releaseUpdater.backendSyncNeeded {
                    VGCard(padding: 14, accentBorder: VGTokens.Colors.statusWarning.opacity(0.6)) {
                        HStack(spacing: 12) {
                            Image(systemName: "wrench.and.screwdriver.fill")
                                .foregroundStyle(VGTokens.Colors.statusWarning)
                                .accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Требуется обновление системного бэкенда")
                                    .font(VGTokens.Typography.captionStrong)
                                    .foregroundStyle(VGTokens.Colors.textPrimary)
                                Text("Версия приложения обновилась — синхронизируйте PF/CLI/демоны через Touch ID")
                                    .font(VGTokens.Typography.caption)
                                    .foregroundStyle(VGTokens.Colors.textSecondary)
                            }
                            Spacer()
                            SakugaButton(
                                "Обновить (Touch ID)",
                                variant: .primary,
                                impact: .high,
                                compact: true,
                                isLoading: releaseUpdater.isSyncingBackend
                            ) {
                                Task {
                                    let ok = await releaseUpdater.installBundledBackendWithTouchID()
                                    vm.showToast(ok ? "Системные компоненты обновлены" : "Не удалось обновить бэкенд", isError: !ok)
                                }
                            }
                            .disabled(releaseUpdater.isSyncingBackend)
                        }
                    }
                }

                if preferLocalChannel {
                    localRepoPrimaryCard

                    VGCard(padding: 14) {
                        DisclosureGroup(isExpanded: $showGitHubEmptyInfo) {
                            VStack(alignment: .leading, spacing: 6) {
                                Text("Релизы на GitHub ещё не опубликованы.")
                                    .font(VGTokens.Typography.captionEmphasis)
                                    .foregroundStyle(VGTokens.Colors.textPrimary)
                                Text("Создайте и отправьте тег (например, git tag v3.0.1 && git push --tags), чтобы активировать автообновление через GitHub Releases.")
                                    .font(VGTokens.Typography.caption)
                                    .foregroundStyle(VGTokens.Colors.textSecondary)
                            }
                            .padding(.top, 6)
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: "shippingbox")
                                    .font(VGTokens.Typography.caption)
                                    .foregroundStyle(VGTokens.Colors.textSecondary)
                                    .accessibilityHidden(true)
                                Text("GitHub Releases (релизы не опубликованы)")
                                    .font(VGTokens.Typography.captionEmphasis)
                                    .foregroundStyle(VGTokens.Colors.textSecondary)
                            }
                        }
                    }
                } else {
                    // GitHub Releases Card (Primary User Flow)
                    gitHubReleaseCard

                    // Developer Local Repo Section
                    VGCard(padding: 14) {
                        DisclosureGroup(isExpanded: $showDevTools) {
                            localRepoControls
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: "hammer")
                                    .font(VGTokens.Typography.caption)
                                    .foregroundStyle(VGTokens.Colors.textSecondary)
                                    .accessibilityHidden(true)
                                Text("Локальная пересборка из репозитория (для разработки)")
                                    .font(VGTokens.Typography.captionEmphasis)
                                    .foregroundStyle(VGTokens.Colors.textPrimary)
                                Spacer()
                                if vm.updateCheckResult?.updateAvailable == true {
                                    VGStatusBadge("Есть изменения", tone: .warning)
                                }
                            }
                        }
                    }
                }

                if let output = vm.updateLogOutput, !output.isEmpty {
                    ScrollView {
                        Text(VGFormatters.stripANSI(output))
                            .font(VGTokens.Typography.monoCaption)
                            .foregroundStyle(VGTokens.Colors.textPrimary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .textSelection(.enabled)
                            .padding(10)
                    }
                    .frame(height: 100)
                    .sakugaSurface(
                        cornerRadius: VGTokens.Radius.control,
                        borderWidth: 1.5,
                        shadowOffset: CGSize(width: 1.5, height: 2),
                        backgroundColor: SakugaTheme.surface2
                    )
                }
            }
            .padding(VGTheme.sheetPadding)

            Divider().opacity(0.6)

            // Footer
            HStack(spacing: 10) {
                SakugaButton("Закрыть", variant: .secondary, impact: .light, compact: true) {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)
                .disabled(vm.isUpdatingApp || releaseUpdater.isInstalling)

                Spacer()

                SakugaButton(
                    "Проверить",
                    systemImage: "arrow.clockwise",
                    variant: .secondary,
                    impact: .medium,
                    compact: true,
                    isLoading: releaseUpdater.status == .checking || vm.isCheckingUpdates
                ) {
                    Task {
                        await releaseUpdater.checkForRelease(silent: false)
                        if vm.hasLocalUpdateScript {
                            await vm.checkForUpdates()
                        }
                    }
                }
                .disabled(releaseUpdater.status == .checking || releaseUpdater.isInstalling || vm.isUpdatingApp)

                if case .updateAvailable(let release) = releaseUpdater.status {
                    SakugaButton(
                        releaseUpdater.isInstalling ? releaseUpdater.installStage.description : "Скачать и обновить до \(release.cleanVersion)",
                        systemImage: "arrow.down.circle.fill",
                        variant: .primary,
                        impact: .high,
                        compact: true,
                        isLoading: releaseUpdater.isInstalling
                    ) {
                        Task { await releaseUpdater.downloadAndInstall(release: release) }
                    }
                    .disabled(releaseUpdater.isInstalling)
                } else if vm.updateCheckResult?.updateAvailable == true {
                    SakugaButton(
                        vm.isUpdatingApp ? "Обновление…" : "Установить локальное обновление",
                        systemImage: "arrow.triangle.2.circlepath",
                        variant: .primary,
                        impact: .high,
                        compact: true,
                        isLoading: vm.isUpdatingApp
                    ) {
                        Task { await vm.triggerAppUpdate(forceApp: false, forceBackend: false) }
                    }
                    .disabled(vm.isUpdatingApp)
                }
            }
            .padding(VGTheme.sheetPadding)
        }
        .frame(width: 580)
        .background(SakugaTheme.background)
        .task {
            await releaseUpdater.checkForRelease(silent: false)
            if vm.hasLocalUpdateScript {
                await vm.checkForUpdates()
            }
        }
    }

    private var localRepoPrimaryCard: some View {
        let check = vm.updateCheckResult
        let hasUpdates = check?.updateAvailable == true
        let fetchFailed = check?.fetchFailed == true
        return VGCard(
            padding: 14,
            accentBorder: hasUpdates ? VGTheme.accentPrimary.opacity(0.55) : nil
        ) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    Image(systemName: hasUpdates ? "arrow.triangle.2.circlepath.circle.fill" : (fetchFailed ? "exclamationmark.triangle.fill" : "checkmark.seal.fill"))
                        .foregroundStyle(hasUpdates ? VGTheme.accentPrimary : (fetchFailed ? VGTheme.statusWarning : VGTheme.statusProtected))
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(hasUpdates ? "Доступно локальное обновление" : (fetchFailed ? "Не удалось проверить origin (git fetch)" : "Локальная сборка актуальна"))
                            .font(VGTokens.Typography.captionStrong)
                            .foregroundStyle(VGTokens.Colors.textPrimary)
                        if let check {
                            Text("Ветка HEAD \(check.headCommit.isEmpty ? "—" : check.headCommit) • новых коммитов: \(check.remoteAheadCount)")
                                .font(VGTokens.Typography.caption)
                                .foregroundStyle(VGTokens.Colors.textSecondary)
                        }
                    }
                    Spacer()
                }
                localRepoControls
            }
        }
    }

    private var localRepoControls: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text(vm.sourceRepoPath)
                    .font(VGTokens.Typography.monoCaption)
                    .foregroundStyle(VGTokens.Colors.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(SakugaTheme.surface2, in: RoundedRectangle(cornerRadius: VGTheme.radiusControl, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: VGTheme.radiusControl, style: .continuous)
                            .strokeBorder(SakugaTheme.ink.opacity(0.35), lineWidth: 1.2)
                    )

                SakugaButton("Выбрать…", variant: .secondary, impact: .light, compact: true) {
                    chooseRepoFolder()
                }
                .disabled(vm.isUpdatingApp)

                SakugaButton(
                    "Обновить",
                    systemImage: "arrow.clockwise",
                    variant: .secondary,
                    impact: .light,
                    compact: true,
                    isLoading: vm.isCheckingUpdates
                ) {
                    Task { await vm.checkForUpdates() }
                }
                .disabled(vm.isCheckingUpdates || vm.isUpdatingApp)
            }
            .padding(.top, 4)

            if let check = vm.updateCheckResult {
                HStack(spacing: 8) {
                    VGStatusBadge(
                        check.frontendUpdateNeeded ? "Приложение: изменено" : "Приложение: актуально",
                        tone: check.frontendUpdateNeeded ? .warning : .protected
                    )
                    VGStatusBadge(
                        check.backendUpdateNeeded ? "Бэкенд: нужен Touch ID" : "Бэкенд: актуален",
                        tone: check.backendUpdateNeeded ? .warning : .protected
                    )
                    if check.fetchFailed == true {
                        VGStatusBadge("git fetch: ошибка сети", tone: .warning)
                    } else if !check.headCommit.isEmpty {
                        VGStatusBadge("HEAD \(check.headCommit)", tone: .neutral)
                    }
                }
            }

            HStack(spacing: 8) {
                SakugaButton(
                    "Переустановить демоны (Touch ID)",
                    systemImage: "wrench.and.screwdriver",
                    variant: .secondary,
                    impact: .medium,
                    compact: true
                ) {
                    Task { await vm.triggerAppUpdate(forceApp: false, forceBackend: true) }
                }
                .disabled(vm.isUpdatingApp)

                Spacer()

                SakugaButton("Пересобрать локально", variant: .secondary, impact: .medium, compact: true) {
                    Task { await vm.triggerAppUpdate(forceApp: true, forceBackend: false) }
                }
                .disabled(vm.isUpdatingApp)
            }
        }
    }

    private var gitHubReleaseCard: some View {
        VGCard(
            padding: 14,
            accentBorder: releaseUpdater.isUpdateAvailable ? VGTheme.accentPrimary.opacity(0.55) : nil
        ) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    switch releaseUpdater.status {
                    case .idle, .checking:
                        ProgressView().controlSize(.small)
                        Text("Проверка релизов на GitHub…")
                            .font(VGTokens.Typography.captionEmphasis)
                            .foregroundStyle(VGTokens.Colors.textSecondary)
                    case .upToDate(let current, let latest):
                        Image(systemName: "checkmark.seal.fill")
                            .foregroundStyle(VGTheme.statusProtected)
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Установлена актуальная версия (\(current))")
                                .font(VGTokens.Typography.captionStrong)
                                .foregroundStyle(VGTokens.Colors.textPrimary)
                            Text("Последний релиз на GitHub: v\(latest)")
                                .font(VGTokens.Typography.caption)
                                .foregroundStyle(VGTokens.Colors.textSecondary)
                        }
                    case .updateAvailable(let release):
                        Image(systemName: "arrow.down.app.fill")
                            .foregroundStyle(VGTheme.accentPrimary)
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Доступен новый релиз VPNGuard v\(release.cleanVersion)")
                                .font(VGTokens.Typography.captionStrong)
                                .foregroundStyle(VGTokens.Colors.textPrimary)
                            Text("Готовая сборка с проверкой SHA-256 и автоперезапуском")
                                .font(VGTokens.Typography.caption)
                                .foregroundStyle(VGTokens.Colors.textSecondary)
                        }
                    case .noReleasesYet:
                        Image(systemName: "shippingbox")
                            .foregroundStyle(VGTokens.Colors.textSecondary)
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Релизы на GitHub ещё не опубликованы")
                                .font(VGTokens.Typography.captionStrong)
                                .foregroundStyle(VGTokens.Colors.textPrimary)
                            Text("Создайте и отправьте тег (например, git tag v3.0.1 && git push --tags)")
                                .font(VGTokens.Typography.caption)
                                .foregroundStyle(VGTokens.Colors.textSecondary)
                        }
                    case .error(let msg):
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(VGTheme.statusWarning)
                            .accessibilityHidden(true)
                        Text(msg)
                            .font(VGTokens.Typography.captionEmphasis)
                            .foregroundStyle(VGTokens.Colors.textSecondary)
                    }
                    Spacer()
                }

                if releaseUpdater.installStage != .idle {
                    HStack(spacing: 8) {
                        if case .failed = releaseUpdater.installStage {
                            Image(systemName: "xmark.octagon.fill")
                                .foregroundStyle(VGTheme.statusDanger)
                                .accessibilityHidden(true)
                        } else {
                            ProgressView().controlSize(.small)
                        }
                        Text(releaseUpdater.installStage.description)
                            .font(VGTokens.Typography.captionEmphasis)
                            .foregroundStyle({
                                if case .failed = releaseUpdater.installStage { return VGTheme.statusDanger }
                                return VGTokens.Colors.textPrimary
                            }())
                    }
                }
            }
        }
    }

    private func chooseRepoFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.directoryURL = URL(fileURLWithPath: vm.sourceRepoPath)
        if panel.runModal() == .OK, let url = panel.url {
            vm.setSourceRepoPath(url.path)
            Task { await vm.checkForUpdates() }
        }
    }
}
