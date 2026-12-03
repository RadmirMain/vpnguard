import Foundation

public enum ExitIPState: Equatable {
    case idle
    case loading
    case resolved(String)
    case failed
}

public enum ProtectionState: Equatable {
    case off
    case turningOn
    case on(exitIP: ExitIPState)
    case tunnelRecovering
    case turningOff

    public var isProtectionActive: Bool {
        if case .on = self { return true }
        return false
    }

    public var isKillSwitchArmed: Bool {
        switch self {
        case .on, .tunnelRecovering:
            return true
        case .off, .turningOn, .turningOff:
            return false
        }
    }

    public var isTunnelRecovering: Bool {
        self == .tunnelRecovering
    }

    public var isTogglingPower: Bool {
        self == .turningOn || self == .turningOff
    }

    public var isResolvingExitIP: Bool {
        if case .on(.loading) = self { return true }
        return false
    }
}

public struct DaemonProcessInfo: Codable, Equatable {
    public let running: Bool
    public let pid: Int?
    public let gid: String?
    public let user: String?
    
    public init(running: Bool, pid: Int?, gid: String?, user: String?) {
        self.running = running
        self.pid = pid
        self.gid = gid
        self.user = user
    }
    
    enum CodingKeys: String, CodingKey {
        case running, pid, gid, user
    }
    
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        running = try container.decode(Bool.self, forKey: .running)
        pid = try container.decodeIfPresent(Int.self, forKey: .pid)
        user = try container.decodeIfPresent(String.self, forKey: .user)
        
        if let intGid = try? container.decodeIfPresent(Int.self, forKey: .gid) {
            gid = String(intGid)
        } else {
            gid = try container.decodeIfPresent(String.self, forKey: .gid)
        }
    }
}

public struct SystemStatus: Codable, Equatable {
    public let isProtectionOn: Bool
    public let pfActive: Bool?
    public let utunActive: Bool?
    public let coresAlive: Bool?
    public let pfEnabled: Bool
    public let pfRulesCount: Int
    public let pfBlockedPackets: Int
    public let xrayRunning: DaemonProcessInfo
    public let singboxRunning: DaemonProcessInfo
    public let utunInterface: String?
    public let conflictingTunnels: [String]?
    public let foreignSystemProxies: [String]?
    public let conflictingDns: [String]?
    public let dnsWarnings: [String]?
    public let exitIp: String?
    public let exitLocation: String?
    public let relayIp: String?
    public let activeServerId: String?
    public let activeServerName: String?
    public let clashApiUrl: String?
    public let clashApiSecret: String?
    public let pauseUntil: TimeInterval?
    public let netwatchActive: Bool?
    public let captivePauseActive: Bool?

    public init(
        isProtectionOn: Bool,
        pfActive: Bool? = nil,
        utunActive: Bool? = nil,
        coresAlive: Bool? = nil,
        pfEnabled: Bool,
        pfRulesCount: Int,
        pfBlockedPackets: Int,
        xrayRunning: DaemonProcessInfo,
        singboxRunning: DaemonProcessInfo,
        utunInterface: String?,
        conflictingTunnels: [String]?,
        foreignSystemProxies: [String]?,
        conflictingDns: [String]?,
        dnsWarnings: [String]?,
        exitIp: String?,
        exitLocation: String?,
        relayIp: String?,
        activeServerId: String?,
        activeServerName: String?,
        clashApiUrl: String?,
        clashApiSecret: String?,
        pauseUntil: TimeInterval?,
        netwatchActive: Bool?,
        captivePauseActive: Bool? = nil
    ) {
        self.isProtectionOn = isProtectionOn
        self.pfActive = pfActive
        self.utunActive = utunActive
        self.coresAlive = coresAlive
        self.pfEnabled = pfEnabled
        self.pfRulesCount = pfRulesCount
        self.pfBlockedPackets = pfBlockedPackets
        self.xrayRunning = xrayRunning
        self.singboxRunning = singboxRunning
        self.utunInterface = utunInterface
        self.conflictingTunnels = conflictingTunnels
        self.foreignSystemProxies = foreignSystemProxies
        self.conflictingDns = conflictingDns
        self.dnsWarnings = dnsWarnings
        self.exitIp = exitIp
        self.exitLocation = exitLocation
        self.relayIp = relayIp
        self.activeServerId = activeServerId
        self.activeServerName = activeServerName
        self.clashApiUrl = clashApiUrl
        self.clashApiSecret = clashApiSecret
        self.pauseUntil = pauseUntil
        self.netwatchActive = netwatchActive
        self.captivePauseActive = captivePauseActive
    }

    enum CodingKeys: String, CodingKey {
        case isProtectionOn
        case pfActive
        case utunActive
        case coresAlive
        case pfEnabled
        case pfRulesCount
        case pfBlockedPackets
        case xrayRunning
        case singboxRunning
        case utunInterface
        case conflictingTunnels
        case foreignSystemProxies
        case conflictingDns
        case dnsWarnings
        case exitIp
        case exitLocation
        case relayIp
        case activeServerId
        case activeServerName
        case clashApiUrl
        case clashApiSecret
        case pauseUntil
        case netwatchActive
        case captivePauseActive
    }

    private enum LegacySnakeCodingKeys: String, CodingKey {
        case pfActive = "pf_active"
        case utunActive = "utun_active"
        case coresAlive = "cores_alive"
        case netwatchActive = "netwatch_active"
        case captivePauseActive = "captive_pause_active"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let legacy = try decoder.container(keyedBy: LegacySnakeCodingKeys.self)

        isProtectionOn = try container.decode(Bool.self, forKey: .isProtectionOn)
        pfActive = try container.decodeIfPresent(Bool.self, forKey: .pfActive)
            ?? legacy.decodeIfPresent(Bool.self, forKey: .pfActive)
        utunActive = try container.decodeIfPresent(Bool.self, forKey: .utunActive)
            ?? legacy.decodeIfPresent(Bool.self, forKey: .utunActive)
        coresAlive = try container.decodeIfPresent(Bool.self, forKey: .coresAlive)
            ?? legacy.decodeIfPresent(Bool.self, forKey: .coresAlive)
        pfEnabled = try container.decode(Bool.self, forKey: .pfEnabled)
        pfRulesCount = try container.decode(Int.self, forKey: .pfRulesCount)
        pfBlockedPackets = try container.decode(Int.self, forKey: .pfBlockedPackets)
        xrayRunning = try container.decode(DaemonProcessInfo.self, forKey: .xrayRunning)
        singboxRunning = try container.decode(DaemonProcessInfo.self, forKey: .singboxRunning)
        utunInterface = try container.decodeIfPresent(String.self, forKey: .utunInterface)
        conflictingTunnels = try container.decodeIfPresent([String].self, forKey: .conflictingTunnels)
        foreignSystemProxies = try container.decodeIfPresent([String].self, forKey: .foreignSystemProxies)
        conflictingDns = try container.decodeIfPresent([String].self, forKey: .conflictingDns)
        dnsWarnings = try container.decodeIfPresent([String].self, forKey: .dnsWarnings)
        exitIp = try container.decodeIfPresent(String.self, forKey: .exitIp)
        exitLocation = try container.decodeIfPresent(String.self, forKey: .exitLocation)
        relayIp = try container.decodeIfPresent(String.self, forKey: .relayIp)
        activeServerId = try container.decodeIfPresent(String.self, forKey: .activeServerId)
        activeServerName = try container.decodeIfPresent(String.self, forKey: .activeServerName)
        clashApiUrl = try container.decodeIfPresent(String.self, forKey: .clashApiUrl)
        clashApiSecret = try container.decodeIfPresent(String.self, forKey: .clashApiSecret)
        pauseUntil = try container.decodeIfPresent(TimeInterval.self, forKey: .pauseUntil)
        netwatchActive = try container.decodeIfPresent(Bool.self, forKey: .netwatchActive)
            ?? legacy.decodeIfPresent(Bool.self, forKey: .netwatchActive)
        captivePauseActive = try container.decodeIfPresent(Bool.self, forKey: .captivePauseActive)
            ?? legacy.decodeIfPresent(Bool.self, forKey: .captivePauseActive)
    }

    public var hasHardConflicts: Bool {
        !(conflictingTunnels ?? []).isEmpty
            || !(foreignSystemProxies ?? []).isEmpty
            || !(conflictingDns ?? []).isEmpty
    }

    public var conflictSummary: String? {
        var parts: [String] = []
        if let tunnels = conflictingTunnels, !tunnels.isEmpty {
            parts.append("VPN-туннель: \(tunnels.joined(separator: ", "))")
        }
        if let proxies = foreignSystemProxies, !proxies.isEmpty {
            parts.append("Системный прокси: \(proxies.joined(separator: ", "))")
        }
        if let dns = conflictingDns, !dns.isEmpty {
            parts.append("FakeIP DNS: \(dns.joined(separator: ", "))")
        }
        return parts.isEmpty ? nil : parts.joined(separator: " • ")
    }
    
    public static var initial: SystemStatus {
        SystemStatus(
            isProtectionOn: false,
            pfActive: nil,
            utunActive: nil,
            coresAlive: nil,
            pfEnabled: false,
            pfRulesCount: 0,
            pfBlockedPackets: 0,
            xrayRunning: DaemonProcessInfo(running: false, pid: nil, gid: nil, user: nil),
            singboxRunning: DaemonProcessInfo(running: false, pid: nil, gid: nil, user: nil),
            utunInterface: nil,
            conflictingTunnels: nil,
            foreignSystemProxies: nil,
            conflictingDns: nil,
            dnsWarnings: nil,
            exitIp: nil,
            exitLocation: nil,
            relayIp: nil,
            activeServerId: nil,
            activeServerName: nil,
            clashApiUrl: nil,
            clashApiSecret: nil,
            pauseUntil: nil,
            netwatchActive: nil,
            captivePauseActive: nil
        )
    }
}
