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
            netwatchActive: nil
        )
    }
}
