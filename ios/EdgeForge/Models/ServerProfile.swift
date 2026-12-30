import Foundation

/// SSH 登录优先顺序：密码与私钥可同时保存，第一种被拒绝后自动回退第二种。
/// （自 ArgoSSH 同名模型裁剪移植，去掉预设相关逻辑。）
enum SSHAuthPriority: String, Codable, CaseIterable, Equatable, Hashable, Sendable {
    case privateKeyFirst
    case passwordFirst

    var displayName: String {
        switch self {
        case .privateKeyFirst: return "私钥优先"
        case .passwordFirst: return "密码优先"
        }
    }
}

/// 一台入口机/VPS 的 SSH 连接信息。密码/私钥/口令不放在这里，
/// 单独存 Keychain（见 KeychainStore），UserDefaults 里只有本结构体。
struct ServerProfile: Identifiable, Equatable, Hashable, Codable, Sendable {
    var id: UUID = UUID()
    var name: String = ""
    var host: String = ""
    var port: Int = 22
    var username: String = "root"
    var authPriority: SSHAuthPriority = .privateKeyFirst

    var displayName: String {
        name.trimmingCharacters(in: .whitespaces).isEmpty ? host : name
    }

    /// 表单校验，返回中文错误提示；nil 表示没问题。
    var validationError: String? {
        let trimmedHost = host.trimmingCharacters(in: .whitespaces)
        if trimmedHost.isEmpty {
            return "主机地址不能为空"
        }
        if trimmedHost.count > 253 {
            return "主机地址过长（只填 IP 或域名）"
        }
        if trimmedHost.contains(where: { $0.isWhitespace }) {
            return "主机地址不能带空格（只填 IP 或域名）"
        }
        // 白名单：域名/IP/IPv6（含方括号与 zone id 的 %），
        // 其余字符（路径、引号、控制符）一律拒绝，备份恢复
        // 校验也走同一口径，恶意备份塞不进奇怪 host。
        let hostAllowed = CharacterSet.alphanumerics
            .union(CharacterSet(charactersIn: ".-_:[]%"))
        if !trimmedHost.unicodeScalars.allSatisfy(
            { hostAllowed.contains($0) }) {
            return "主机地址含非法字符（只填 IP 或域名）"
        }
        if name.count > 128 {
            return "名称过长"
        }
        let trimmedUsername = username.trimmingCharacters(in: .whitespaces)
        if trimmedUsername.isEmpty {
            return "用户名不能为空"
        }
        if trimmedUsername.count > 64
            || trimmedUsername.contains(where: { $0.isWhitespace }) {
            return "用户名不合法"
        }
        if !(1...65535).contains(port) {
            return "SSH 端口须为 1-65535"
        }
        return nil
    }
}

/// 服务器列表的本地存储：UserDefaults 存 Codable JSON，不含任何凭据。
@MainActor
final class ServerStore: ObservableObject {
    @Published private(set) var servers: [ServerProfile] = []

    static let defaultsKey = "servers.v1"

    init() {
        load()
    }

    func add(_ server: ServerProfile) {
        servers.append(server)
        save()
    }

    func update(_ server: ServerProfile) {
        guard let index = servers.firstIndex(where: { $0.id == server.id }) else { return }
        let old = servers[index]
        servers[index] = server
        // 地址变了 = 换了一台逻辑服务器，旧 host key 指纹不能留着
        // 让新地址冒充已信任（或反过来误报指纹变更）；还有别的条目
        // 指向旧地址时指纹归它继续用，不误删。
        let addressChanged = Self.normalizedHost(old.host) != Self.normalizedHost(server.host)
            || old.port != server.port
        if addressChanged, !servers.contains(where: {
            $0.id != server.id
                && Self.normalizedHost($0.host) == Self.normalizedHost(old.host)
                && $0.port == old.port
        }) {
            HostKeyStore.forget(host: old.host, port: old.port)
        }
        save()
    }

    func delete(_ server: ServerProfile) {
        let stored = servers.first { $0.id == server.id } ?? server
        servers.removeAll { $0.id == server.id }
        KeychainStore.deleteSSHCredentials(for: server.id)
        SSHPrivateKeyParser.clearCache()
        if !servers.contains(where: {
            Self.normalizedHost($0.host) == Self.normalizedHost(stored.host)
                && $0.port == stored.port
        }) {
            HostKeyStore.forget(host: stored.host, port: stored.port)
        }
        save()
    }

    /// 备份恢复：整表替换（凭据由 BackupService 另行处理）。
    func replaceAll(_ newServers: [ServerProfile]) {
        servers = newServers
        save()
    }

    private static func normalizedHost(_ host: String) -> String {
        host.trimmingCharacters(in: .whitespaces).lowercased()
    }

    private func load() {
        guard let data = UserDefaults.standard.data(forKey: Self.defaultsKey),
              let decoded = try? JSONDecoder().decode([ServerProfile].self, from: data) else {
            servers = []
            return
        }
        servers = decoded
    }

    private func save() {
        guard let data = try? JSONEncoder().encode(servers) else { return }
        UserDefaults.standard.set(data, forKey: Self.defaultsKey)
    }
}
