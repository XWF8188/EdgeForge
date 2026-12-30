import Foundation
import Security

/// 轻量 Keychain 封装：SSH 密码/私钥/私钥口令分 service 存。
/// 凭据只存在手机 Keychain 里，不进 UserDefaults/JSON、不上传任何地方。
/// （自 ArgoSSH 同名文件裁剪移植：去掉 AI/MCP 凭据，service 改本 App 前缀。）
enum KeychainStore {
    /// 凭据存在性布尔（界面 body 只读缓存，不在每次渲染时
    /// 读 Keychain 解密整把私钥判空）。缓存由 save/delete
    /// 同步维护；首次查询才真正读一次 Keychain。
    struct CredentialPresence: Equatable {
        var hasPassword = false
        var hasPrivateKey = false
        var hasPassphrase = false
    }

    private static let presenceLock = NSLock()
    private static var presenceCache: [UUID: CredentialPresence] = [:]

    static func presence(for serverID: UUID) -> CredentialPresence {
        presenceLock.lock()
        if let cached = presenceCache[serverID] {
            presenceLock.unlock()
            return cached
        }
        presenceLock.unlock()
        let presence = CredentialPresence(
            hasPassword: !(password(for: serverID) ?? "").isEmpty,
            hasPrivateKey: !(privateKey(for: serverID) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
            hasPassphrase: !(privateKeyPassphrase(for: serverID) ?? "")
                .isEmpty)
        presenceLock.lock()
        presenceCache[serverID] = presence
        presenceLock.unlock()
        return presence
    }

    /// 凭据在别处被改（备份恢复等）后失效缓存，下次查询重读。
    static func invalidatePresenceCache() {
        presenceLock.lock()
        presenceCache.removeAll()
        presenceLock.unlock()
    }

    private static func updatePresence(
        _ serverID: UUID, _ mutate: (inout CredentialPresence) -> Void
    ) {
        presenceLock.lock()
        // 缓存不存在时不凭单字段写入拼凑整组布尔（其余字段
        // 未知，拼出的 false 会误报未存）；留空待下次查询全读。
        if var presence = presenceCache[serverID] {
            mutate(&presence)
            presenceCache[serverID] = presence
        }
        presenceLock.unlock()
    }

    private static let service = "com.weibreeze.edgeforge.ssh-password"
    private static let privateKeyService = "com.weibreeze.edgeforge.ssh-private-key"
    private static let passphraseService = "com.weibreeze.edgeforge.ssh-private-key-passphrase"

    @discardableResult
    static func savePassword(_ password: String, for serverID: UUID) -> Bool {
        let ok = save(password, service: service,
                      account: serverID.uuidString)
        if ok {
            updatePresence(serverID) { $0.hasPassword = !password.isEmpty }
        }
        return ok
    }

    static func password(for serverID: UUID) -> String? {
        read(service: service, account: serverID.uuidString)
    }

    @discardableResult
    static func savePrivateKey(_ privateKey: String, for serverID: UUID) -> Bool {
        let ok = save(privateKey, service: privateKeyService,
                      account: serverID.uuidString)
        if ok {
            updatePresence(serverID) {
                $0.hasPrivateKey = !privateKey
                    .trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            }
        }
        return ok
    }

    static func privateKey(for serverID: UUID) -> String? {
        read(service: privateKeyService, account: serverID.uuidString)
    }

    @discardableResult
    static func savePrivateKeyPassphrase(_ passphrase: String, for serverID: UUID) -> Bool {
        let ok = save(passphrase, service: passphraseService,
                      account: serverID.uuidString)
        if ok {
            updatePresence(serverID) { $0.hasPassphrase = !passphrase.isEmpty }
        }
        return ok
    }

    static func privateKeyPassphrase(for serverID: UUID) -> String? {
        read(service: passphraseService, account: serverID.uuidString)
    }

    /// 删除一台服务器的全部 SSH 凭据（删服务器时调用）。
    @discardableResult
    static func deleteSSHCredentials(for serverID: UUID) -> Bool {
        let passwordDeleted = delete(service: service, account: serverID.uuidString)
        let keyDeleted = delete(service: privateKeyService, account: serverID.uuidString)
        let passphraseDeleted = delete(service: passphraseService,
                                       account: serverID.uuidString)
        if passwordDeleted && keyDeleted && passphraseDeleted {
            updatePresence(serverID) { $0 = CredentialPresence() }
        }
        return passwordDeleted && keyDeleted && passphraseDeleted
    }

    // MARK: - 通用读写（空值=删除）

    /// 先 Update 后 Add：旧值在新值写入成功前始终保留，
    /// Add 失败时旧凭据不会跟着一起丢。
    @discardableResult
    private static func save(_ value: String, service: String, account: String) -> Bool {
        if value.isEmpty {
            return delete(service: service, account: account)
        }
        guard let data = value.data(using: .utf8) else { return false }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary,
                                         attributes as CFDictionary)
        if updateStatus == errSecSuccess { return true }
        guard updateStatus == errSecItemNotFound else { return false }
        var addQuery = query
        for (key, attribute) in attributes { addQuery[key] = attribute }
        return SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess
    }

    private static func read(service: String, account: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    @discardableResult
    private static func delete(service: String, account: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}
