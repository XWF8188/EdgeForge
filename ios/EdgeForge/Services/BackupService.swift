import Foundation
import CryptoKit
import CommonCrypto

/// 加密备份与恢复（v0.1.6）：服务器列表 + 设置 + SSH 密码/私钥/
/// 私钥口令 + 已信任 host key，整体 JSON 后用口令派生密钥
/// AES-GCM 加密导出，明文绝不落盘/导出。文件格式 JSON 信封：
/// {format, version, kdf, iterations, salt, nonce, ciphertext}
/// 均为 base64（iterations 为数字）。文件头参数（format/version/
/// kdf/iterations/salt/nonce）拼成 AAD 绑进 AES-GCM，改任一参数
/// 都会认证失败。盐每份随机 32 字节、nonce 每份随机 12 字节
/// 不重用。口令错误与文件结构损坏分开报错，均不覆盖现有数据。
/// 含已信任 host key 指纹（公钥），恢复后指纹核对口径不变。
/// 恢复不是真原子（Keychain/UserDefaults 无跨存储事务）：
/// 覆盖前先快照现有服务器/凭据/设置/host key，逐项写入并
/// 逐项读回核对，任一项失败即按快照回滚并报错；只有全部
/// 核对通过才报恢复成功，绝不部分覆盖还报成功。
/// hostKeys 键用结构化编码（HostKeyStore.structuredKey，
/// 长度前缀无歧义，IPv6 host 不与别的 host+port 碰撞）；
/// 旧备份的 "host:port" 键恢复时仍兼容解析并归一。
/// payload 全字段有数量/长度上限，恶意备份在覆盖前拦截；
/// PBKDF2 派生走后台任务（encryptAsync/decryptAsync），
/// 不阻塞主线程界面。
enum BackupService {
    static let formatName = "edgeforge-backup"
    static let formatVersion = 1
    static let iterations = 600_000

    struct Payload: Codable, Sendable {
        var appVersion: String
        var exportedAt: String
        var servers: [ServerProfile]
        var credentials: [String: Credential]
        var settings: [String: String]
        var hostKeys: [String: String]
    }

    struct Credential: Codable, Sendable {
        var password: String?
        var privateKey: String?
        var passphrase: String?
    }

    private struct Envelope: Codable {
        var format: String
        var version: Int
        var kdf: String
        var iterations: Int
        var salt: String
        var nonce: String
        var ciphertext: String
    }

    /// 恢复逐项核对通过后的报告（计数均为已读回核对的项数）。
    struct RestoreReport: Equatable {
        var serverCount: Int
        var credentialCount: Int
        var settingCount: Int
        var hostKeyCount: Int
    }

    enum BackupError: LocalizedError, Equatable {
        case emptyPassphrase
        case wrongPassphrase
        case corruptFile
        case invalidPayload
        case notBackupFile
        case unsupportedVersion(Int)
        /// 恢复中途失败：已按快照回滚（rolledBack=true）或
        /// 回滚也未完全成功（false，附未恢复项说明）。
        case restoreFailed(detail: String, rolledBack: Bool)

        var errorDescription: String? {
            switch self {
            case .emptyPassphrase:
                return "口令不能为空"
            case .wrongPassphrase:
                return "口令错误（或密文/文件头被篡改），未恢复任何数据"
            case .corruptFile:
                return "备份文件已损坏或参数不合法，未恢复任何数据"
            case .invalidPayload:
                return "备份内容校验不通过，未恢复任何数据，现有数据未动"
            case .notBackupFile:
                return "这不是 EdgeForge 备份文件"
            case .unsupportedVersion(let version):
                return "备份格式版本 \(version) 不受支持，请升级 App 后再恢复"
            case .restoreFailed(let detail, let rolledBack):
                return rolledBack
                    ? "恢复失败（\(detail)），已回滚到恢复前的数据，未报成功"
                    : "恢复失败（\(detail)），且回滚未完全成功，"
                        + "请检查服务器列表与凭据后再试"
            }
        }
    }

    /// payload 校验上限（导出/恢复同一口径）：防恶意备份用
    /// 超量服务器/超长凭据卡死恢复或撑爆 Keychain。
    enum Limits {
        static let maxServers = 500
        static let maxCredentials = 500
        static let maxPasswordCharacters = 4_096
        static let maxPrivateKeyCharacters = 65_536
        static let maxPassphraseCharacters = 4_096
        static let maxSettings = 64
        static let maxSettingValueCharacters = 4_096
        static let maxHostKeys = 500
        static let maxHostKeyValueCharacters = 8_192
        static let maxPassphraseUTF8Bytes = 4_096
        static let maxFileBytes = 10 * 1024 * 1024
        static let maxPlainBytes = 8 * 1024 * 1024
    }

    /// 备份包含的设置键（字符串/布尔统一存字符串）。
    static let settingKeys = [
        "scan.domain", "scan.isp", "scan.ipv6",
        "relay.listenPort", "relay.target", "relay.targetPort",
        "datacenter.dmitExpanded", "datacenter.rackNerdExpanded",
        "datacenter.bandwagonExpanded", "datacenter.vultrExpanded",
        "datacenter.hetznerExpanded",
    ]

    /// 布尔型设置键（其余为字符串）。旧备份里布尔可能被
    /// String(describing: NSNumber) 存成 "1"/"0"，恢复时归一。
    static let boolSettingKeys: Set<String> = [
        "scan.ipv6", "datacenter.dmitExpanded",
        "datacenter.rackNerdExpanded", "datacenter.bandwagonExpanded",
        "datacenter.vultrExpanded", "datacenter.hetznerExpanded",
    ]

    /// UserDefaults 值规范字符串：布尔 NSNumber 归一为
    /// "true"/"false"（String(describing:) 会得到 "1"/"0"，
    /// 写回布尔键会变字符串、读回核对也会假通过）。
    static func canonicalSettingString(_ object: Any) -> String {
        if let number = object as? NSNumber,
           CFGetTypeID(number as CFTypeRef) == CFBooleanGetTypeID() {
            return number.boolValue ? "true" : "false"
        }
        return String(describing: object)
    }

    /// 备份里的设置值归一：布尔键的旧 "1"/"0" 转 "true"/"false"。
    static func normalizedSettingValue(key: String,
                                       value: String?) -> String? {
        guard let value, boolSettingKeys.contains(key) else { return value }
        if value == "1" { return "true" }
        if value == "0" { return "false" }
        return value
    }

    @MainActor
    static func makePayload(servers: [ServerProfile]) -> Payload {
        var credentials: [String: Credential] = [:]
        for server in servers {
            let credential = Credential(
                password: KeychainStore.password(for: server.id),
                privateKey: KeychainStore.privateKey(for: server.id),
                passphrase: KeychainStore.privateKeyPassphrase(for: server.id))
            if credential.password != nil || credential.privateKey != nil
                || credential.passphrase != nil {
                credentials[server.id.uuidString] = credential
            }
        }
        var settings: [String: String] = [:]
        for key in settingKeys {
            if let value = UserDefaults.standard.object(forKey: key) {
                settings[key] = canonicalSettingString(value)
            }
        }
        if let appearance = UserDefaults.standard.string(
            forKey: AppConfig.appearanceStorageKey) {
            settings[AppConfig.appearanceStorageKey] = appearance
        }
        var hostKeys: [String: String] = [:]
        for server in servers {
            if let key = HostKeyStore.storedKey(host: server.host,
                                                port: server.port) {
                hostKeys[HostKeyStore.structuredKey(
                    host: server.host, port: server.port)] = key
            }
        }
        let formatter = ISO8601DateFormatter()
        return Payload(appVersion: AppConfig.version,
                       exportedAt: formatter.string(from: Date()),
                       servers: servers, credentials: credentials,
                       settings: settings, hostKeys: hostKeys)
    }

    /// AAD：文件头参数规范拼接，绑进 GCM 认证。
    private static func aad(format: String, version: Int, kdf: String,
                            iterations: Int, salt: String,
                            nonce: String) -> Data {
        Data([format, String(version), kdf, String(iterations),
              salt, nonce].joined(separator: "|").utf8)
    }

    /// 后台加密：PBKDF2 60 万次不在主线程跑，界面不卡。
    static func encryptAsync(payload: Payload,
                             passphrase: String) async throws -> Data {
        try await Task.detached(priority: .userInitiated) {
            try encrypt(payload: payload, passphrase: passphrase)
        }.value
    }

    /// 后台解密：同上，口令错误/损坏仍分开报错。
    static func decryptAsync(data: Data,
                             passphrase: String) async throws -> Payload {
        try await Task.detached(priority: .userInitiated) {
            try decrypt(data: data, passphrase: passphrase)
        }.value
    }

    static func encrypt(payload: Payload, passphrase: String) throws -> Data {
        guard !passphrase.isEmpty else { throw BackupError.emptyPassphrase }
        guard passphrase.utf8.count <= Limits.maxPassphraseUTF8Bytes else {
            throw BackupError.corruptFile
        }
        try validate(payload: payload)
        let plain = try JSONEncoder().encode(payload)
        guard plain.count <= Limits.maxPlainBytes else {
            throw BackupError.invalidPayload
        }
        var salt = Data(count: 32)
        var nonceBytes = Data(count: 12)
        let saltStatus = salt.withUnsafeMutableBytes {
            SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!)
        }
        let nonceStatus = nonceBytes.withUnsafeMutableBytes {
            SecRandomCopyBytes(kSecRandomDefault, 12, $0.baseAddress!)
        }
        guard saltStatus == errSecSuccess,
              nonceStatus == errSecSuccess,
              let nonce = try? AES.GCM.Nonce(data: nonceBytes) else {
            throw BackupError.corruptFile
        }
        let key = try deriveKey(passphrase: passphrase, salt: salt,
                                iterations: iterations)
        let saltB64 = salt.base64EncodedString()
        let nonceB64 = nonceBytes.base64EncodedString()
        let sealed = try AES.GCM.seal(
            plain, using: key, nonce: nonce,
            authenticating: aad(format: formatName, version: formatVersion,
                                kdf: "PBKDF2-HMAC-SHA256",
                                iterations: iterations,
                                salt: saltB64, nonce: nonceB64))
        // ciphertext 存密文+tag（nonce 单独存文件头）。
        let envelope = Envelope(
            format: formatName, version: formatVersion,
            kdf: "PBKDF2-HMAC-SHA256", iterations: iterations,
            salt: saltB64, nonce: nonceB64,
            ciphertext: (sealed.ciphertext + sealed.tag)
                .base64EncodedString())
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(envelope)
    }

    static func decrypt(data: Data, passphrase: String) throws -> Payload {
        guard !passphrase.isEmpty else { throw BackupError.emptyPassphrase }
        guard passphrase.utf8.count <= Limits.maxPassphraseUTF8Bytes else {
            throw BackupError.corruptFile
        }
        // 大小上限先于 JSON 解码：超大文件不整份进解码器
        guard data.count <= Limits.maxFileBytes else {
            throw BackupError.corruptFile
        }
        guard let envelope = try? JSONDecoder().decode(Envelope.self,
                                                       from: data),
              envelope.format == formatName else {
            throw BackupError.notBackupFile
        }
        guard envelope.version == formatVersion else {
            throw BackupError.unsupportedVersion(envelope.version)
        }
        // 结构/参数校验（损坏类）：与口令错误分开报。上下限防
        // 恶意备份用超大 iterations/盐/密文卡死 KDF 或内存
        // （Wayne 审查边界）。
        guard envelope.kdf == "PBKDF2-HMAC-SHA256",
              (100_000...2_000_000).contains(envelope.iterations),
              envelope.salt.count <= 128,
              let salt = Data(base64Encoded: envelope.salt),
              (16...64).contains(salt.count),
              envelope.nonce.count <= 64,
              let nonceBytes = Data(base64Encoded: envelope.nonce),
              nonceBytes.count == 12,
              let nonce = try? AES.GCM.Nonce(data: nonceBytes),
              envelope.ciphertext.count <= 12 * 1024 * 1024,
              let combined = Data(base64Encoded: envelope.ciphertext),
              combined.count > 16,
              combined.count <= Limits.maxPlainBytes + 16 else {
            throw BackupError.corruptFile
        }
        let key = try deriveKey(passphrase: passphrase, salt: salt,
                                iterations: envelope.iterations)
        let plain: Data
        do {
            let box = try AES.GCM.SealedBox(
                nonce: nonce,
                ciphertext: combined.dropLast(16),
                tag: combined.suffix(16))
            plain = try AES.GCM.open(
                box, using: key,
                authenticating: aad(format: envelope.format,
                                    version: envelope.version,
                                    kdf: envelope.kdf,
                                    iterations: envelope.iterations,
                                    salt: envelope.salt,
                                    nonce: envelope.nonce))
        } catch {
            // GCM 认证失败：口令错，或密文/文件头被篡改（二者
            // 密码学上不可区分，如实写明）。
            throw BackupError.wrongPassphrase
        }
        guard plain.count <= Limits.maxPlainBytes,
              let payload = try? JSONDecoder().decode(Payload.self,
                                                      from: plain) else {
            throw BackupError.corruptFile
        }
        // 恢复前完整校验：坏备份在覆盖前就拦下，不毁现有数据。
        try validate(payload: payload)
        return payload
    }

    /// 恢复前完整校验 payload：数量/长度上限、服务器字段合法、
    /// id 不重复、凭据只对应存在的服务器且字段不超长、设置键
    /// 在白名单内且值不超长、host key 键可解析（结构化或旧
    /// "host:port"）且归一后不重复、公钥不超长。
    static func validate(payload: Payload) throws {
        guard payload.appVersion.count <= 64,
              payload.exportedAt.count <= 64,
              payload.servers.count <= Limits.maxServers,
              payload.credentials.count <= Limits.maxCredentials,
              payload.settings.count <= Limits.maxSettings,
              payload.hostKeys.count <= Limits.maxHostKeys else {
            throw BackupError.invalidPayload
        }
        var ids = Set<UUID>()
        for server in payload.servers {
            guard ids.insert(server.id).inserted,
                  server.validationError == nil else {
                throw BackupError.invalidPayload
            }
        }
        for (key, credential) in payload.credentials {
            guard let id = UUID(uuidString: key), ids.contains(id),
                  (credential.password?.count ?? 0)
                      <= Limits.maxPasswordCharacters,
                  (credential.privateKey?.count ?? 0)
                      <= Limits.maxPrivateKeyCharacters,
                  (credential.passphrase?.count ?? 0)
                      <= Limits.maxPassphraseCharacters else {
                throw BackupError.invalidPayload
            }
        }
        let allowedSettings = Set(settingKeys + [AppConfig.appearanceStorageKey])
        for (key, value) in payload.settings {
            guard allowedSettings.contains(key),
                  value.count <= Limits.maxSettingValueCharacters else {
                throw BackupError.invalidPayload
            }
        }
        var normalizedAddresses = Set<String>()
        for (address, publicKey) in payload.hostKeys {
            guard let parsed = parseHostKeyKey(address),
                  !publicKey.isEmpty,
                  publicKey.count <= Limits.maxHostKeyValueCharacters,
                  normalizedAddresses.insert(HostKeyStore.structuredKey(
                      host: parsed.host, port: parsed.port)).inserted else {
                throw BackupError.invalidPayload
            }
        }
    }

    /// hostKeys 键归一为结构化键字典（旧 "host:port" 键兼容）；
    /// 调用前须 validate 通过（归一后无重复）。
    static func normalizedHostKeys(
        _ hostKeys: [String: String]
    ) -> [String: String] {
        var normalized: [String: String] = [:]
        for (address, publicKey) in hostKeys {
            if let parsed = parseHostKeyKey(address) {
                normalized[HostKeyStore.structuredKey(
                    host: parsed.host, port: parsed.port)] = publicKey
            }
        }
        return normalized
    }

    /// 解析 hostKeys 键：结构化键优先，旧 "host:port" 兼容。
    static func parseHostKeyKey(_ key: String)
        -> (host: String, port: Int)? {
        if let structured = HostKeyStore.parseStructuredKey(key) {
            return structured
        }
        return parseHostKeyAddress(key)
    }

    /// PBKDF2-HMAC-SHA256 派生 32 字节密钥。
    private static func deriveKey(passphrase: String, salt: Data,
                                  iterations: Int) throws -> SymmetricKey {
        var derived = Data(count: 32)
        let passwordBytes = passphrase.utf8.map { Int8(bitPattern: $0) }
        let status = derived.withUnsafeMutableBytes { derivedBuffer in
            salt.withUnsafeBytes { saltBuffer in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    passwordBytes, passwordBytes.count,
                    saltBuffer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    UInt32(iterations),
                    derivedBuffer.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    32)
            }
        }
        guard status == kCCSuccess else {
            throw BackupError.corruptFile
        }
        return SymmetricKey(data: derived)
    }

    /// host key 地址 "host:port" 解析：以最后一个冒号分端口，
    /// IPv6 host 本身含冒号也能解析（旧 split 写法会误判非法）。
    static func parseHostKeyAddress(_ address: String)
        -> (host: String, port: Int)? {
        guard let colon = address.lastIndex(of: ":") else { return nil }
        let host = String(address[..<colon])
        let portText = String(address[address.index(after: colon)...])
        guard !host.isEmpty, host.count <= 253,
              !host.contains(where: { $0.isWhitespace }),
              !portText.isEmpty,
              portText.allSatisfy({ $0.isNumber }),
              let port = Int(portText),
              (1...65535).contains(port) else { return nil }
        return (host, port)
    }

    /// 恢复前快照：服务器列表、相关 id 的全部凭据、备份涉及
    /// 的设置键现值、相关地址的 host key 现值。nil 表示原本
    /// 不存在，回滚时删除而非写空。
    private struct Snapshot {
        var servers: [ServerProfile]
        var credentials: [UUID: Credential]
        var settings: [String: String?]
        var hostKeys: [String: String?]
    }

    @MainActor
    private static func snapshot(payload: Payload,
                                 serverStore: ServerStore) -> Snapshot {
        var credentials: [UUID: Credential] = [:]
        let ids = Set(serverStore.servers.map(\.id) + payload.servers.map(\.id))
        for id in ids {
            credentials[id] = Credential(
                password: KeychainStore.password(for: id),
                privateKey: KeychainStore.privateKey(for: id),
                passphrase: KeychainStore.privateKeyPassphrase(for: id))
        }
        var settings: [String: String?] = [:]
        for key in Set(settingKeys + [AppConfig.appearanceStorageKey]
                       + Array(payload.settings.keys)) {
            // updateValue 保住显式 nil（原本不存在），直接下标
            // 赋 nil 会删键、快照就漏了回滚要删的项
            settings.updateValue(
                UserDefaults.standard.object(forKey: key)
                    .map { canonicalSettingString($0) },
                forKey: key)
        }
        var hostKeys: [String: String?] = [:]
        var addresses = Set(normalizedHostKeys(payload.hostKeys).keys)
        for server in serverStore.servers + payload.servers {
            addresses.insert(HostKeyStore.structuredKey(
                host: server.host, port: server.port))
        }
        for address in addresses {
            if let parsed = parseHostKeyKey(address) {
                hostKeys.updateValue(
                    HostKeyStore.storedKey(host: parsed.host,
                                           port: parsed.port),
                    forKey: address)
            }
        }
        return Snapshot(servers: serverStore.servers,
                        credentials: credentials, settings: settings,
                        hostKeys: hostKeys)
    }

    /// 写一项凭据字段并读回核对；期望 nil 表示必须已删除。
    private static func writeCredential(
        _ value: String?, for id: UUID,
        save: (String, UUID) -> Bool,
        read: (UUID) -> String?) -> Bool {
        if let value {
            guard save(value, id) else { return false }
        } else {
            guard save("", id) else { return false }
        }
        return read(id) == value
    }

    /// 按快照回滚并逐项核对；返回未恢复干净的项说明（空=干净）。
    @MainActor
    private static func rollback(_ snapshot: Snapshot,
                                 serverStore: ServerStore) -> [String] {
        var problems: [String] = []
        serverStore.replaceAll(snapshot.servers)
        if serverStore.servers != snapshot.servers
            || persistedServers() != snapshot.servers {
            problems.append("服务器列表")
        }
        for (id, credential) in snapshot.credentials {
            let ok = writeCredential(credential.password, for: id,
                                     save: KeychainStore.savePassword,
                                     read: KeychainStore.password)
                && writeCredential(credential.privateKey, for: id,
                                   save: KeychainStore.savePrivateKey,
                                   read: KeychainStore.privateKey)
                && writeCredential(credential.passphrase, for: id,
                                   save: KeychainStore.savePrivateKeyPassphrase,
                                   read: KeychainStore.privateKeyPassphrase)
            if !ok { problems.append("服务器 \(id.uuidString) 的凭据") }
        }
        for (key, value) in snapshot.settings {
            writeSetting(key: key, value: value)
            let now = UserDefaults.standard.object(forKey: key)
                .map { canonicalSettingString($0) }
            if now != value { problems.append("设置 \(key)") }
        }
        for (address, publicKey) in snapshot.hostKeys {
            guard let parsed = parseHostKeyKey(address) else { continue }
            if let publicKey {
                HostKeyStore.store(publicKey, host: parsed.host,
                                   port: parsed.port)
            } else {
                HostKeyStore.forget(host: parsed.host, port: parsed.port)
            }
            if HostKeyStore.storedKey(host: parsed.host,
                                      port: parsed.port) != publicKey {
                problems.append("host key \(address)")
            }
        }
        SSHPrivateKeyParser.clearCache()
        KeychainStore.invalidatePresenceCache()
        return problems
    }

    private static func writeSetting(key: String, value: String?) {
        guard let value else {
            UserDefaults.standard.removeObject(forKey: key)
            return
        }
        if value == "true" || value == "false" {
            UserDefaults.standard.set(value == "true", forKey: key)
        } else {
            UserDefaults.standard.set(value, forKey: key)
        }
    }

    /// UserDefaults 里实际持久化的服务器列表（核对落盘，
    /// 不只看内存里的 @Published）。
    private static func persistedServers() -> [ServerProfile]? {
        guard let data = UserDefaults.standard.data(
            forKey: ServerStore.defaultsKey) else { return nil }
        return try? JSONDecoder().decode([ServerProfile].self, from: data)
    }

    /// 应用恢复：快照 → 逐项覆盖并读回核对 → 全部通过才
    /// 返回报告；任一项失败按快照回滚并抛错，不报成功。
    /// 调用前必须已二次确认。
    @MainActor
    static func apply(payload: Payload,
                      serverStore: ServerStore) throws -> RestoreReport {
        try validate(payload: payload)
        let snapshot = snapshot(payload: payload, serverStore: serverStore)

        @MainActor func fail(_ detail: String) -> BackupError {
            let problems = rollback(snapshot, serverStore: serverStore)
            return .restoreFailed(
                detail: problems.isEmpty
                    ? detail
                    : detail + "；回滚未恢复项：" + problems.joined(separator: "、"),
                rolledBack: problems.isEmpty)
        }

        // 服务器列表：内存与落盘都核对
        serverStore.replaceAll(payload.servers)
        guard serverStore.servers == payload.servers,
              persistedServers() == payload.servers else {
            throw fail("服务器列表写入/落盘核对失败")
        }

        // 凭据：快照涉及的每个 id 都按备份口径写（备份无此
        // 服务器或字段为空 = 删除），逐字段读回核对
        var credentialCount = 0
        for id in snapshot.credentials.keys {
            let credential = payload.credentials[id.uuidString]
            let ok = writeCredential(credential?.password, for: id,
                                     save: KeychainStore.savePassword,
                                     read: KeychainStore.password)
                && writeCredential(credential?.privateKey, for: id,
                                   save: KeychainStore.savePrivateKey,
                                   read: KeychainStore.privateKey)
                && writeCredential(credential?.passphrase, for: id,
                                   save: KeychainStore.savePrivateKeyPassphrase,
                                   read: KeychainStore.privateKeyPassphrase)
            guard ok else {
                throw fail("SSH 凭据写入/读回核对失败")
            }
            if credential != nil { credentialCount += 1 }
        }

        // 设置：备份有的写、备份没有的快照键恢复原值不动？
        // 覆盖恢复口径：备份未含的设置键删除（与导出时
        // 「无值不入备份」对应），逐键读回核对。
        for key in snapshot.settings.keys {
            let value = normalizedSettingValue(
                key: key, value: payload.settings[key])
            writeSetting(key: key, value: value)
            let now = UserDefaults.standard.object(forKey: key)
                .map { canonicalSettingString($0) }
            guard now == value else {
                throw fail("设置 \(key) 写入/读回核对失败")
            }
        }

        // host key：快照涉及地址按备份口径写/删，逐项读回；
        // 备份服务器地址若备份未含 host key，删除旧记录，
        // 不让旧指纹冒充恢复后的信任。备份键先归一结构化，
        // 旧 "host:port" 键与快照结构化地址对得上。
        let payloadHostKeys = normalizedHostKeys(payload.hostKeys)
        for address in snapshot.hostKeys.keys {
            guard let parsed = parseHostKeyKey(address) else {
                throw fail("host key 地址 \(address) 无法解析")
            }
            let expected = payloadHostKeys[address]
            if let expected {
                HostKeyStore.store(expected, host: parsed.host,
                                   port: parsed.port)
            } else {
                HostKeyStore.forget(host: parsed.host, port: parsed.port)
            }
            guard HostKeyStore.storedKey(host: parsed.host,
                                         port: parsed.port) == expected else {
                throw fail("host key \(address) 写入/读回核对失败")
            }
        }

        SSHPrivateKeyParser.clearCache()
        KeychainStore.invalidatePresenceCache()
        return RestoreReport(serverCount: payload.servers.count,
                             credentialCount: credentialCount,
                             settingCount: payload.settings.count,
                             hostKeyCount: payload.hostKeys.count)
    }
}
