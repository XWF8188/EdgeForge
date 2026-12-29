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
enum BackupService {
    static let formatName = "edgeforge-backup"
    static let formatVersion = 1
    static let iterations = 600_000

    struct Payload: Codable {
        var appVersion: String
        var exportedAt: String
        var servers: [ServerProfile]
        var credentials: [String: Credential]
        var settings: [String: String]
        var hostKeys: [String: String]
    }

    struct Credential: Codable {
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

    enum BackupError: LocalizedError, Equatable {
        case emptyPassphrase
        case wrongPassphrase
        case corruptFile
        case invalidPayload
        case notBackupFile
        case unsupportedVersion(Int)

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
            }
        }
    }

    /// 备份包含的设置键（字符串/布尔统一存字符串）。
    static let settingKeys = [
        "scan.domain", "scan.isp", "scan.ipv6",
        "relay.listenPort", "relay.target", "relay.targetPort",
        "datacenter.dmitExpanded", "datacenter.rackNerdExpanded",
        "datacenter.bandwagonExpanded", "datacenter.vultrExpanded",
        "datacenter.hetznerExpanded",
    ]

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
                settings[key] = String(describing: value)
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
                hostKeys["\(server.host.lowercased()):\(server.port)"] = key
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

    static func encrypt(payload: Payload, passphrase: String) throws -> Data {
        guard !passphrase.isEmpty else { throw BackupError.emptyPassphrase }
        try validate(payload: payload)
        let plain = try JSONEncoder().encode(payload)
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
        guard data.count <= 10 * 1024 * 1024,
              envelope.kdf == "PBKDF2-HMAC-SHA256",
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
              combined.count <= 8 * 1024 * 1024 else {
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
        guard let payload = try? JSONDecoder().decode(Payload.self,
                                                      from: plain) else {
            throw BackupError.corruptFile
        }
        // 恢复前完整校验：坏备份在覆盖前就拦下，不毁现有数据。
        try validate(payload: payload)
        return payload
    }

    /// 恢复前完整校验 payload：服务器字段合法、id 不重复、凭据
    /// 只对应存在的服务器、设置键在白名单内、host key 地址可解析。
    static func validate(payload: Payload) throws {
        var ids = Set<UUID>()
        for server in payload.servers {
            guard ids.insert(server.id).inserted,
                  server.validationError == nil else {
                throw BackupError.invalidPayload
            }
        }
        for key in payload.credentials.keys
        where UUID(uuidString: key).map({ !ids.contains($0) }) ?? true {
            throw BackupError.invalidPayload
        }
        let allowedSettings = Set(settingKeys + [AppConfig.appearanceStorageKey])
        for key in payload.settings.keys where !allowedSettings.contains(key) {
            throw BackupError.invalidPayload
        }
        for (address, publicKey) in payload.hostKeys {
            let parts = address.split(separator: ":")
            guard parts.count == 2, let port = Int(parts[1]),
                  (1...65535).contains(port), !publicKey.isEmpty else {
                throw BackupError.invalidPayload
            }
        }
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

    /// 应用恢复：覆盖服务器列表与凭据、设置、host key。
    /// 调用前必须已二次确认；旧服务器凭据先清再写新。
    @MainActor
    static func apply(payload: Payload, serverStore: ServerStore) {
        for old in serverStore.servers {
            KeychainStore.deleteSSHCredentials(for: old.id)
            HostKeyStore.forget(host: old.host, port: old.port)
        }
        serverStore.replaceAll(payload.servers)
        for server in payload.servers {
            guard let credential = payload.credentials[server.id.uuidString]
            else { continue }
            if let password = credential.password {
                KeychainStore.savePassword(password, for: server.id)
            }
            if let privateKey = credential.privateKey {
                KeychainStore.savePrivateKey(privateKey, for: server.id)
            }
            if let passphrase = credential.passphrase {
                KeychainStore.savePrivateKeyPassphrase(passphrase,
                                                       for: server.id)
            }
        }
        for (key, value) in payload.settings {
            if value == "true" || value == "false" {
                UserDefaults.standard.set(value == "true", forKey: key)
            } else {
                UserDefaults.standard.set(value, forKey: key)
            }
        }
        for (address, publicKey) in payload.hostKeys {
            let parts = address.split(separator: ":")
            if parts.count == 2, let port = Int(parts[1]) {
                HostKeyStore.store(publicKey, host: String(parts[0]),
                                   port: port)
            }
        }
        SSHPrivateKeyParser.clearCache()
    }
}
