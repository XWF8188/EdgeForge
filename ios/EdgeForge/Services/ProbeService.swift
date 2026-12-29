import Foundation
import Network

/// 底层网络探测：TCP 连接计时、直连 IP 的 HTTPS GET（SNI/Host 与 IP 分离）。
/// 对应 cf-best.py 的 tcp_latency / https_get_via_ip / trace_colo /
/// download_speed。URLSession 做不了「连 IP、用域名做 SNI」，所以用
/// NWConnection + NWProtocolTLS.Options 手动设 SNI；证书校验保持默认开启，
/// 按 SNI 域名校验（与脚本 ssl.create_default_context 口径一致）。
enum ProbeService {

    // MARK: - TCP 延迟

    /// TCP 连接耗时 ms，失败/超时返回 nil（脚本 tcp_latency，超时 2s）。
    static func tcpLatency(ip: String, port: Int, timeout: TimeInterval = 2.0) async -> Double? {
        guard let endpoint = endpoint(ip: ip, port: port) else { return nil }
        let connection = NWConnection(to: endpoint, using: .tcp)
        let box = OneShotBox<Double?>()
        return await withCheckedContinuation { continuation in
            box.install(continuation)
            let start = DispatchTime.now()
            let queue = DispatchQueue.global(qos: .utility)
            let timeoutWork = DispatchWorkItem {
                connection.cancel()
                box.resume(nil)
            }
            queue.asyncAfter(deadline: .now() + timeout, execute: timeoutWork)
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    timeoutWork.cancel()
                    let elapsed = Double(DispatchTime.now().uptimeNanoseconds
                                         - start.uptimeNanoseconds) / 1_000_000.0
                    connection.cancel()
                    box.resume(elapsed)
                case .failed, .cancelled:
                    timeoutWork.cancel()
                    box.resume(nil)
                default:
                    break
                }
            }
            connection.start(queue: queue)
        }
    }

    // MARK: - trace 查 colo

    /// GET /cdn-cgi/trace 解析 colo，失败返回 nil（脚本 trace_colo）。
    static func traceColo(ip: String, host: String, port: Int) async -> String? {
        guard let response = await httpsGet(ip: ip, port: port, sniHost: host,
                                            path: "/cdn-cgi/trace",
                                            maxBodyBytes: 65536, timeout: 6.0),
              response.status == 200 else {
            return nil
        }
        return parseColo(fromTraceBody: response.body)
    }

    /// 从 trace 响应体解析 colo=XXX（纯函数，可单测）。
    static func parseColo(fromTraceBody body: Data) -> String? {
        guard let text = String(data: body, encoding: .utf8) else { return nil }
        for line in text.split(whereSeparator: { $0.isNewline }) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("colo=") {
                let colo = String(trimmed.dropFirst("colo=".count))
                    .trimmingCharacters(in: .whitespaces)
                if colo.count == 3, colo.allSatisfy({ $0.isLetter }) {
                    return colo.uppercased()
                }
                return nil
            }
        }
        return nil
    }

    // MARK: - 下载测速

    /// 经 CF 测速端点下载测速，返回 Mbps，失败返回 nil（脚本 download_speed：
    /// 计时含连接+TLS，收到不足 100KB 算失败）。
    static func downloadSpeedMbps(ip: String, port: Int, bytes: Int,
                                  timeout: TimeInterval = 10.0) async -> Double? {
        guard let response = await httpsGet(ip: ip, port: port,
                                            sniHost: CFScanData.speedHost,
                                            path: "/__down?bytes=\(bytes)",
                                            maxBodyBytes: bytes, timeout: timeout,
                                            collectBody: false),
              response.status == 200,
              response.bodyByteCount >= 100_000,
              response.elapsedSeconds > 0 else {
            return nil
        }
        return Double(response.bodyByteCount) * 8.0 / response.elapsedSeconds / 1_000_000.0
    }

    // MARK: - HTTPS GET（直连 IP + 指定 SNI）

    struct HTTPSResponse {
        let status: Int
        let body: Data
        let bodyByteCount: Int
        let elapsedSeconds: Double
    }

    /// 直连 ip:port 发 HTTPS 请求：SNI/Host 用 sniHost（脚本 https_get_via_ip）。
    /// collectBody=false 时只计数不存 body（测速用，省内存）。
    static func httpsGet(ip: String, port: Int, sniHost: String, path: String,
                         maxBodyBytes: Int, timeout: TimeInterval,
                         collectBody: Bool = true) async -> HTTPSResponse? {
        guard let endpoint = endpoint(ip: ip, port: port) else { return nil }
        let tlsOptions = NWProtocolTLS.Options()
        // 关键一行：连接的是 IP，但 SNI 用域名，证书也按该域名校验。
        sec_protocol_options_set_tls_server_name(tlsOptions.securityProtocolOptions,
                                                 sniHost)
        let parameters = NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())
        let connection = NWConnection(to: endpoint, using: parameters)
        let box = OneShotBox<HTTPSResponse?>()
        let state = HTTPSFetchState(maxBodyBytes: maxBodyBytes, collectBody: collectBody)

        return await withCheckedContinuation { continuation in
            box.install(continuation)
            let start = DispatchTime.now()
            let queue = DispatchQueue.global(qos: .utility)

            func finish(_ response: HTTPSResponse?) {
                connection.cancel()
                box.resume(response)
            }
            func elapsed() -> Double {
                Double(DispatchTime.now().uptimeNanoseconds
                       - start.uptimeNanoseconds) / 1_000_000_000.0
            }

            let timeoutWork = DispatchWorkItem {
                // 超时：测速场景已收到足够数据时按已收字节结算（脚本口径），
                // 否则算失败。trace 场景 body 不完整直接失败。
                if !collectBody, let partial = state.partialResponse(elapsed: elapsed()) {
                    finish(partial)
                } else {
                    finish(nil)
                }
            }
            queue.asyncAfter(deadline: .now() + timeout, execute: timeoutWork)

            func receiveLoop() {
                connection.receive(minimumIncompleteLength: 1,
                                   maximumLength: 65536) { data, _, isComplete, error in
                    if let data, !data.isEmpty {
                        state.append(data)
                        if state.bodyByteCount >= maxBodyBytes {
                            timeoutWork.cancel()
                            finish(state.makeResponse(elapsed: elapsed()))
                            return
                        }
                    }
                    if isComplete || error != nil {
                        timeoutWork.cancel()
                        if error != nil && state.bodyByteCount == 0 {
                            finish(nil)
                        } else {
                            finish(state.makeResponse(elapsed: elapsed()))
                        }
                        return
                    }
                    receiveLoop()
                }
            }

            connection.stateUpdateHandler = { connectionState in
                switch connectionState {
                case .ready:
                    let request = "GET \(path) HTTP/1.1\r\n"
                        + "Host: \(sniHost)\r\n"
                        + "User-Agent: cf-best/\(CFScanData.version)\r\n"
                        + "Accept: */*\r\n"
                        + "Connection: close\r\n\r\n"
                    connection.send(content: Data(request.utf8),
                                    completion: .contentProcessed { error in
                        if error != nil {
                            timeoutWork.cancel()
                            finish(nil)
                        } else {
                            receiveLoop()
                        }
                    })
                case .failed, .cancelled:
                    timeoutWork.cancel()
                    finish(nil)
                default:
                    break
                }
            }
            connection.start(queue: queue)
        }
    }

    private static func endpoint(ip: String, port: Int) -> NWEndpoint? {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)) else {
            return nil
        }
        if let address = IPv4Address(ip) {
            return .hostPort(host: .ipv4(address), port: nwPort)
        }
        // IPv6 优选：直连 IPv6 地址，SNI/Host 仍用域名（httpsGet 内设置）
        if let address = IPv6Address(ip) {
            return .hostPort(host: .ipv6(address), port: nwPort)
        }
        return nil
    }

    // MARK: - 内部状态

    /// continuation 只 resume 一次的盒子（超时/失败/成功竞态下防双 resume 崩溃）。
    private final class OneShotBox<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<T, Never>?
        private var resumed = false

        func install(_ continuation: CheckedContinuation<T, Never>) {
            lock.lock()
            self.continuation = continuation
            lock.unlock()
        }

        func resume(_ value: T) {
            lock.lock()
            guard !resumed, let continuation else {
                lock.unlock()
                return
            }
            resumed = true
            self.continuation = nil
            lock.unlock()
            continuation.resume(returning: value)
        }
    }

    /// HTTPS 响应累积状态：先攒响应头，之后 body 计数/收集。
    private final class HTTPSFetchState: @unchecked Sendable {
        private let lock = NSLock()
        private let maxBodyBytes: Int
        private let collectBody: Bool
        private var headerBuffer = Data()
        private var headerParsed = false
        private var status = 0
        private var isChunked = false
        private var body = Data()
        private(set) var bodyByteCount = 0

        init(maxBodyBytes: Int, collectBody: Bool) {
            self.maxBodyBytes = maxBodyBytes
            self.collectBody = collectBody
        }

        func append(_ data: Data) {
            lock.lock()
            defer { lock.unlock() }
            if headerParsed {
                addBody(data)
                return
            }
            headerBuffer.append(data)
            guard let headerEnd = findHeaderEnd(in: headerBuffer) else { return }
            let headerData = headerBuffer.prefix(headerEnd)
            let rest = headerBuffer.suffix(from: headerEnd + 4)
            headerBuffer = Data()
            headerParsed = true
            if let headerText = String(data: headerData, encoding: .utf8) {
                status = Self.parseStatus(headerText)
                isChunked = headerText.lowercased()
                    .contains("transfer-encoding: chunked")
            }
            if !rest.isEmpty {
                addBody(Data(rest))
            }
        }

        private func addBody(_ data: Data) {
            bodyByteCount += data.count
            if collectBody && body.count < maxBodyBytes {
                body.append(data.prefix(maxBodyBytes - body.count))
            }
        }

        private func findHeaderEnd(in data: Data) -> Int? {
            let separator: [UInt8] = [0x0D, 0x0A, 0x0D, 0x0A]
            guard data.count >= separator.count else { return nil }
            let bytes = [UInt8](data)
            for index in 0...(bytes.count - separator.count) {
                if Array(bytes[index..<(index + separator.count)]) == separator {
                    return index
                }
            }
            return nil
        }

        private static func parseStatus(_ headerText: String) -> Int {
            // "HTTP/1.1 200 OK"
            let firstLine = headerText.split(whereSeparator: { $0.isNewline }).first ?? ""
            let parts = firstLine.split(separator: " ")
            guard parts.count >= 2, let code = Int(parts[1]) else { return 0 }
            return code
        }

        func makeResponse(elapsed: Double) -> HTTPSResponse? {
            lock.lock()
            defer { lock.unlock() }
            guard headerParsed else { return nil }
            var finalBody = body
            if collectBody && isChunked {
                finalBody = Self.dechunk(body)
            }
            return HTTPSResponse(status: status, body: finalBody,
                                 bodyByteCount: bodyByteCount,
                                 elapsedSeconds: elapsed)
        }

        /// 超时结算（仅测速）：头已解析且状态 200 才给部分结果。
        func partialResponse(elapsed: Double) -> HTTPSResponse? {
            lock.lock()
            defer { lock.unlock() }
            guard headerParsed, status == 200 else { return nil }
            return HTTPSResponse(status: status, body: Data(),
                                 bodyByteCount: bodyByteCount,
                                 elapsedSeconds: elapsed)
        }

        /// 粗处理 chunked（脚本 _dechunk 同口径，trace 响应小）。
        private static func dechunk(_ data: Data) -> Data {
            var out = Data()
            var rest = data
            while !rest.isEmpty {
                guard let lineEnd = rest.firstIndex(of: 0x0A) else { break }
                let line = rest.prefix(upTo: lineEnd)
                let sizeText = String(decoding: line, as: UTF8.self)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                guard let size = Int(sizeText, radix: 16) else { break }
                if size == 0 { break }
                let bodyStart = rest.index(after: lineEnd)
                let available = rest.distance(from: bodyStart, to: rest.endIndex)
                let take = min(size, available)
                out.append(rest[bodyStart..<rest.index(bodyStart, offsetBy: take)])
                let advance = min(take + 2, available)
                rest = Data(rest[rest.index(bodyStart, offsetBy: advance)...])
            }
            return out
        }
    }
}
