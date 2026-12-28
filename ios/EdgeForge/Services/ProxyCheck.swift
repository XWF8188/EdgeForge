import Foundation
import CFNetwork

/// 系统代理检测：测速前提醒关代理（开着代理测的是代理线路，结果不准）。
/// 用 CFNetworkCopySystemProxySettings 读系统代理配置；
/// 注意 Surge 等 VPN 隧道不一定走系统代理设置，检测不到不等于没开，
/// 界面文案会如实说明。
enum ProxyCheck {
    static func systemProxyEnabled() -> Bool {
        guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue()
                as? [String: Any] else {
            return false
        }
        let enableKeys = [
            "HTTPEnable", "HTTPSEnable", "SOCKSEnable",
            "ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable",
        ]
        for key in enableKeys {
            if let value = settings[key] as? NSNumber, value.boolValue {
                return true
            }
        }
        return false
    }
}
