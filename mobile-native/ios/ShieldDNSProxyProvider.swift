import NetworkExtension

/// Basis NEDNSProxyProvider voor systeem-brede DNS-/phishingfiltering op iOS.
/// Let op: vereist de Apple Network Extension entitlement (en MDM/supervised profiel voor force-on).
final class ShieldDNSProxyProvider: NEDNSProxyProvider {

    private let blockedDomains: Set<String> = [
        "evil-collector.example",
        "wallet-support-verify.example",
        "phish-crypto-login.example"
    ]

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    func isDomainBlocked(_ domain: String) -> Bool {
        let normalized = domain.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        return blockedDomains.contains { normalized == $0 || normalized.hasSuffix(".\($0)") }
    }
}
