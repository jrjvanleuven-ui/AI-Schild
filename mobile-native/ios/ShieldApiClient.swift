import Foundation

/// HTTPS-only API client connecting the native iOS app to the AI-Schild backend.
final class ShieldApiClient {
    let baseURL: URL

    init?(baseURLString: String) {
        guard let url = URL(string: baseURLString), url.scheme == "https" else {
            // AI-Schild staat in productie alleen HTTPS toe
            return nil
        }
        self.baseURL = url
    }

    func scanPrompt(_ prompt: String, profile: String) async throws -> [String: Any] {
        let body: [String: Any] = ["prompt": prompt, "source": "ios-\(profile)"]
        return try await postJSON(path: "/api/ai/scan", payload: body)
    }

    func triggerPushCheck(deviceId: String) async throws -> [String: Any] {
        let body: [String: Any] = ["source": "ios-\(deviceId)"]
        return try await postJSON(path: "/api/push/request", payload: body)
    }

    func panicFreeze(source: String) async throws -> [String: Any] {
        let url = baseURL.appendingPathComponent("canary/sk_canary_9f2a77c1x81")
        var components = URLComponents(url: url, resolvingAgainstBaseURL: false)!
        components.queryItems = [URLQueryItem(name: "source", value: "ios-\(source)")]
        let (data, _) = try await URLSession.shared.data(from: components.url!)
        return (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
    }

    private func postJSON(path: String, payload: [String: Any]) async throws -> [String: Any] {
        let url = baseURL.appendingPathComponent(path)
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.timeoutInterval = 5
        request.httpBody = try JSONSerialization.data(withJSONObject: payload)
        let (data, _) = try await URLSession.shared.data(for: request)
        return (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
    }
}
