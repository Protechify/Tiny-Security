import SwiftUI
import UIKit
import Security

// Source for an iOS 16+ SwiftUI app target. Not built or tested in this Windows environment.
struct Pairing: Codable { let server: String; let credential: String }

enum CredentialStore {
    static let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "com.tinymagiq.security", kSecAttrAccount as String: "pairing"]
    static func load() throws -> Pairing? {
        var search = query
        search[kSecReturnData as String] = true
        search[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(search as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw URLError(.cannotOpenFile) }
        return try JSONDecoder().decode(Pairing.self, from: data)
    }
    static func save(_ pairing: Pairing) throws {
        let data = try JSONEncoder().encode(pairing)
        var values = query
        values[kSecValueData as String] = data
        values[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(values as CFDictionary, nil)
        if status == errSecDuplicateItem {
            guard SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary) == errSecSuccess else { throw URLError(.cannotWriteToFile) }
        } else if status != errSecSuccess { throw URLError(.cannotWriteToFile) }
    }
    static func remove() { SecItemDelete(query as CFDictionary) }
}

final class NoRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
}

@MainActor final class CompanionModel: ObservableObject {
    @Published var server = ""
    @Published var code = ""
    @Published var pairing: Pairing?
    @Published var busy = false
    @Published var message = "Pair your registered iPhone or iPad. Only the OS version is collected. Other settings use guided checks."
    private let delegate = NoRedirects()
    private lazy var session = URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
    init() {
        do { pairing = try CredentialStore.load() }
        catch { message = "Could not open the credential store. Unlock this device and try again." }
    }
    func request(_ origin: String, _ path: String, body: [String: Any]? = nil, credential: String? = nil) async throws -> [String: Any] {
        guard let parts = URLComponents(string: origin), parts.scheme == "https", parts.host != nil, parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil, parts.path.isEmpty || parts.path == "/",
              let url = URL(string: origin.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + "/api" + path) else { throw URLError(.badURL) }
        var request = URLRequest(url: url, timeoutInterval: 30)
        if let credential { request.setValue("Bearer " + credential, forHTTPHeaderField: "Authorization") }
        if let body { request.httpMethod = "POST"; request.setValue("application/json", forHTTPHeaderField: "Content-Type"); request.httpBody = try JSONSerialization.data(withJSONObject: body) }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode), data.count <= 1_048_576,
              let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw URLError(.badServerResponse) }
        return json
    }
    func perform(_ work: () async throws -> Void) async {
        busy = true
        defer { busy = false }
        do { try await work() }
        catch { message = "Could not complete the request. Check HTTPS, your connection and the pairing code. No successful check is claimed. If access was revoked, ask your manager to re-pair the device." }
    }
    func pair() async {
        await perform {
            let origin = server.trimmingCharacters(in: .whitespacesAndNewlines)
            let response = try await request(origin, "/helpers/pair", body: ["code": code, "platform": "ios"])
            guard let credential = response["credential"] as? String else { throw URLError(.cannotParseResponse) }
            let value = Pairing(server: origin, credential: credential)
            do { try CredentialStore.save(value) }
            catch { _ = try? await request(origin, "/helpers/unpair", body: [:], credential: credential); throw error }
            pairing = value
            message = "Paired. Open this app and tap Check and submit to report the OS version."
        }
    }
    func check() async {
        await perform {
            guard let p = pairing else { return }
            _ = try await request(p.server, "/helpers/jobs", body: [:], credential: p.credential)
            let response = try await request(p.server, "/helpers/jobs/next", credential: p.credential)
            guard let job = response["job"] as? [String: Any], let id = job["id"] as? String,
                  let checks = job["check_ids"] as? [String], checks == ["os_version"] else { throw URLError(.badServerResponse) }
            _ = try await request(p.server, "/helpers/jobs/\(id)/progress", body: ["check_id": "os_version"], credential: p.credential)
            let result: [String: Any] = ["check_id": "os_version", "observed": ["version": UIDevice.current.systemVersion], "error_code": ""]
            _ = try await request(p.server, "/helpers/jobs/\(id)/results", body: ["collected_at": ISO8601DateFormatter().string(from: Date()), "helper_version": "ios-0.1.0", "results": [result]], credential: p.credential)
            message = "OS version \(UIDevice.current.systemVersion) submitted. Complete remaining guided checks on the website."
        }
    }
    func unpair() async {
        await perform {
            guard let p = pairing else { return }
            _ = try await request(p.server, "/helpers/unpair", body: [:], credential: p.credential)
            CredentialStore.remove(); pairing = nil
            message = "Unpaired. Server access was revoked."
        }
    }
}

struct SecurityCompanionView: View {
    @StateObject private var model = CompanionModel()
    var body: some View {
        NavigationStack {
            Form {
                Section("Your device") { Text(model.message) }
                if model.pairing == nil {
                    Section("Pair with the website") {
                        TextField("HTTPS server address", text: $model.server).keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                        TextField("Single-use pairing code", text: $model.code).textInputAutocapitalization(.characters).autocorrectionDisabled()
                        Button("Pair this device") { Task { await model.pair() } }
                    }
                } else {
                    Section {
                        Button("Check and submit") { Task { await model.check() } }
                        Button("Unpair", role: .destructive) { Task { await model.unpair() } }
                    }
                }
                Section("Limits") { Text("This app cannot inspect every security setting, other apps, or all Find My settings. No continuous monitoring is provided.") }
            }.disabled(model.busy).navigationTitle("Security Check")
        }
    }
}
