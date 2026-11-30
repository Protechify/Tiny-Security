import Foundation
import WatchConnectivity
#if os(watchOS)
import WatchKit
#endif

// Integration sample only. Not built, signed, or connected to backend submission.
final class WatchVersionCollector: NSObject, WCSessionDelegate {
    var onSupportedInformation: (([String: Any]) -> Void)?
    func activate() {
        guard WCSession.isSupported() else { return }
        WCSession.default.delegate = self
        WCSession.default.activate()
    }
    func session(_ session: WCSession, activationDidCompleteWith activationState: WCSessionActivationState, error: Error?) {
        guard error == nil, activationState == .activated else { return }
        #if os(watchOS)
        try? session.updateApplicationContext(["watchos_version": WKInterfaceDevice.current().systemVersion, "collected_at": ISO8601DateFormatter().string(from: Date())])
        #else
        onSupportedInformation?(["watch_paired": session.isPaired, "companion_installed": session.isWatchAppInstalled])
        #endif
    }
    func session(_ session: WCSession, didReceiveApplicationContext applicationContext: [String: Any]) {
        guard let version = applicationContext["watchos_version"] as? String, let collected = applicationContext["collected_at"] as? String else { return }
        onSupportedInformation?(["watchos_version": version, "collected_at": collected])
    }
    #if os(iOS)
    func sessionDidBecomeInactive(_ session: WCSession) {}
    func sessionDidDeactivate(_ session: WCSession) { session.activate() }
    #endif
}
