import ExpoModulesCore
import UIKit

public class DeviceSecurityModule: Module {
  public func definition() -> ModuleDefinition {
    Name("DeviceSecurity")
    AsyncFunction("getStatus") { () -> [String: String] in
      ["osVersion": UIDevice.current.systemVersion]
    }
  }
}
