# Watch workflows and remaining companion work

All watch categories can be registered and use guided checks in the website. Model-specific company instructions must be approved by the organization. Generic Bluetooth pairing is not a security-settings API.

Apple Watch companion source is in `WatchVersionCollector.swift`. Create separate iOS and watchOS app targets in Xcode, configure WatchConnectivity and signing, and integrate the collector into the iPhone app. Pairing state and watch-companion presence are available on the iPhone's WCSession; watchOS version must be supplied by the watch app. It is not inferred from the iPhone OS. No passcode, Activation Lock, Wrist Detection, health or message data is collected.

The WatchConnectivity sample is not connected to the server submission protocol. There is no tested watchOS build or installation. Apple Watch checks remain guided in this release.

Wear OS: website guided checks are available. `wearos/` contains an uncompiled Android watch-target project structure and a guided-instructions screen. Use JDK 17, Android SDK 36, Gradle 8.13 and Android Studio to build it, after generating a trusted Gradle wrapper as described for the Android phone project. A future collector should reuse the Android credential/job protocol after checking each API against the selected Wear OS version. No Wear OS binary, pairing or automatic collector is delivered; ordinary Android phone API support is not assumed to imply Wear OS support.

Other brands: provide device-model-specific instructions and screenshot/confirmation review. Add an automatic integration only after verifying official vendor API capabilities and permissions.
