import { requireOptionalNativeModule } from 'expo-modules-core';

type AndroidStatus = { osVersion: string; screenLockConfigured: boolean; securityPatch: string };
type IOSStatus = { osVersion: string };

export default requireOptionalNativeModule<{ getStatus(): Promise<AndroidStatus | IOSStatus> }>('DeviceSecurity');
