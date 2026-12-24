export { useFailingTracer, useMetricRecorder, useSpanRecorder } from './otel.js';
export { capturingLogger, TestFormatProvider, type CapturedEntry } from './fakes.js';
export { RecordingFactory, RecordingKey, TestProvider, type FactoryRequest } from './providers.js';
export { keyFileDirectory, linuxKeyFileRoot, trustedFixtureCopy, untrustedDirectoryChain } from './keyfiles.js';
export { icacls, windowsCurrentUserSid, windowsShortPath } from './windowsaccounts.js';
export {
  directoryOutsideKeyRoots, hkdfguardTool, KEY_FILE_ROOTS_VARIABLE, LINUX_KEY_ROOT, MAC_TEST_FOLDER_NAME, nativeKeyFileDirectory, nativeKeyFileRoot,
  pre094Payload, runHkdfguard, windowsKeyFileRoots, wrapDekWithTool, writeNativeKeyFile,
} from './nativekeyfiles.js';
export { awaitNativeAccess, NATIVE_ACCESS_TIMEOUT_MS, probeNativeAccess } from './nativeaccess.js';
export { IMAGE_DLLCHARACTERISTICS_GUARD_CF, LOAD_LIBRARY_SEARCH_SYSTEM32, peDependentLoadFlags, peDllCharacteristics } from './pe.js';
export {
  CollectingStream, decryptPipelineValue, dekOf, LARGE_VALUE_LENGTH, PIPELINE_FORMAT_LIMIT, readTar, secretPipelineWriterContract, type PipelineStoreUnderTest,
  type PipelineWriterFixture, type TarEntry,
} from './pipeline.js';
export { MAC_ACE_GENERIC_ALL, MAC_ACE_GENERIC_READ, MAC_ACE_GENERIC_WRITE, rawMacAclSetter } from './macacl.js';
