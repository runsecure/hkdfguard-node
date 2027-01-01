/**
 * Encrypts a pipeline's secrets under a data encryption key (DEK) that never enters this process.
 *
 * PipelineAgent drives hkdfguard-pipeline, the native library's pipeline tool: the tool generates the
 * DEK in an agent process of its own, in locked memory, encrypts one value at a time, and seals the
 * DEK, signed, to each host pinned when the agent started. It is a PipelineValueEncryptor
 * (@runsecure/hkdfguard-abstractions), so every pipeline secret writer takes one in the place of
 * @runsecure/hkdfguard-cryptoprovider-managed's PipelineDataProtector. Linux only.
 */
export {
  DEFAULT_LIFETIME_MS, DEFAULT_TOOL_PATH, MAX_LIFETIME_MS, MAX_PLAINTEXT_LENGTH, MIN_LIFETIME_MS, PipelineAgent,
  type ExportSealedOptions, type PipelineAgentOptions,
} from './agent.js';
export { PipelineAgentError, PipelineToolError } from './errors.js';
export type { Release, SealedHost } from './release.js';
