import { HkdfGuardError } from '@runsecure/hkdfguard-abstractions';

/** hkdfguard-pipeline answered with something it shouldn't have, didn't answer in time, or, as {@link PipelineToolError}, refused a call. */
export class PipelineAgentError extends HkdfGuardError {
  constructor(message: string, options?: { cause?: unknown }, code = 'ERR_HKDFGUARD_PIPELINE_AGENT') {
    super(code, message, options);
  }
}

/** A call hkdfguard-pipeline refused or failed. */
export class PipelineToolError extends PipelineAgentError {
  constructor(
    /** The tool's command: start, encrypt, export or stop. */
    readonly command: string,
    /**
     * The tool's exit code: 1 for a failure, 2 for arguments it doesn't take (another version of the
     * tool, say); undefined when a signal ended it.
     */
    readonly exitCode: number | undefined,
    /**
     * What the tool wrote to standard error, made printable. It holds no secret value or key, but may
     * name files, hosts and the agent's socket.
     */
    readonly toolMessage: string,
  ) {
    super(`hkdfguard-pipeline ${command} failed (${exitCode === undefined ? 'ended by a signal' : `exit code ${exitCode}`}): ${toolMessage}`,
      undefined, 'ERR_HKDFGUARD_PIPELINE_TOOL');
  }
}
