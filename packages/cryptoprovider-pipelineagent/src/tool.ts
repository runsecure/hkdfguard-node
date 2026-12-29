import { spawn, spawnSync } from 'node:child_process';
import { abortReason } from '@runsecure/hkdfguard-abstractions/internal';
import { PipelineAgentError, PipelineToolError } from './errors.js';

/** More than the tool prints for any value: the longest it encrypts, in base64. */
const MAX_OUTPUT = 2 << 20;

/** The most of the tool's standard error kept. */
const MAX_MESSAGE = 8 << 10;

/** All of this process's environment the tool is given: no credential is in it. */
function environment(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const name of ['PATH', 'HOME', 'LANG', 'TZ']) {
    if (process.env[name] !== undefined) env[name] = process.env[name];
  }
  return env;
}

/**
 * Runs one of the tool's commands with `input` as its standard input, blocking until it ends, and
 * returns its standard output. `input` is written from where it lies. No error quotes the arguments,
 * which may name a secret.
 * @throws PipelineToolError the tool failed
 * @throws PipelineAgentError it took over `timeoutMs`, and was killed, or printed too much
 * @throws Error it couldn't be run: `code` ENOENT where it isn't there
 */
export function runSync(tool: string, command: string, args: readonly string[], input: Uint8Array, timeoutMs: number): string {
  const result = spawnSync(tool, [command, ...args], { input, env: environment(), timeout: timeoutMs, killSignal: 'SIGKILL', maxBuffer: MAX_OUTPUT });
  const error = result.error as NodeJS.ErrnoException | undefined;
  if (error?.code === 'ETIMEDOUT') throw tookTooLong(command, timeoutMs);
  if (error?.code === 'ENOBUFS') throw printedTooMuch(command);
  if (result.status === null && result.signal === null && error !== undefined) throw withoutArguments(error);
  // An EPIPE is the tool ending before it read its input: its exit code says why.
  return outcome(command, result.status, result.stdout, result.stderr);
}

/**
 * {@link runSync} without blocking or input. An abort of `signal` kills the tool and rejects with the
 * signal's reason.
 * @param ownProcessGroup keeps a terminal's Ctrl-C from reaching the tool
 */
export function run(tool: string, command: string, args: readonly string[], timeoutMs: number,
  { signal, ownProcessGroup = false }: { signal?: AbortSignal; ownProcessGroup?: boolean } = {}): Promise<string> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortReason(signal));
      return;
    }
    const child = spawn(tool, [command, ...args], { stdio: ['ignore', 'pipe', 'pipe'], env: environment(), detached: ownProcessGroup });
    const stdout = new Kept(MAX_OUTPUT);
    const stderr = new Kept(MAX_MESSAGE);
    let failure: Error | undefined;
    const kill = (reason: Error): void => {
      failure ??= reason;
      child.kill('SIGKILL');
      // 'close' waits for the pipes, which a process the tool left behind may hold open.
      child.stdout?.destroy();
      child.stderr?.destroy();
    };
    const timer = setTimeout(() => kill(tookTooLong(command, timeoutMs)), timeoutMs);
    const abort = (): void => kill(abortReason(signal!));
    signal?.addEventListener('abort', abort, { once: true });
    const settle = (settled: () => void): void => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', abort);
      settled();
    };
    child.stdout?.on('data', (chunk: Buffer) => stdout.add(chunk));
    child.stderr?.on('data', (chunk: Buffer) => stderr.add(chunk));
    child.once('error', (error) => settle(() => reject(failure ?? withoutArguments(error))));
    child.once('close', (status) => settle(() => {
      try {
        if (failure !== undefined) throw failure;
        if (stdout.truncated && status === 0) throw printedTooMuch(command);
        resolve(outcome(command, status, stdout.bytes(), stderr.bytes()));
      } catch (error) {
        reject(error);
      }
    }));
  });
}

/** Keeps the first `limit` bytes of what a stream gives and drops the rest, so the tool never blocks on a full pipe. */
class Kept {
  readonly #chunks: Buffer[] = [];
  #room: number;
  truncated = false;

  constructor(limit: number) {
    this.#room = limit;
  }

  add(chunk: Buffer): void {
    if (chunk.length > this.#room) this.truncated = true;
    if (this.#room > 0) this.#chunks.push(chunk.subarray(0, this.#room));
    this.#room -= Math.min(chunk.length, this.#room);
  }

  bytes(): Buffer {
    return Buffer.concat(this.#chunks);
  }
}

function outcome(command: string, status: number | null, stdout: Buffer, stderr: Buffer): string {
  if (status === 0) return stdout.toString('utf8');
  const message = stderr.subarray(0, MAX_MESSAGE).toString('utf8').replace(/^error: /, '').trim().replace(/\s+/g, ' ');
  throw new PipelineToolError(command, status ?? undefined, printable(message));
}

function tookTooLong(command: string, timeoutMs: number): Error {
  return new PipelineAgentError(`hkdfguard-pipeline ${command} took over ${timeoutMs / 1000} seconds, and was killed.`);
}

function printedTooMuch(command: string): Error {
  return new PipelineAgentError(`hkdfguard-pipeline ${command} printed over ${MAX_OUTPUT} bytes.`);
}

/** Node's error for a process that couldn't start, without `spawnargs`, which console.log would show. */
function withoutArguments(error: Error): Error {
  delete (error as { spawnargs?: unknown }).spawnargs;
  return error;
}

/** `text` with every character a terminal or log wouldn't show as itself escaped. */
export function printable(text: string): string {
  return text.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);
}
