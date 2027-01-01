# @runsecure/hkdfguard-cryptoprovider-pipelineagent

Encrypts a pipeline's secrets under a DEK held by the native `hkdfguard-pipeline` agent, never by the
Node process (Linux).

```sh
npm install @runsecure/hkdfguard-cryptoprovider-pipelineagent @runsecure/hkdfguard-pipeline-awssecretsmanager
```

```ts
import { AeadAlgorithm } from '@runsecure/hkdfguard-abstractions';
import { PipelineAgent } from '@runsecure/hkdfguard-cryptoprovider-pipelineagent';
import { AwsSecretsManagerSecretPipelineWriter } from '@runsecure/hkdfguard-pipeline-awssecretsmanager';

const agent = await PipelineAgent.start({
  serviceName: 'com.company.orders', hostsFile: 'deploy/hosts.toml', keyVersion: 3, algorithm: AeadAlgorithm.Aes256Gcm,
});
try {
  const writer = AwsSecretsManagerSecretPipelineWriter.create(agent, ['prod/orders#db-password']);
  try {
    await writer.pullSecrets();
    await writer.writeJsonSecrets('out/secrets.json');
  } finally {
    await writer.close();
  }
  // Last: the agent ends with its one export. out/release must not exist yet.
  const release = await agent.exportSealed('out/release', { expiresInMs: 15 * 60_000, signingKeyFile: 'signer.key' });
  for (const host of release.hosts) {
    // deliver host.envelopeFile and out/secrets.json to host.name, for hkdfguard wrap --dek-envelope-file
  }
} finally {
  await agent.close(); // without an export, ends the agent and wipes the DEK
}
```

`PipelineAgent` drives `hkdfguard-pipeline`, the native library's pipeline tool (0.9.5 or later). The
tool generates the DEK in an agent process of its own, in locked memory, encrypts the values it is sent,
and seals the DEK to each host itself, signed. Node never holds the DEK. `PipelineAgent` is a
`PipelineValueEncryptor`, so every `@runsecure/hkdfguard-pipeline-*` writer takes one where it takes a
`PipelineDataProtector`.

It needs:

- Linux. Elsewhere it rejects with `UnsupportedPlatformError`: use `@runsecure/hkdfguard-cryptoprovider-managed`.
- `hkdfguard-pipeline`, in `/usr/local/bin` or at `toolPath`. It is never looked up on `PATH`.
- 4 MiB of lockable memory (`ulimit -l`).
- A folder for the agent's socket that only this user or root can change, all the way up:
  `$XDG_RUNTIME_DIR`, or `agentFolder`. Nothing beneath `/tmp` will do.

`encrypt` runs the tool once for each value and blocks the event loop while it does, usually for a few
milliseconds: it is for a pipeline, not a server.

A value goes to the tool on its standard input, and the tool is given none of the pipeline's
environment but `PATH`, `HOME`, `LANG` and `TZ`. A secret's *name* is one of the tool's arguments, which
other accounts on the machine may be able to read while it runs, and the release's `manifest.json` lists
every name: put nothing secret in one.

Ctrl-C ends Node without running a `finally`, which leaves the agent running until its lifetime
(`lifetimeMs`, an hour by default) is over. To end it at once, handle `SIGINT` and call `agent.close()`.

When the tool refuses a call it throws `PipelineToolError`, with the tool's `command`, `exitCode` and
`toolMessage`. See
[Deliver a DEK from a pipeline to a host](https://github.com/runsecure/hkdfguard-node/blob/main/docs/how-to/deliver-a-dek.md#keep-the-dek-out-of-the-pipelines-process-linux).
