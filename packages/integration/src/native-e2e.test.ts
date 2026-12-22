import { describe, it } from 'node:test';

/*
 * The end-to-end tests against the installed native library - key files and native ephemeral keys
 * through buildKeyRing, encrypted configuration and protected caches - exercised the key wrapper
 * this port no longer has. They are rewritten for the native crypto provider
 * (@runsecure/hkdfguard-native) in step 2 of docs/plans/port-dotnet-0.9.4.md.
 */
describe('native end to end', () => {
  it('is rewritten for the native crypto provider in step 2 of the 0.9.4 port', { skip: 'pending @runsecure/hkdfguard-native' }, () => {});
});
