import { strict as assert } from 'node:assert';
import { resolve } from 'node:path';
import { describe, it } from 'node:test';
import { AeadAlgorithm, HkdfGuardError } from '@runsecure/hkdfguard-abstractions';
import { RecordingFactory } from '@runsecure/hkdfguard-test-support';
import { buildKeyRing } from './build.js';
import {
  InvalidOptionsError, keyRingConfigFromOptions, keyRingOptionsFromJson, MAX_EPHEMERAL_KEY_RETENTION_HOURS, validateKeyRingOptions,
  type KeyRingOptions,
} from './options.js';

const valid = (): KeyRingOptions => ({ ServiceName: 'com.example.orders', EphemeralKeys: [1] });

function failures(change: Partial<KeyRingOptions>): string[] {
  return validateKeyRingOptions({ ...valid(), ...change });
}

function includesAll(list: string[], ...parts: string[]): boolean {
  return parts.every((part) => list.some((f) => f.includes(part)));
}

describe('validateKeyRingOptions', () => {
  it('passes valid options, at every limit', () => {
    assert.deepEqual(failures({
      KeyFiles: [{ Version: 2, Path: '/etc/app/key.v2', Algorithm: AeadAlgorithm.ChaCha20Poly1305 }], EphemeralKeys: [3],
      EphemeralKeyRotationHours: 596, EphemeralKeyRetentionHours: MAX_EPHEMERAL_KEY_RETENTION_HOURS,
      Algorithm: AeadAlgorithm.Aes256Gcm, EphemeralKeyStorage: 'Native',
    }), []);
    assert.deepEqual(failures({ DisableEphemeralKeyRotation: true }), []);
    assert.deepEqual(failures({ EphemeralKeyRetentionHours: 1 }), []);
  });

  it('needs a service name only where a KEK is used, and validates one when set', () => {
    for (const name of [undefined, '', '   ']) assert.deepEqual(failures({ ServiceName: name }), [], String(name));
    assert.ok(includesAll(failures({ ServiceName: undefined, KeyFiles: [{ Version: 0, Path: '/k' }] }), 'ServiceName is required with key files'));
    assert.ok(includesAll(failures({ ServiceName: undefined, EphemeralKeyStorage: 'Native' }), 'ServiceName is required with native ephemeral keys'));
    for (const [name, reason] of [['.service', "can't start with '.'"], ['my..service', "can't contain '..'"], ['my-service', 'U+002D'], ['a'.repeat(129), 'at most 128']]) {
      assert.ok(includesAll(failures({ ServiceName: name }), 'ServiceName is invalid: ', reason!), name);
    }
  });

  it('checks every range', () => {
    const cases: [Partial<KeyRingOptions>, string][] = [
      [{ EphemeralKeyRotationHours: 0 }, 'EphemeralKeyRotationHours must be between 1 and 596'], [{ EphemeralKeyRotationHours: 597 }, 'EphemeralKeyRotationHours must be between 1 and 596'],
      [{ EphemeralKeyRotationHours: 1193 }, 'EphemeralKeyRotationHours must be between 1 and 596'],
      [{ EphemeralKeyRetentionHours: 0 }, 'EphemeralKeyRetentionHours must be between 1 and 87600'],
      [{ EphemeralKeyRetentionHours: 87_601 }, 'EphemeralKeyRetentionHours must be between 1 and 87600'],
    ];
    for (const [change, reason] of cases) assert.ok(includesAll(failures(change), reason), reason);
  });

  it('checks algorithms and ephemeral key storage', () => {
    assert.ok(includesAll(failures({ Algorithm: 3 as AeadAlgorithm }), 'Algorithm must be Aes256Gcm or ChaCha20Poly1305'));
    assert.ok(includesAll(failures({ EphemeralKeyStorage: 'Disk' as 'Native' }), 'EphemeralKeyStorage must be Managed or Native'));
    assert.ok(includesAll(failures({ KeyFiles: [{ Version: 0, Path: '/k', Algorithm: 0 as AeadAlgorithm }] }), 'KeyFiles version 0 has an unknown algorithm'));
  });

  it('refuses contradictory settings', () => {
    assert.ok(includesAll(failures({ DisableEphemeralKeyRotation: true, EphemeralKeyRotationHours: 6 }), "DisableEphemeralKeyRotation and EphemeralKeyRotationHours can't both be set"));
  });

  it('checks the keys', () => {
    assert.ok(includesAll(failures({ EphemeralKeys: [] }), 'At least one key file or ephemeral key is required'));
    assert.ok(includesAll(failures({ KeyFiles: [{ Version: 0, Path: ' ' }] }), 'KeyFiles version 0 is missing a path'));
    assert.ok(includesAll(failures({ KeyFiles: [{ Version: 1, Path: '/a' }, { Version: 0, Path: '/b' }, { Version: 0, Path: '/c' }] }),
      'Version 1 is registered more than once', 'Version 0 is registered more than once'));
  });

  it('refuses a key file above every ephemeral version unless rotation is disabled', () => {
    const layout: Partial<KeyRingOptions> = { KeyFiles: [{ Version: 3, Path: '/etc/app/key.v3' }], EphemeralKeys: [2] };
    assert.ok(includesAll(failures(layout), 'Key file version 3 is above every ephemeral version', 'or set DisableEphemeralKeyRotation'));
    assert.deepEqual(failures({ ...layout, DisableEphemeralKeyRotation: true }), []);
  });

  it('reports every failure at once', () => {
    assert.ok(includesAll(validateKeyRingOptions({ EphemeralKeyRotationHours: 0, Algorithm: 7 as AeadAlgorithm }),
      'EphemeralKeyRotationHours must be', 'Algorithm must be', 'At least one key file'));
  });
});

describe('keyRingConfigFromOptions', () => {
  it('carries every setting, converting retention hours to minutes', () => {
    const factory = new RecordingFactory();
    const config = keyRingConfigFromOptions({
      ServiceName: 'com.example.orders', Algorithm: AeadAlgorithm.ChaCha20Poly1305, EphemeralKeyStorage: 'Native', EphemeralKeyRotationHours: 6,
      EphemeralKeyRetentionHours: 48, KeyFiles: [{ Version: 1, Path: '/etc/app/key.v1', Algorithm: AeadAlgorithm.Aes256Gcm }], EphemeralKeys: [2],
    }, factory);
    assert.equal(config.cryptoProviderFactory, factory);
    assert.equal(config.serviceName, 'com.example.orders');
    assert.equal(config.algorithm, AeadAlgorithm.ChaCha20Poly1305);
    assert.equal(config.ephemeralKeyStorage, 'Native');
    assert.equal(config.ephemeralKeyRotationHours, 6);
    assert.equal(config.ephemeralKeyRetentionMinutes, 48 * 60);
    assert.deepEqual(config.keyFiles, new Map([[1, { path: '/etc/app/key.v1', algorithm: AeadAlgorithm.Aes256Gcm }]]));
    assert.deepEqual(config.ephemeralKeys, [2]);
  });

  it('leaves unset settings at their defaults, and maps disabled rotation', () => {
    const plain = keyRingConfigFromOptions({ EphemeralKeys: [1] }, new RecordingFactory());
    assert.equal(plain.serviceName, undefined);
    assert.equal(plain.algorithm, undefined);
    assert.equal(plain.ephemeralKeyStorage, undefined);
    assert.equal(plain.ephemeralKeyRotationHours, undefined);
    assert.equal(plain.ephemeralKeyRetentionMinutes, undefined);
    assert.ok(keyRingConfigFromOptions({ EphemeralKeys: [1], DisableEphemeralKeyRotation: true }, new RecordingFactory()).disableEphemeralKeyRotation);
  });

  it('refuses invalid options, listing every failure', () => {
    assert.throws(() => keyRingConfigFromOptions({ KeyFiles: [{ Version: 1, Path: '' }] }, new RecordingFactory()),
      (e: unknown) => e instanceof InvalidOptionsError && e.failures.length >= 2 && e.message.includes('ServiceName is required with key files'));
  });
});

describe('keyRingOptionsFromJson', () => {
  it('builds a working ring from an appsettings.json section, the way .NET binds it', async () => {
    const document = JSON.stringify({
      Logging: { LogLevel: { Default: 'Information' } },
      security: {
        hkdfguard: {
          serviceName: 'com.example.orders', ALGORITHM: 'chacha20poly1305', ephemeralKeyStorage: 'managed',
          KeyFiles: [{ version: 1, path: 'keys/key.v1', algorithm: '1' }], EphemeralKeys: { 0: '2' }, SomeSettingThisPortDoesNotKnow: true,
          KeyRefreshInterval: 60, // removed in 0.9.4: ignored like any unknown field
        },
      },
    });
    const options = keyRingOptionsFromJson(document, 'Security:HkdfGuard');
    assert.deepEqual(options, {
      ServiceName: 'com.example.orders', Algorithm: AeadAlgorithm.ChaCha20Poly1305, EphemeralKeyStorage: 'Managed',
      KeyFiles: [{ Version: 1, Path: 'keys/key.v1', Algorithm: AeadAlgorithm.Aes256Gcm }], EphemeralKeys: [2],
    });

    const factory = new RecordingFactory();
    const ring = await buildKeyRing(keyRingConfigFromOptions(options, factory));
    try {
      assert.equal(ring.currentVersion, 2);
      assert.equal(ring.get(1).algorithm, AeadAlgorithm.Aes256Gcm);
      assert.equal(ring.get(2).algorithm, AeadAlgorithm.ChaCha20Poly1305);
      assert.equal(factory.requests[0]!.keyFilePath, resolve('keys/key.v1'));
    } finally {
      await ring.close();
    }
  });

  it('reads booleans from strings, and the whole document for an empty section', () => {
    assert.deepEqual(keyRingOptionsFromJson('{"ServiceName":"svc","EphemeralKeys":[1],"DisableEphemeralKeyRotation":"True"}', ''),
      { ServiceName: 'svc', EphemeralKeys: [1], DisableEphemeralKeyRotation: true });
  });

  it('refuses a member named twice in one object, anywhere in the document, naming it but no value', () => {
    for (const [document, name] of [
      ['{"HkdfGuard":{"ServiceName":"a","ServiceName":"b"}}', 'ServiceName'],
      ['{"HkdfGuard":{"KeyFiles":[{"Version":1,"Path":"/k1","Path":"/hunter2"}]}}', 'Path'],
      ['{"HkdfGuard":{"ServiceName":"a"},"HkdfGuard":{"ServiceName":"hunter2"}}', 'HkdfGuard'],
      ['{"Other":{"x":"hunter2","x":"y"},"HkdfGuard":{"ServiceName":"a"}}', 'x'],
    ] as const) {
      assert.throws(() => keyRingOptionsFromJson(document),
        (e: unknown) => e instanceof HkdfGuardError && e.code === 'ERR_HKDFGUARD_INVALID_OPTIONS_JSON' && e.message.includes(`names '${name}' more than once`)
          && !e.message.includes('hunter2'), document);
    }
    // Members differing in case are still matched ignoring case, as before.
    assert.deepEqual(keyRingOptionsFromJson('{"HkdfGuard":{"ServiceName":"a","x":{"k":1},"y":{"k":2}}}'), { ServiceName: 'a' });
  });

  it('never repeats a value or the document in its errors', () => {
    const secret = 'Password=hunter2';
    for (const document of [
      `{"HkdfGuard":{"EphemeralKeyRotationHours":"${secret}"}}`, `{"HkdfGuard":{"DisableEphemeralKeyRotation":"${secret}"}}`,
      `{"HkdfGuard":{"EphemeralKeys":["${secret}"]}}`, `{"HkdfGuard":{"KeyFiles":[{"Version":"${secret}","Path":"/k"}]}}`,
      `{"HkdfGuard":{"Algorithm":"${secret}"}}`, `{"HkdfGuard":{"EphemeralKeyStorage":"${secret}"}}`,
      `{"HkdfGuard":{"ServiceName":"${secret}"},}`, `{"ConnectionStrings":"${secret}" "HkdfGuard":{}}`,
    ]) {
      assert.throws(() => keyRingOptionsFromJson(document), (e: unknown) => e instanceof HkdfGuardError && !e.message.includes('hunter2'), document);
    }
    assert.throws(() => keyRingOptionsFromJson('{"HkdfGuard":{"EphemeralKeyRotationHours":"six"}}'), /'HkdfGuard:EphemeralKeyRotationHours' must be an integer, got a string\./);
    assert.throws(() => keyRingOptionsFromJson('{"HkdfGuard":{"EphemeralKeyRotationHours":1.5}}'), /got a number with a fraction\./);
    assert.throws(() => keyRingOptionsFromJson('{"HkdfGuard":{"Algorithm":"aes128"}}'), /'HkdfGuard:Algorithm' must be Aes256Gcm or ChaCha20Poly1305, got a string\./);
  });

  it('reports a missing section, bad JSON, or a value of the wrong type', () => {
    const cases: [string, string][] = [
      ['{"Other":{}}', 'HkdfGuard'], ['{"Security":{}}', 'Security:HkdfGuard'], ['{"HkdfGuard":', 'HkdfGuard'],
      ['{"Security":"x"}', 'Security:HkdfGuard'], ['{"HkdfGuard":{"EphemeralKeyRotationHours":"six"}}', 'HkdfGuard'],
      ['{"HkdfGuard":{"DisableEphemeralKeyRotation":"maybe"}}', 'HkdfGuard'], ['{"HkdfGuard":{"EphemeralKeys":"1"}}', 'HkdfGuard'],
      ['{"HkdfGuard":{"ServiceName":7}}', 'HkdfGuard'], ['{"HkdfGuard":[]}', 'HkdfGuard'], ['{"HkdfGuard":{"Algorithm":3}}', 'HkdfGuard'],
      ['{"HkdfGuard":{"EphemeralKeyStorage":"disk"}}', 'HkdfGuard'],
    ];
    for (const [document, section] of cases) {
      assert.throws(() => keyRingOptionsFromJson(document, section), (e: unknown) => e instanceof HkdfGuardError && e.code === 'ERR_HKDFGUARD_INVALID_OPTIONS_JSON', document);
    }
  });
});
