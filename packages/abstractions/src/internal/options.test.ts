import { strict as assert } from 'node:assert';
import { describe, it } from 'node:test';
import { InvalidArgumentError } from '../errors.js';
import { asciiLower, configurationMember, configurationMembers, nearestOptionName, optionalSwitch, ownOptions, quoteOptionName } from './options.js';

const fail = (message: string) => new Error(message);

describe('option names (security review L33, L34, H16)', () => {
  it('folds ASCII case only', () => {
    assert.equal(asciiLower('KeyFiles'), 'keyfiles');
    assert.equal(asciiLower('\u212AeyFiles'), '\u212Aeyfiles');
    assert.equal(asciiLower('\u0130D'), '\u0130d');
  });

  it('quotes a name with anything outside printable ASCII escaped, and cut short', () => {
    assert.equal(quoteOptionName('\u212AeyFiles'), "'\\u212AeyFiles'");
    assert.equal(quoteOptionName('a\nb'), "'a\\u000Ab'");
    assert.equal(quoteOptionName('x'.repeat(100)), `'${'x'.repeat(64)}...'`);
  });

  it('suggests a near name, and none for one far off', () => {
    assert.equal(nearestOptionName('EphemeralKeysStorage', ['EphemeralKeyStorage', 'EphemeralKeys']), 'EphemeralKeyStorage');
    assert.equal(nearestOptionName('thumbprint', ['Thumbprint']), 'Thumbprint');
    assert.equal(nearestOptionName('ConnectionStrings', ['Path', 'Version']), undefined);
  });

  it('configurationMembers matches ignoring ASCII case, refusing an unknown name or two that fold equal', () => {
    assert.deepEqual(configurationMembers({ path: '/k', VERSION: 1 }, ['Version', 'Path'], 'KeyFiles:0', fail), new Map<string, unknown>([['Path', '/k'], ['Version', 1]]));
    assert.throws(() => configurationMembers({ Path: '/a', path: '/b' }, ['Path'], 'KeyFiles:0', fail), /'KeyFiles:0' gives 'Path' more than once/);
    assert.throws(() => configurationMembers({ '\u212Aey': 1 }, ['Key'], 'S', fail), /'S' has an unknown option '\\u212Aey'\. Did you mean 'Key'\?/);
    assert.throws(() => configurationMembers(JSON.parse('{"__proto__":{"Key":1}}') as Record<string, unknown>, ['Key'], 'S', fail), /unknown option '__proto__'/);
  });

  it('configurationMember finds a section ignoring ASCII case, refusing two that fold equal', () => {
    assert.deepEqual(configurationMember({ hkdfguard: { a: 1 }, Other: 2 }, 'HkdfGuard', 'doc', fail), { a: 1 });
    assert.equal(configurationMember({ '\u212Adfguard': 1 }, 'Kdfguard', 'doc', fail), undefined);
    assert.throws(() => configurationMember({ HkdfGuard: 1, hkdfguard: 2 }, 'HkdfGuard', 'doc', fail), /'doc' gives 'HkdfGuard' more than once/);
  });

  it('ownOptions copies own members to an object without a prototype, refusing unknown ones and non-plain objects', () => {
    interface Options { readonly retryMax?: number; readonly follow?: boolean }
    const copy = ownOptions<Options>({ retryMax: 3 }, ['retryMax', 'follow'], 'Opts');
    assert.equal(Object.getPrototypeOf(copy), null);
    assert.deepEqual({ ...copy }, { retryMax: 3 });
    assert.throws(() => ownOptions<Options>({ RetryMax: 3 } as never, ['retryMax', 'follow'], 'Opts', 'ERR_X'),
      (e: unknown) => e instanceof InvalidArgumentError && e.code === 'ERR_X' && e.message === "'Opts' has an unknown option 'RetryMax'. Options built in code spell it 'retryMax'.");
    assert.throws(() => ownOptions<Options>(Object.create({ follow: true }) as Options, ['follow'], 'Opts'), /must be a plain object/);
    assert.throws(() => ownOptions<Options>(new (class { follow = true })() as Options, ['follow'], 'Opts'), /must be a plain object/);
    for (const bad of [null, 'x', [1]]) assert.throws(() => ownOptions(bad as never, [], 'Opts'), /must be an options object/);
    assert.doesNotThrow(() => ownOptions(Object.create(null) as Options, ['follow'], 'Opts'));
    Object.defineProperty(Object.prototype, 'follow', { value: true, configurable: true, writable: true });
    try {
      assert.equal(ownOptions<Options>({}, ['follow'], 'Opts').follow, undefined);
    } finally {
      delete (Object.prototype as Record<string, unknown>).follow;
    }
  });

  it('optionalSwitch takes undefined or a boolean only (L35)', () => {
    assert.equal(optionalSwitch(undefined, 's'), false);
    assert.equal(optionalSwitch(true, 's'), true);
    assert.equal(optionalSwitch(false, 's'), false);
    for (const value of ['false', 'true', 0, 1, null]) assert.throws(() => optionalSwitch(value, 'flag'), /flag must be true or false/, String(value));
  });
});
