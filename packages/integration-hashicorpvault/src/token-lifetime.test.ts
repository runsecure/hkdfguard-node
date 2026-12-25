import { strict as assert } from 'node:assert';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { HkdfGuardError } from '@runsecure/hkdfguard-abstractions';
import { RecordingKey } from '@runsecure/hkdfguard-test-support';
import { VaultClientOptions } from './client-options.js';
import { decrypt, harness, makeProtector, makeRing, type Harness } from './fake-vault.test-support.js';
import { decryptToken } from './http.js';
import { findDataIds, isTokenLookup } from './lookup.js';
import { StaticVaultToken } from './token.js';

const TOKEN = 'hvs.CAESIheld';

describe('StaticVaultToken as its ring rotates', () => {
  // Rotates ring to `version` as an ephemeral rotation does, then retires the version before.
  async function rotate(ring: ReturnType<typeof makeRing>, version: number): Promise<void> {
    ring.add(version, new RecordingKey());
    await ring.remove(version - 1);
  }

  it('stops decrypting once its key retires, saying why, without a ring', async () => {
    const ring = makeRing();
    const protector = makeProtector(ring);
    const token = StaticVaultToken.protect(protector, TOKEN);
    await rotate(ring, 2);
    const held = await token.getToken();
    assert.throws(() => decryptToken(protector, held, 'the protector'),
      (e: unknown) => e instanceof HkdfGuardError && e.code === 'ERR_HKDFGUARD_INVALID_VAULT_TOKEN' && /keepCurrent/.test(e.message));
  });

  it('keeps decrypting when protect is given the ring, or keepCurrent is called', async () => {
    const ring = makeRing();
    const protector = makeProtector(ring);
    const given = StaticVaultToken.protect(protector, TOKEN, ring);
    const login = new StaticVaultToken(protector.encrypt(TOKEN));
    assert.equal(login.keepCurrent(protector, ring), login);
    for (let version = 2; version <= 5; version++) await rotate(ring, version);
    assert.equal(await decrypt(protector, given), TOKEN);
    assert.equal(await decrypt(protector, login), TOKEN);
  });

  it("is left as it was when the protector can't decrypt it", async () => {
    const ring = makeRing();
    const foreign = makeProtector().encrypt(TOKEN);
    const token = new StaticVaultToken(foreign).keepCurrent(makeProtector(ring), ring);
    await rotate(ring, 2);
    assert.equal(await token.getToken(), foreign);
  });

  it('is kept current from the environment when given the ring', async () => {
    const ring = makeRing();
    const protector = makeProtector(ring);
    const options = VaultClientOptions.fromEnvironment(protector, { VAULT_TOKEN: TOKEN }, { keyRing: ring });
    await rotate(ring, 2);
    assert.equal(await decrypt(protector, options.token as StaticVaultToken), TOKEN);
  });

  it('refuses a missing protector or ring', () => {
    const ring = makeRing();
    const token = new StaticVaultToken('x');
    assert.throws(() => token.keepCurrent(undefined as never, ring), TypeError);
    assert.throws(() => token.keepCurrent(makeProtector(ring), undefined as never), TypeError);
  });
});

describe('a token Vault sends back as data', () => {
  let h: Harness;
  beforeEach(async () => { h = await harness(); });
  afterEach(() => h.closeAll());
  const stars = '*'.repeat(TOKEN.length);
  const held = (token = TOKEN) => StaticVaultToken.protect(h.protector, token);
  const body = (id: string) => JSON.stringify({ data: { id, policies: ['root'], nested: { id: 'kept' } } });

  for (const path of ['auth/token/lookup-self', 'auth/token/lookup', 'team/a/auth/token/lookup-self', 'auth/token/lookup-self/']) {
    it(`is overwritten in a response from ${path}, whoever's it is`, async () => {
      h.vault.answer(200, body('hvs.someone'));
      const data = (await h.client({ token: held() }).read(path))?.data;
      assert.equal(data?.id?.asString(), '*'.repeat(11));
      assert.equal(data?.nested?.member('id').asString(), 'kept');
    });
  }

  it('is overwritten in the generated lookup models', async () => {
    h.vault.answer(200, body(TOKEN));
    const response = await h.client({ token: held() }).auth.tokenLookUpSelf();
    assert.doesNotMatch(JSON.stringify(response), new RegExp(TOKEN));
  });

  it("is overwritten in any other response when it is the token sent, escaped or not, or the client's own", async () => {
    const client = h.client({ token: held() });
    h.vault.answer(200, body(TOKEN));
    assert.equal((await client.read('proxied/lookup'))?.data?.id?.asString(), stars);
    h.vault.answer(200, body(TOKEN).replace('hvs.', '\\u0068vs.'));
    assert.match((await client.read('proxied/lookup'))!.data!.id!.asString(), /^\*+$/);
    h.vault.answer(200, body(TOKEN));
    assert.equal((await client.unwrap(held('hvs.wrapping')))?.data?.id?.asString(), stars);
  });

  it('leaves every other id alone', async () => {
    h.vault.answer(200, body('entity-1'));
    assert.equal((await h.client({ token: held() }).read('identity/entity/name/x'))?.data?.id?.asString(), 'entity-1');
    h.vault.answer(200, body('entity-1'));
    assert.equal((await h.client().read('identity/entity/name/x'))?.data?.id?.asString(), 'entity-1');
  });

  it('recognises the endpoints however their path is escaped', () => {
    assert.ok(isTokenLookup('https://v/v1/auth%2Ftoken/lookup-self'));
    assert.ok(isTokenLookup('https://v/v1/%FF/auth%2ftoken/lookup?x=1'));
    assert.ok(!isTokenLookup('https://v/v1/auth/token/lookup-accessor'));
    assert.ok(!isTokenLookup('https://v/v1/secret?p=/auth/token/lookup'));
  });

  it('finds the ids before a fault in malformed JSON, and every duplicate', () => {
    const find = (json: string) => findDataIds(Buffer.from(json)).map(({ start, end }) => json.slice(start, end));
    assert.deepEqual(find('{"data":{"id":"a","id":"b","id":3},"id":"c"'), ['a', 'b']);
    assert.deepEqual(find('{"data":["id"]}'), []);
    assert.deepEqual(find(''), []);
  });
});
