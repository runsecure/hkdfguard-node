// TLS handshakes with file keys, over a local node:tls server: a server presenting the certificate
// and chain a PKCS#12 or PEM file gives (configureServer, and an SNICallback's context), a client
// that trusts it alone, and client authentication.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import {
  certificate, ecKey, FakePasswords, fixture, fixtureCertificateDer, handshake, loader, pem, pemOptions, pfxOptions, pkcs12, rsaKey, trustedDirectory, utf8,
} from './certificates.test-support.js';
import { createServer, type Server } from 'node:tls';
import { ClosedError, InvalidArgumentError } from '@runsecure/hkdfguard-abstractions';
import { NoPrivateKeyError } from './index.js';

// Where the files the tests write go: a folder readTrustedFile trusts, or none, with the tests skipped.
const { directory, skip, cleanUp } = trustedDirectory('hkdfguard-certificate-tls-');
after(cleanUp);

const realNow = {};

describe('createSecureContext with a file key', { skip }, () => {
  for (const [file, certificateFile] of [['openssl-aes.pfx', 'rsa.crt'], ['openssl-ec.pfx', 'ec.crt'], ['dotnet-default.pfx', 'rsa.crt']] as const) {
    it(`serves a TLS handshake from ${file}, to a client trusting the certificate alone`, async () => {
      const server = await loader({ passwords: new FakePasswords(), ...realNow }).load(pfxOptions(fixture(file)));
      // The certificate alone, from its PEM file.
      const trusted = await loader(realNow).load(pemOptions(fixture(certificateFile), undefined, null, { requirePrivateKey: false }));
      const { serverCertificate } = await handshake((s) => server.configureServer(s), trusted.createSecureContext());
      assert.ok(serverCertificate.equals(server.certificate.raw));
      await server.close();
      await trusted.close();
    });
  }

  // Security review L20: a pinned trust-only file trusted its pinned certificate and the rest of the file.
  it('trusts only the certificate Thumbprint pins in a trust-only bundle, not the rest of its file', async () => {
    const caKey = rsaKey(1);
    const ca = certificate(caKey, { subject: 'CN=Bundled CA', now: new Date(), notAfterDays: 2 });
    const serverLeaf = certificate(ecKey(), { issuer: { key: caKey, name: 'CN=Bundled CA' }, ca: false, now: new Date(), notAfterDays: 2 });
    const pinned = certificate(rsaKey(), { subject: 'CN=Pinned CA', now: new Date(), notAfterDays: 2 });
    const write = (name: string, data: Buffer | string) => {
      const path = join(directory!, name);
      writeFileSync(path, data);
      return path;
    };
    const server = await loader({ passwords: new FakePasswords(), ...realNow }).load(pemOptions(write('l20-server.crt', pem(serverLeaf)),
      write('l20-server.key', ecKey().privateKey.export({ format: 'pem', type: 'pkcs8', cipher: 'aes-256-cbc', passphrase: utf8() }))));
    const bundle = pemOptions(write('l20-bundle.crt', pem(pinned, ca)), undefined, null, { requirePrivateKey: false });

    const unpinned = await loader(realNow).load(bundle);
    assert.equal(unpinned.chain.length, 1);
    assert.ok((await handshake((s) => server.configureServer(s), unpinned.createSecureContext())).serverCertificate.equals(serverLeaf));

    const pin = await loader(realNow).load({ ...bundle, thumbprint: createHash('sha256').update(pinned).digest('hex') });
    assert.ok(pin.certificate.raw.equals(pinned));
    assert.deepEqual(pin.chain, []);
    await assert.rejects(handshake((s) => server.configureServer(s), pin.createSecureContext()));

    for (const loaded of [server, unpinned, pin]) await loaded.close();
  });

  it('serves the chain of a PEM file with an encrypted key, and authenticates a client', async () => {
    const caKey = rsaKey(1);
    const ca = certificate(caKey, { subject: 'CN=Test CA', now: new Date(), notAfterDays: 2 });
    const serverLeaf = certificate(ecKey(), { issuer: { key: caKey, name: 'CN=Test CA' }, ca: false, now: new Date(), notAfterDays: 2 });
    const clientLeaf = certificate(rsaKey(), { subject: 'CN=client.example.com', issuer: { key: caKey, name: 'CN=Test CA' }, ca: false, now: new Date(), notAfterDays: 2 });
    const write = (name: string, data: Buffer | string) => {
      const path = join(directory!, name);
      writeFileSync(path, data);
      return path;
    };
    const serverCertificatePath = write('server.crt', pem(serverLeaf, ca));
    const serverKeyPath = write('server.key', ecKey().privateKey.export({ format: 'pem', type: 'pkcs8', cipher: 'aes-256-cbc', passphrase: utf8() }));
    const clientPath = write('client.pfx', pkcs12({ keys: [rsaKey().privateKey], certificates: [clientLeaf, ca], password: utf8() }));
    const caPath = write('ca.crt', pem(ca));

    const server = await loader({ passwords: new FakePasswords(), ...realNow }).load(pemOptions(serverCertificatePath, serverKeyPath));
    const client = await loader({ passwords: new FakePasswords(), ...realNow }).load(pfxOptions(clientPath));
    const trust = await loader(realNow).load(pemOptions(caPath, undefined, null, { requirePrivateKey: false }));
    const caPem = pem(ca);
    const result = await handshake((s) => server.configureServer(s, { ca: caPem, minVersion: 'TLSv1.3' }), client.createSecureContext({ ca: caPem }),
      { clientCertificate: true });
    assert.ok(result.serverCertificate.equals(serverLeaf));
    assert.ok(result.clientCertificate?.equals(clientLeaf));
    // A client trusting the CA alone, through a certificate loaded without its key.
    const again = await handshake((s) => server.configureServer(s), trust.createSecureContext());
    assert.ok(again.serverCertificate.equals(serverLeaf));
    // A context for an SNICallback; each keeps its own copy of the key, and outlives close().
    const context = server.createSecureContext();
    await server.close();
    assert.ok((await handshake(() => {}, trust.createSecureContext(), { sni: context })).serverCertificate.equals(serverLeaf));
    assert.throws(() => server.configureServer(createServer()), ClosedError);
    await client.close();
    await trust.close();
  });

  it('trusts a PKCS#12 certificate alone when loaded without its key, though the file holds it', async () => {
    const server = await loader({ passwords: new FakePasswords(), ...realNow }).load(pfxOptions(fixture('openssl-ec.pfx')));
    const trusted = await loader({ passwords: new FakePasswords(), ...realNow }).load(pfxOptions(fixture('openssl-ec.pfx'), 'tls-password', { requirePrivateKey: false }));
    assert.equal(trusted.hasPrivateKey, false);
    // With ca set by the certificate, which it refuses to be given: a context with the file's key would take one.
    assert.throws(() => trusted.createSecureContext({ ca: 'x' }), InvalidArgumentError);
    const { serverCertificate } = await handshake((s) => server.configureServer(s), trusted.createSecureContext());
    assert.ok(serverCertificate.equals(server.certificate.raw));
    await server.close();
    await trusted.close();
  });

  it("keeps a server's own trust and protocol settings when only the certificate changes", async () => {
    const loaded = await loader({ passwords: new FakePasswords(), ...realNow }).load(pfxOptions(fixture('openssl-ec.pfx')));
    const caPem = pem(certificate(rsaKey(1), { subject: 'CN=Client CA' }));
    const settings = (server: Server) => server as unknown as { ca?: unknown; minVersion?: unknown; ciphers?: unknown };
    const server = createServer({ ca: caPem, minVersion: 'TLSv1.3', requestCert: true });
    try {
      // As after a renewal: nothing repeated, nothing lost.
      loaded.configureServer(server);
      assert.equal(settings(server).ca, caPem);
      assert.equal(settings(server).minVersion, 'TLSv1.3');
      // One that is named replaces the server's, undefined included; the rest stay.
      loaded.configureServer(server, { minVersion: 'TLSv1.2' });
      assert.equal(settings(server).minVersion, 'TLSv1.2');
      assert.equal(settings(server).ca, caPem);
      loaded.configureServer(server, { ca: undefined });
      assert.equal(settings(server).ca, undefined);
      assert.equal(settings(server).minVersion, 'TLSv1.2');
    } finally {
      server.close();
      await loaded.close();
    }
  });

  it("refuses options that are the certificate's own to set", async () => {
    const loaded = await loader({ passwords: new FakePasswords(), ...realNow }).load(pfxOptions(fixture('openssl-ec.pfx')));
    for (const name of ['key', 'cert', 'pfx', 'passphrase', 'privateKeyEngine', 'privateKeyIdentifier']) {
      assert.throws(() => loaded.createSecureContext({ [name]: 'x' }), InvalidArgumentError, name);
    }
    const trusted = await loader(realNow).load(pemOptions(fixture('ec.crt'), undefined, null, { requirePrivateKey: false }));
    assert.throws(() => trusted.createSecureContext({ ca: 'x' }), InvalidArgumentError);
    assert.throws(() => trusted.configureServer(createServer()), NoPrivateKeyError);
    assert.throws(() => loaded.configureServer({} as Server), InvalidArgumentError);
    assert.ok(trusted.certificate.raw.equals(fixtureCertificateDer('ec.crt')));
    await loaded.close();
    await trusted.close();
  });
});
