import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { certificate, nameDer, pem, rsaKey } from './certificates.test-support.js';
import * as der from './der.js';
import { DistinguishedName } from './dn.js';
import { InvalidCertificateFileError } from './errors.js';
import { parseCertificates } from './files.js';
import { parseCertificate } from './x509.js';

/** `der` with the first UTCTime (its notBefore) replaced by `time`, 13 characters like it. */
function withNotBefore(certificateDer: Buffer, time: string): Buffer {
  const at = certificateDer.indexOf(Buffer.from([0x17, 0x0d]));
  const patched = Buffer.from(certificateDer);
  patched.write(time, at + 2, 'latin1');
  return patched;
}

function subjectOf(name: Buffer): DistinguishedName {
  return parseCertificate(certificate(rsaKey(), { subject: name }), 'test').subject;
}

describe('validity times', () => {
  // Only the parser's own reading is checked: the signature no longer covers the patched bytes, and
  // nothing here verifies it.
  const issued = certificate(rsaKey(), { now: new Date(Date.UTC(2024, 0, 15)) });

  it('reads a time that exists, a leap day included', () => {
    assert.equal(parseCertificate(withNotBefore(issued, '240229120000Z'), 'test').notBefore.toISOString(), '2024-02-29T12:00:00.000Z');
    assert.equal(parseCertificate(withNotBefore(issued, '491231235959Z'), 'test').notBefore.toISOString(), '2049-12-31T23:59:59.000Z');
  });

  it('refuses a field out of range rather than rolling it into the next', () => {
    for (const time of ['991399999999Z', '241301000000Z', '240230000000Z', '230229000000Z', '240100000000Z', '240101240000Z', '240101236000Z',
      '240101235960Z', '240431000000Z']) {
      assert.throws(() => parseCertificate(withNotBefore(issued, time), 'test'),
        (e: unknown) => e instanceof InvalidCertificateFileError && /doesn't exist/.test((e as Error).message), time);
    }
  });
});

describe('DistinguishedName', () => {
  it("matches a certificate's whole subject, ignoring case, never a part of it", () => {
    const subject = subjectOf(nameDer('CN=api.example.com, O=Contoso'));
    assert.ok(subject.matches(DistinguishedName.parse('CN=api.example.com, O=Contoso')));
    assert.ok(subject.matches(DistinguishedName.parse('cn=API.EXAMPLE.COM;o=contoso')));
    assert.ok(!subject.matches(DistinguishedName.parse('CN=api.example.com')));
    assert.ok(!subject.matches(DistinguishedName.parse('CN=api, O=Contoso')));
    assert.ok(!subject.matches(DistinguishedName.parse('O=Contoso, CN=api.example.com')));
    assert.ok(!subject.matches(DistinguishedName.parse('CN=api.example.com, O=Contoso, C=US')));
  });

  it('compares a value decoded, whatever its string type', () => {
    for (const tag of [der.UTF8_STRING, 0x13, 0x1e]) {
      assert.ok(subjectOf(nameDer('CN=api.example.com, O=Contoso', tag)).matches(DistinguishedName.parse('CN=api.example.com, O=Contoso')), `tag ${tag}`);
    }
    assert.ok(subjectOf(nameDer('CN=Zürich')).matches(DistinguishedName.parse('CN=ZÜRICH')));
  });

  it('ignores case character for character, as OrdinalIgnoreCase does', () => {
    assert.ok(subjectOf(nameDer('CN=straße')).matches(DistinguishedName.parse('CN=STRAßE')));
    assert.ok(!subjectOf(nameDer('CN=straße')).matches(DistinguishedName.parse('CN=STRASSE')));
  });

  it('never folds a non-ASCII character onto an ASCII one', () => {
    // The dotless i (U+0131) and the long s (U+017F) upper-case to I and S.
    assert.ok(!subjectOf(nameDer('CN=apı.example.com')).matches(DistinguishedName.parse('CN=api.example.com')));
    assert.ok(!subjectOf(nameDer('CN=api.example.com')).matches(DistinguishedName.parse('CN=apı.example.com')));
    assert.ok(!subjectOf(nameDer('CN=ſecure')).matches(DistinguishedName.parse('CN=secure')));
    assert.ok(subjectOf(nameDer('CN=élan')).matches(DistinguishedName.parse('CN=ÉLAN')));
  });

  it('refuses malformed UTF-8 and a UniversalString value that is no character', () => {
    const name = (tag: number, contents: Buffer) => der.read(der.encode(der.SEQUENCE,
      der.encode(der.SET, der.encode(der.SEQUENCE, der.encodeOid('2.5.4.3'), der.encode(tag, contents)))));
    assert.throws(() => DistinguishedName.fromDer(name(der.UTF8_STRING, Buffer.from([0x61, 0xff, 0x62]))), (error: unknown) => error instanceof der.DerError);
    for (const point of [0x110000, 0xd800]) {
      const contents = Buffer.alloc(4);
      contents.writeUInt32BE(point);
      assert.throws(() => DistinguishedName.fromDer(name(0x1c, contents)), (error: unknown) => error instanceof der.DerError, point.toString(16));
    }
  });

  it('reads a quoted or escaped value', () => {
    const subject = subjectOf(nameDer('CN=a, O=Contoso'));
    for (const text of ['CN="a", O="Contoso"', 'CN=\\61, O=Contoso', 'CN = a ,  O = Contoso ']) {
      assert.ok(subject.matches(DistinguishedName.parse(text)), text);
    }
    assert.equal(DistinguishedName.parse('CN="a, ""b"""').toString(), 'CN="a, ""b"""');
    assert.equal(DistinguishedName.parse('CN=\\C3\\A9t\\E9').toString(), 'CN=été');
    assert.equal(DistinguishedName.parse('CN=a\\ ').toString(), 'CN="a "');
  });

  it('matches a multi-valued relative name in any order', () => {
    const name = der.encode(der.SEQUENCE, der.encode(der.SET,
      der.encode(der.SEQUENCE, der.encodeOid('2.5.4.3'), der.encode(der.UTF8_STRING, Buffer.from('a'))),
      der.encode(der.SEQUENCE, der.encodeOid('2.5.4.11'), der.encode(der.UTF8_STRING, Buffer.from('b')))));
    const subject = subjectOf(name);
    assert.ok(subject.matches(DistinguishedName.parse('CN=a + OU=b')));
    assert.ok(subject.matches(DistinguishedName.parse('OU=b + CN=a')));
    assert.ok(!subject.matches(DistinguishedName.parse('CN=a, OU=b')));
  });

  it("refuses what isn't a distinguished name", () => {
    for (const text of ['', 'api.example.com', 'XX=a', 'CN="a', 'CN="a" b', 'CN=a\\', '1=a']) {
      assert.throws(() => DistinguishedName.parse(text), TypeError, text);
    }
  });

  it('renders a name as .NET does', () => {
    assert.equal(subjectOf(nameDer('CN=api.example.com, OU=Web, O=Contoso, C=US')).toString(), 'CN=api.example.com, OU=Web, O=Contoso, C=US');
    assert.equal(DistinguishedName.parse('E=a@b.c, DC=example, OID.1.2.3.4=x').toString(), 'E=a@b.c, DC=example, OID.1.2.3.4=x');
  });
});

// Security review LM1: node:crypto's X509Certificate reads a PEM block before DER, so a certificate
// whose DER holds another certificate's PEM text would parse as that other one there, and as itself
// in this package's reader.
describe('one certificate, one parse', () => {
  const inner = certificate(rsaKey(), { subject: 'CN=inner-B', notBeforeDays: -40, notAfterDays: -10 });
  const outer = certificate(rsaKey(), {
    subject: 'CN=outer-A',
    extraExtensionValue: Buffer.concat([Buffer.from('\n', 'latin1'), pem(inner)]),
  });

  it('reads a certificate whose DER holds another certificate in PEM as itself, in both readers', () => {
    const parsed = parseCertificate(outer, 'the outer certificate');

    assert.equal(parsed.x509.subject, 'CN=outer-A');
    assert.equal(parsed.subject.toString(), 'CN=outer-A');
    assert.ok(parsed.x509.raw.equals(outer));
    assert.equal(parsed.x509.validToDate.getTime(), parsed.notAfter.getTime());
    // Before the fix node:crypto read the embedded, expired inner-B here.
    assert.ok(parsed.x509.validToDate.getTime() > Date.now());
  });

  it('refuses a certificate with bytes after it', () => {
    assert.throws(() => parseCertificate(Buffer.concat([outer, Buffer.from([0])]), 'the padded certificate'), InvalidCertificateFileError);
  });

  it('parses an ordinary certificate the same way in both readers', () => {
    const plain = certificate(rsaKey(), { subject: 'CN=plain' });
    const parsed = parseCertificate(plain, 'test');
    assert.ok(parsed.x509.raw.equals(plain));
    assert.equal(parsed.x509.subject, 'CN=plain');
  });

  // Security review LM4: a certificate file is DER or PEM, and was told apart by searching it for
  // "-----BEGIN", so the outer certificate's DER file was read as the embedded inner-B.
  it('reads a DER certificate file holding another certificate in PEM as that one DER certificate', () => {
    const parsed = parseCertificates(outer, 'outer.der');

    assert.equal(parsed.length, 1);
    assert.equal(parsed[0]!.subject.toString(), 'CN=outer-A');
    assert.ok(parsed[0]!.x509.raw.equals(outer));
  });

  it('refuses DER followed by PEM text, rather than reading either', () => {
    const file = Buffer.concat([outer, Buffer.from('\n', 'latin1'), pem(inner)]);
    assert.throws(() => parseCertificates(file, 'mixed.der'), InvalidCertificateFileError);
  });

  it('still reads a PEM file holding that DER, as the certificates its blocks hold', () => {
    const parsed = parseCertificates(Buffer.concat([pem(outer), pem(inner)]), 'bundle.pem');
    assert.deepEqual(parsed.map((one) => one.subject.toString()), ['CN=outer-A', 'CN=inner-B']);
    assert.ok(parsed[0]!.x509.raw.equals(outer));
  });

  it('still reads a PEM file with text before its blocks, and a plain DER file', () => {
    const plain = certificate(rsaKey(), { subject: 'CN=plain' });
    const commented = Buffer.concat([Buffer.from('\ufeffsubject=CN = plain\n', 'utf8'), pem(plain)]);
    assert.equal(parseCertificates(commented, 'commented.pem')[0]!.subject.toString(), 'CN=plain');
    assert.equal(parseCertificates(plain, 'plain.der')[0]!.subject.toString(), 'CN=plain');
  });
});
