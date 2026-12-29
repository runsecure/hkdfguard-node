// Synthetic ELF images holding notes, for the tests that read the version a library states.

/** One note, its name and contents padded to `alignment`. */
export function note(name: string, type: number, contents: string | Uint8Array, alignment = 4): Uint8Array {
  const bytes = Buffer.from(contents as string);
  const padded = (size: number) => Math.ceil(size / alignment) * alignment;
  const contentsAt = padded(12 + name.length);
  const image = Buffer.alloc(contentsAt + padded(bytes.length));
  image.writeUInt32LE(name.length, 0);
  image.writeUInt32LE(bytes.length, 4);
  image.writeUInt32LE(type, 8);
  image.write(name, 12, 'latin1');
  bytes.copy(image, contentsAt);
  return image;
}

export const versionNote = (version: string, alignment = 4) => note('HKDFGuard\0', 1, version, alignment);

/** A minimal ELF image with one PT_NOTE segment, of the alignment given, per element of `segments`. */
export function noteElf(alignment: number, ...segments: Uint8Array[]): Uint8Array {
  const headers = Buffer.alloc(64 + 56 * segments.length);
  headers.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  headers.writeBigUInt64LE(64n, 32);
  headers.writeUInt16LE(56, 54);
  headers.writeUInt16LE(segments.length, 56);
  let offset = headers.length;
  segments.forEach((segment, i) => {
    const at = 64 + i * 56;
    headers.writeUInt32LE(4, at);
    headers.writeBigUInt64LE(BigInt(offset), at + 8);
    headers.writeBigUInt64LE(BigInt(segment.length), at + 32);
    headers.writeBigUInt64LE(BigInt(alignment), at + 48);
    offset += segment.length;
  });
  return new Uint8Array(Buffer.concat([headers, ...segments]));
}
