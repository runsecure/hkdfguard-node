import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/** macOS extended-ACL rights a test sets raw (sys/kauth.h KAUTH_ACE_GENERIC_*), which chmod +a can't. */
export const MAC_ACE_GENERIC_ALL = 1 << 21;
export const MAC_ACE_GENERIC_WRITE = 1 << 23;
export const MAC_ACE_GENERIC_READ = 1 << 24;

// Gives a path one extended ACL entry letting "everyone" have a raw rights word, through
// setattrlist(ATTR_CMN_EXTENDED_SECURITY): a struct kauth_filesec behind an attrreference_t.
const SOURCE = `#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <unistd.h>
int main(int argc, char** argv) {
  if (argc != 3) return 2;
  uint32_t rights = (uint32_t)strtoul(argv[2], NULL, 0), v;
  static const uint8_t everyone[16] = {0xab,0xcd,0xef,0xab,0xcd,0xef,0xab,0xcd,0xef,0xab,0xcd,0xef,0,0,0,0x0c};
  uint8_t buffer[8 + 44 + 24] = {0};
  v = 8; memcpy(buffer, &v, 4);
  v = 44 + 24; memcpy(buffer + 4, &v, 4);
  uint8_t* filesec = buffer + 8;
  v = 0x012cc16d; memcpy(filesec, &v, 4);
  v = 1; memcpy(filesec + 36, &v, 4);
  memcpy(filesec + 44, everyone, 16);
  v = 1; memcpy(filesec + 60, &v, 4); /* KAUTH_ACE_PERMIT */
  memcpy(filesec + 64, &rights, 4);
  struct attrlist list = {0};
  list.bitmapcount = ATTR_BIT_MAP_COUNT;
  list.commonattr = ATTR_CMN_EXTENDED_SECURITY;
  if (setattrlist(argv[1], &list, buffer, sizeof buffer, FSOPT_NOFOLLOW) != 0) { perror("setattrlist"); return 1; }
  return 0;
}
`;

let tool: string | null | undefined;

/**
 * macOS: a function giving a path one extended ACL entry that lets "everyone" have `rights`, a raw
 * rights word - the generic rights included, which chmod +a can't set and ls -le shows as granting
 * nothing, though the kernel honours them. Remove it with `chmod -N`. Built with the C compiler the
 * native add-ons were built with; null where there is none, or not on macOS.
 */
export function rawMacAclSetter(): ((path: string, rights: number) => void) | null {
  if (tool === undefined) {
    tool = null;
    if (process.platform === 'darwin') {
      try {
        const folder = mkdtempSync(join(tmpdir(), 'hkdfguard-rawacl-'));
        writeFileSync(join(folder, 'setrawacl.c'), SOURCE);
        execFileSync('/usr/bin/cc', ['-o', join(folder, 'setrawacl'), join(folder, 'setrawacl.c')], { stdio: 'pipe' });
        tool = join(folder, 'setrawacl');
      } catch {
        tool = null;
      }
    }
  }
  const built = tool;
  return built === null ? null : (path, rights) => { execFileSync(built, [path, `0x${rights.toString(16)}`], { stdio: 'pipe' }); };
}
