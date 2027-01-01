/**
 * What HkdfGuard's own packages share, and nothing else should use: it can change in any release.
 */
export { preparePrivateWindowsFolder } from '../privatefolder.js';
export { unixAclWriters, type AclWriter } from '../unix.js';
