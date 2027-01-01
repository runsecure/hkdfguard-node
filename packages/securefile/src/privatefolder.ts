import { win32 } from 'node:path';
import { InvalidArgumentError } from '@runsecure/hkdfguard-abstractions';
import { KeyFileError, UnsupportedPlatformError } from './errors.js';
import { windowsAddon, type WindowsAddon } from './native.js';
import { FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, whyNotPrivateFolder } from './windows.js';

const ERROR_FILE_NOT_FOUND = 2;
const ERROR_PATH_NOT_FOUND = 3;
const ERROR_ACCESS_DENIED = 5;

/**
 * Creates `folder` if it doesn't exist, and refuses it unless only this process's user and the
 * administrators can change it, so that whatever is written into it stays as written (P-11, 27
 * December 2026 review). It, and every folder above it, must pass {@link whyNotPrivateFolder} and,
 * the drive's root aside, be a folder and not a symbolic link, junction or other reparse point.
 *
 * They are checked from the root down, and a missing folder is created only once the one above it has
 * passed, so nothing is created through a link, and no one else can swap a folder that has passed for
 * another, during the check or the writes that follow it, which are by path. Windows only.
 *
 * @param folder The folder, absolute and normalized (path.resolve).
 * @param create Creates one folder, whose parent exists; one already there by then isn't an error.
 * @throws InvalidArgumentError (rejecting) someone else could change it or a folder above it, or one of them is a link or isn't a folder
 * @throws KeyFileError (rejecting) a folder's permissions can't be read
 * @throws UnsupportedPlatformError (rejecting) the add-on isn't built, or was built before this check
 */
export async function preparePrivateWindowsFolder(folder: string, create: (folder: string) => Promise<void>): Promise<void> {
  await prepareFolders(windowsAddon(), folder, create);
}

/** {@link preparePrivateWindowsFolder} over the add-on given. */
export async function prepareFolders(addon: WindowsAddon, folder: string, create: (folder: string) => Promise<void>): Promise<void> {
  if (addon.currentUserSid === undefined) {
    throw new UnsupportedPlatformError('The native add-on of @runsecure/hkdfguard-securefile was built by an earlier version, which can\'t check a folder to '
      + 'write into. Run "npm rebuild @runsecure/hkdfguard-securefile".');
  }
  const user = addon.currentUserSid();
  if (user === null) throw new KeyFileError('EIO', folder, `'${folder}' could not be checked: this process's user could not be read.`);
  const refused = (why: string) => new InvalidArgumentError(`'${folder}' isn't a folder only this user and administrators can change: ${why}. Nothing was `
    + 'written. Remove that access, with inherited permissions if it comes from them, or write to a folder under this user\'s profile.');

  const folders: string[] = [];
  for (let item = folder; ; item = win32.dirname(item)) {
    folders.unshift(item);
    if (win32.dirname(item) === item) break;
  }
  for (const [index, item] of folders.entries()) {
    // The form Node's fs gives Windows, which has no length limit and keeps a trailing '.' or space
    // that Windows would otherwise drop: the folder checked is then the one written to.
    const path = win32.toNamespacedPath(item);
    // Permissions before attributes: they are read through a link, so a link put there afterwards is seen.
    let security = addon.namedSecurity(path);
    if (index > 0 && (security === ERROR_FILE_NOT_FOUND || security === ERROR_PATH_NOT_FOUND)) {
      await create(item);
      security = addon.namedSecurity(path);
    }
    if (typeof security === 'number') {
      const code = security === ERROR_ACCESS_DENIED ? 'EACCES' : security === ERROR_FILE_NOT_FOUND || security === ERROR_PATH_NOT_FOUND ? 'ENOENT' : 'EIO';
      throw new KeyFileError(code, item, `The permissions of '${item}' could not be read (Windows error ${security}).`);
    }
    if (index > 0) {
      const attributes = addon.fileAttributes(path); // every bit set when they can't be read, so refused as a link
      if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) !== 0) {
        throw refused(`'${item}' is a symbolic link, junction or other reparse point; write to the real folder`);
      }
      if ((attributes & FILE_ATTRIBUTE_DIRECTORY) === 0) throw refused(`'${item}' isn't a folder`);
    }
    const why = whyNotPrivateFolder(security, item, index === folders.length - 1 ? 'last' : index === 0 ? 'root' : 'above', user, addon.accountName);
    if (why !== undefined) throw refused(why);
  }
}
