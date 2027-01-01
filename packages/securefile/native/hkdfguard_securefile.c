/*
 * The native half of @runsecure/hkdfguard-securefile: the Win32 calls a Windows key-file read needs
 * and Node.js doesn't expose. It returns facts only; every decision - what is trusted, what is
 * refused, and how each failure is reported - is made in TypeScript (src/windows.ts and
 * src/trustedfile.ts), where it is tested on every platform.
 *
 *   - fullPath / longPath: GetFullPathNameW (a relative path resolved against the working directory)
 *     and GetLongPathNameW (an 8.3 short name expanded).
 *   - driveType / fileAttributes: GetDriveTypeW of a drive root; GetFileAttributesW of a folder, its
 *     reparse-point bit in particular.
 *   - openFile / finalPath / fileSecurity / readFile / closeFile: the key file opened with read
 *     sharing only (CreateFileW), the path its handle actually refers to
 *     (GetFinalPathNameByHandleW), its owner and DACL read through that same handle
 *     (GetSecurityInfo), and its contents read through it (ReadFile).
 *   - fileTime: when that file was last written, through the same handle (GetFileTime).
 *   - namedSecurity: a folder's owner and DACL, by path (GetNamedSecurityInfoW).
 *   - sddlSecurity: a descriptor written in SDDL, parsed exactly as the others are - for the tests.
 *   - canonicalSid / accountName: a SID string's canonical form; the account a SID names.
 *   - currentUserSid: the user this process runs as (OpenProcessToken, GetTokenInformation).
 *
 * Only kernel32 and advapi32 are called, both linked at build time, never loaded by name at run time;
 * the linker's /DEPENDENTLOADFLAG (binding.gyp) makes the loader resolve them from System32 only,
 * never from the application's directory or PATH.
 *
 * On Linux and macOS it reads only what Node's fs can't: a path's access control list, which can
 * grant write to accounts the permission bits don't show.
 *   - posixAcl (Linux): the raw system.posix_acl_access extended attribute (lgetxattr, in libc).
 *   - extendedAcl (macOS): the extended ACL's entries (acl_get_link_np), each principal resolved
 *     to a user or group id (mbr_uuid_to_id), both in libSystem.
 *   - filesystem (macOS): whether the filesystem a path is on is a local one, and its name (statfs).
 * Neither ACL read follows a symbolic link: the walk in src/unix.ts reads each component itself.
 */
#define NAPI_VERSION 8
/* FORTIFY_SOURCE: level 2 unless the toolchain already sets one (a distribution's default of 3 is
 * kept, not lowered), and only in an optimised build, where glibc applies it - before any include. */
#if !defined(_FORTIFY_SOURCE) && defined(__OPTIMIZE__) && !defined(_MSC_VER)
#define _FORTIFY_SOURCE 2
#endif
#include <stddef.h>
#include <node_api.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

/* The longest path Windows supports, plus its terminator. */
#define MAX_PATH_CHARS 32768

#define CHECK(call)                                                       \
  do {                                                                    \
    if ((call) != napi_ok) {                                              \
      napi_throw_error(env, NULL, "hkdfguard_securefile: " #call " failed"); \
      return NULL;                                                        \
    }                                                                     \
  } while (0)

/* --- N-API helpers ------------------------------------------------------------------------------ */

static napi_value js_null(napi_env env) {
  napi_value value;
  napi_get_null(env, &value);
  return value;
}

static napi_value js_undefined(napi_env env) {
  napi_value value;
  napi_get_undefined(env, &value);
  return value;
}

static napi_value js_uint(napi_env env, uint32_t n) {
  napi_value value;
  napi_create_uint32(env, n, &value);
  return value;
}

static napi_value js_wide(napi_env env, const wchar_t* w) {
  napi_value value;
  napi_create_string_utf16(env, (const char16_t*)w, NAPI_AUTO_LENGTH, &value);
  return value;
}

static void throw_win32(napi_env env, const char* what, DWORD error) {
  char message[256];
  snprintf(message, sizeof message, "%s failed with Windows error %lu", what, (unsigned long)error);
  napi_throw_error(env, NULL, message);
}

/* A UTF-16 copy of a JS string argument; free() it. NULL (with an exception pending) on failure,
 * including a string with an embedded NUL, which would truncate the path Windows sees. */
static wchar_t* wide_arg(napi_env env, napi_value value) {
  size_t length;
  if (napi_get_value_string_utf16(env, value, NULL, 0, &length) != napi_ok) {
    napi_throw_type_error(env, NULL, "hkdfguard_securefile: expected a string");
    return NULL;
  }
  wchar_t* w = malloc(sizeof(wchar_t) * (length + 1));
  if (w == NULL) {
    napi_throw_error(env, NULL, "hkdfguard_securefile: out of memory");
    return NULL;
  }
  size_t copied = 0;
  if (napi_get_value_string_utf16(env, value, (char16_t*)w, length + 1, &copied) != napi_ok || copied != length) {
    /* Unread, w holds nothing to measure: wcslen would run past it. */
    free(w);
    napi_throw_error(env, NULL, "hkdfguard_securefile: could not read a string argument");
    return NULL;
  }
  if (wcslen(w) != length) {
    free(w);
    napi_throw_type_error(env, NULL, "hkdfguard_securefile: a string argument contains NUL");
    return NULL;
  }
  return w;
}

/* The one string argument of a call; NULL with an exception pending on failure. */
static wchar_t* single_wide_arg(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
    napi_throw_type_error(env, NULL, "hkdfguard_securefile: expected one argument");
    return NULL;
  }
  return wide_arg(env, argv[0]);
}

/* --- Paths -------------------------------------------------------------------------------------- */

/* fullPath(path): GetFullPathNameW - absolute and normalized, a relative path resolved against the
 * working directory. Short names are left as they are; see longPath. */
static napi_value full_path(napi_env env, napi_callback_info info) {
  wchar_t* path = single_wide_arg(env, info);
  if (path == NULL) return NULL;
  wchar_t* buffer = malloc(sizeof(wchar_t) * MAX_PATH_CHARS);
  if (buffer == NULL) {
    free(path);
    napi_throw_error(env, NULL, "hkdfguard_securefile: out of memory");
    return NULL;
  }
  DWORD length = GetFullPathNameW(path, MAX_PATH_CHARS, buffer, NULL);
  DWORD error = GetLastError();
  free(path);
  napi_value result = NULL;
  if (length == 0 || length >= MAX_PATH_CHARS) {
    throw_win32(env, "GetFullPathNameW", length == 0 ? error : ERROR_FILENAME_EXCED_RANGE);
  } else {
    result = js_wide(env, buffer);
  }
  free(buffer);
  return result;
}

/* longPath(path): GetLongPathNameW - every 8.3 short name expanded - or null when it fails, as it
 * does for a path whose last component doesn't exist. */
static napi_value long_path(napi_env env, napi_callback_info info) {
  wchar_t* path = single_wide_arg(env, info);
  if (path == NULL) return NULL;
  wchar_t* buffer = malloc(sizeof(wchar_t) * MAX_PATH_CHARS);
  if (buffer == NULL) {
    free(path);
    napi_throw_error(env, NULL, "hkdfguard_securefile: out of memory");
    return NULL;
  }
  DWORD length = GetLongPathNameW(path, buffer, MAX_PATH_CHARS);
  free(path);
  napi_value result = length == 0 || length >= MAX_PATH_CHARS ? js_null(env) : js_wide(env, buffer);
  free(buffer);
  return result;
}

/* driveType(root): GetDriveTypeW of a drive root such as "C:\", a DRIVE_* value. */
static napi_value drive_type(napi_env env, napi_callback_info info) {
  wchar_t* root = single_wide_arg(env, info);
  if (root == NULL) return NULL;
  UINT type = GetDriveTypeW(root);
  free(root);
  return js_uint(env, type);
}

/* fileAttributes(path): GetFileAttributesW - the item's own attributes, a link not followed - or
 * INVALID_FILE_ATTRIBUTES (every bit set, the reparse-point bit included) when it can't be read. */
static napi_value file_attributes(napi_env env, napi_callback_info info) {
  wchar_t* path = single_wide_arg(env, info);
  if (path == NULL) return NULL;
  DWORD attributes = GetFileAttributesW(path);
  free(path);
  return js_uint(env, attributes);
}

/* --- Security descriptors ----------------------------------------------------------------------- */

/* A SID as its string form, or null if there is none or it isn't valid. */
static napi_value sid_value(napi_env env, PSID sid) {
  LPWSTR text = NULL;
  if (sid == NULL || !IsValidSid(sid) || !ConvertSidToStringSidW(sid, &text)) return js_null(env);
  napi_value value = js_wide(env, text);
  LocalFree(text);
  return value;
}

/* { owner, daclAbsent, aces: [{ type, flags, mask, sid }] } for a security descriptor. owner is null
 * when there is none; daclAbsent is true for a missing or NULL DACL, which grants everyone full
 * control. An ACE's sid is read only for the four types whose layout puts it right after the mask -
 * allowed, denied and their callback forms - and is null for every other type (the object ACEs). */
static napi_value describe_descriptor(napi_env env, PSECURITY_DESCRIPTOR descriptor) {
  PSID owner = NULL;
  BOOL defaulted = FALSE;
  if (!GetSecurityDescriptorOwner(descriptor, &owner, &defaulted)) {
    throw_win32(env, "GetSecurityDescriptorOwner", GetLastError());
    return NULL;
  }
  BOOL present = FALSE;
  PACL dacl = NULL;
  if (!GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted)) {
    throw_win32(env, "GetSecurityDescriptorDacl", GetLastError());
    return NULL;
  }

  napi_value result, aces, absent;
  CHECK(napi_create_object(env, &result));
  CHECK(napi_set_named_property(env, result, "owner", sid_value(env, owner)));
  CHECK(napi_get_boolean(env, !present || dacl == NULL, &absent));
  CHECK(napi_set_named_property(env, result, "daclAbsent", absent));
  CHECK(napi_create_array(env, &aces));
  if (present && dacl != NULL) {
    for (DWORD i = 0; i < dacl->AceCount; i++) {
      LPVOID raw = NULL;
      if (!GetAce(dacl, i, &raw) || raw == NULL) {
        throw_win32(env, "GetAce", GetLastError());
        return NULL;
      }
      const ACE_HEADER* header = raw;
      const ACCESS_ALLOWED_ACE* ace = raw; /* the mask follows the header in every ACE type */
      int sid_follows_mask = header->AceType == ACCESS_ALLOWED_ACE_TYPE || header->AceType == ACCESS_DENIED_ACE_TYPE
        || header->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE || header->AceType == ACCESS_DENIED_CALLBACK_ACE_TYPE;
      /* Nothing past the ACE's own size is read, as in hkdfguard_native.c (security review L31): an
         ACE too short for its mask, or for the SID its type puts after the mask (the count checked
         first, then the length the count gives), refuses the whole descriptor. */
      DWORD sid_offset = (DWORD)offsetof(ACCESS_ALLOWED_ACE, SidStart);
      BOOL too_short = header->AceSize < sizeof(ACE_HEADER) + sizeof(ACCESS_MASK);
      if (!too_short && sid_follows_mask) {
        too_short = header->AceSize < sid_offset + GetSidLengthRequired(0)
          || header->AceSize < sid_offset + GetSidLengthRequired(((const SID*)&ace->SidStart)->SubAuthorityCount)
          || !IsValidSid((PSID)&ace->SidStart);
      }
      if (too_short) {
        napi_throw_error(env, NULL, "hkdfguard_securefile: the DACL holds an access control entry too short for what its type says it holds");
        return NULL;
      }
      napi_value entry;
      CHECK(napi_create_object(env, &entry));
      CHECK(napi_set_named_property(env, entry, "type", js_uint(env, header->AceType)));
      CHECK(napi_set_named_property(env, entry, "flags", js_uint(env, header->AceFlags)));
      CHECK(napi_set_named_property(env, entry, "mask", js_uint(env, ace->Mask)));
      CHECK(napi_set_named_property(env, entry, "sid", sid_follows_mask ? sid_value(env, (PSID)&ace->SidStart) : js_null(env)));
      CHECK(napi_set_element(env, aces, i, entry));
    }
  }
  CHECK(napi_set_named_property(env, result, "aces", aces));
  return result;
}

/* A descriptor the system allocated, described and freed. */
static napi_value describe_and_free(napi_env env, PSECURITY_DESCRIPTOR descriptor) {
  napi_value result = describe_descriptor(env, descriptor);
  LocalFree(descriptor);
  return result;
}

/* namedSecurity(path): a file or folder's owner and DACL, by path - or the Windows error number. */
static napi_value named_security(napi_env env, napi_callback_info info) {
  wchar_t* path = single_wide_arg(env, info);
  if (path == NULL) return NULL;
  PSECURITY_DESCRIPTOR descriptor = NULL;
  DWORD error = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                      NULL, NULL, NULL, NULL, &descriptor);
  free(path);
  if (error != ERROR_SUCCESS) return js_uint(env, error);
  return describe_and_free(env, descriptor);
}

/* sddlSecurity(sddl): a descriptor written in SDDL, described as the others are - or null if the
 * SDDL isn't valid. For the tests: it builds descriptors a real file would be hard to give. */
static napi_value sddl_security(napi_env env, napi_callback_info info) {
  wchar_t* sddl = single_wide_arg(env, info);
  if (sddl == NULL) return NULL;
  PSECURITY_DESCRIPTOR descriptor = NULL;
  BOOL converted = ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, NULL);
  free(sddl);
  if (!converted) return js_null(env);
  return describe_and_free(env, descriptor);
}

/* canonicalSid(text): a SID string in its canonical form, as ConvertStringSidToSidW reads it (it
 * also accepts the SDDL aliases, such as "BA"), or null if it isn't a SID. */
static napi_value canonical_sid(napi_env env, napi_callback_info info) {
  wchar_t* text = single_wide_arg(env, info);
  if (text == NULL) return NULL;
  PSID sid = NULL;
  BOOL converted = ConvertStringSidToSidW(text, &sid);
  free(text);
  if (!converted) return js_null(env);
  napi_value result = sid_value(env, sid);
  LocalFree(sid);
  return result;
}

/* currentUserSid(): the SID of the user this process runs as, from its token. */
static napi_value current_user_sid(napi_env env, napi_callback_info info) {
  (void)info;
  HANDLE token = NULL;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    throw_win32(env, "OpenProcessToken", GetLastError());
    return NULL;
  }
  /* TOKEN_USER and the longest SID it can point to, which Windows writes after it. */
  union {
    TOKEN_USER user;
    BYTE bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
  } buffer;
  DWORD length = 0;
  BOOL read = GetTokenInformation(token, TokenUser, &buffer, sizeof buffer, &length);
  DWORD error = read ? ERROR_SUCCESS : GetLastError();
  CloseHandle(token);
  if (!read) {
    throw_win32(env, "GetTokenInformation", error);
    return NULL;
  }
  return sid_value(env, buffer.user.User.Sid);
}

/* accountName(sid): the account a SID string names, as DOMAIN\name (or name alone), or null if it
 * names none here. For messages only. */
static napi_value account_name(napi_env env, napi_callback_info info) {
  wchar_t* text = single_wide_arg(env, info);
  if (text == NULL) return NULL;
  PSID sid = NULL;
  BOOL converted = ConvertStringSidToSidW(text, &sid);
  free(text);
  if (!converted) return js_null(env);

  wchar_t name[256], domain[256], described[520];
  DWORD name_length = 256, domain_length = 256;
  SID_NAME_USE use;
  napi_value result = js_null(env);
  if (LookupAccountSidW(NULL, sid, name, &name_length, domain, &domain_length, &use)) {
    if (domain[0] != L'\0') {
      _snwprintf_s(described, 520, _TRUNCATE, L"%s\\%s", domain, name);
      result = js_wide(env, described);
    } else {
      result = js_wide(env, name);
    }
  }
  LocalFree(sid);
  return result;
}

/* --- The opened file ---------------------------------------------------------------------------- */

typedef struct {
  HANDLE handle; /* INVALID_HANDLE_VALUE once closed */
} open_file;

static void free_open_file(napi_env env, void* data, void* hint) {
  (void)env;
  (void)hint;
  open_file* file = data;
  if (file->handle != INVALID_HANDLE_VALUE) CloseHandle(file->handle);
  free(file);
}

/* Marks this add-on's open-file externals: any other external - another add-on's - is refused
 * before its data is cast to an open_file. */
static const napi_type_tag OPEN_FILE_TAG = { 0x2f8e61d4a7b3c095ULL, 0xd30b5a9c1e6f4728ULL };

/* Whether value is one of this add-on's open-file externals. */
static int is_open_file(napi_env env, napi_value value) {
  napi_valuetype type;
  bool tagged = false;
  return napi_typeof(env, value, &type) == napi_ok && type == napi_external
         && napi_check_object_type_tag(env, value, &OPEN_FILE_TAG, &tagged) == napi_ok && tagged;
}

/* The open file a handle argument names; NULL with an exception pending if it isn't one or is closed. */
static open_file* file_arg(napi_env env, napi_value value) {
  void* data = NULL;
  if (!is_open_file(env, value) || napi_get_value_external(env, value, &data) != napi_ok || data == NULL) {
    napi_throw_type_error(env, NULL, "hkdfguard_securefile: expected an open key file");
    return NULL;
  }
  open_file* file = data;
  if (file->handle == INVALID_HANDLE_VALUE) {
    napi_throw_error(env, NULL, "hkdfguard_securefile: the key file has been closed");
    return NULL;
  }
  return file;
}

/* How long openFile waits for CreateFileW before cancelling it, in milliseconds. An open returns at
 * once unless another process holds an opportunistic lock on the file - which any account that may
 * read it can take - and doesn't acknowledge the break: the open then waits for as long as that
 * process likes, on the thread that runs JavaScript. */
#define OPEN_TIMEOUT_MS 5000

typedef struct {
  HANDLE thread; /* the thread calling CreateFileW, with THREAD_TERMINATE: what CancelSynchronousIo needs */
  HANDLE opened; /* signalled once CreateFileW has returned */
} open_watch;

/* Cancels the watched thread's CreateFileW if it hasn't returned within OPEN_TIMEOUT_MS, and again
 * each interval until it has. A cancel finds nothing to cancel once the open has returned: the
 * watched thread does no other I/O before this one exits (see open_for_reading). */
static DWORD WINAPI cancel_slow_open(LPVOID parameter) {
  const open_watch* watch = parameter;
  while (WaitForSingleObject(watch->opened, OPEN_TIMEOUT_MS) == WAIT_TIMEOUT) CancelSynchronousIo(watch->thread);
  return 0;
}

#ifndef ERROR_REPARSE_POINT_ENCOUNTERED
#define ERROR_REPARSE_POINT_ENCOUNTERED 4395L
#endif

/* Refuses an opened handle that is a reparse point - a link in the path's last component, opened as
 * itself (FILE_FLAG_OPEN_REPARSE_POINT) rather than followed - or anything but a file on disk (a
 * pipe, a device): closed, INVALID_HANDLE_VALUE returned and the reason in *error. */
static HANDLE refuse_unless_plain_file(HANDLE handle, DWORD* error) {
  FILE_ATTRIBUTE_TAG_INFO tag;
  if (GetFileType(handle) != FILE_TYPE_DISK) {
    *error = ERROR_BAD_FILE_TYPE;
  } else if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &tag, sizeof tag)) {
    *error = GetLastError();
  } else if ((tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    *error = ERROR_REPARSE_POINT_ENCOUNTERED;
  } else {
    *error = ERROR_SUCCESS;
    return handle;
  }
  CloseHandle(handle);
  return INVALID_HANDLE_VALUE;
}

/* CreateFileW for reading, with read sharing only, given OPEN_TIMEOUT_MS: the handle, or
 * INVALID_HANDLE_VALUE with the Windows error in *error - ERROR_OPERATION_ABORTED for an open that
 * was cancelled, ERROR_REPARSE_POINT_ENCOUNTERED for a link, ERROR_BAD_FILE_TYPE for what isn't a
 * file on disk. A link in the last component is opened as itself, never followed, and a pipe
 * reached anyway may only identify this process, never act as it (SECURITY_IDENTIFICATION). An open
 * that can't be watched isn't made. Runs on the JavaScript thread or a worker's: it touches no
 * JavaScript value. */
static HANDLE open_for_reading(const wchar_t* path, DWORD* error) {
  open_watch watch;
  HANDLE watchdog = NULL;
  HANDLE handle = INVALID_HANDLE_VALUE;
  watch.thread = NULL;
  watch.opened = NULL;
  *error = ERROR_SUCCESS;
  if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &watch.thread, THREAD_TERMINATE, FALSE, 0)) {
    *error = GetLastError();
    watch.thread = NULL;
  }
  if (*error == ERROR_SUCCESS) {
    watch.opened = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (watch.opened == NULL) *error = GetLastError();
  }
  if (*error == ERROR_SUCCESS) {
    watchdog = CreateThread(NULL, 0, cancel_slow_open, &watch, 0, NULL);
    if (watchdog == NULL) *error = GetLastError();
  }
  if (*error == ERROR_SUCCESS) {
    handle = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT
                           | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
    *error = GetLastError();
    /* The watchdog exits before this thread does anything else, so a late cancel can't reach a later call. */
    SetEvent(watch.opened);
    WaitForSingleObject(watchdog, INFINITE);
    if (handle != INVALID_HANDLE_VALUE) handle = refuse_unless_plain_file(handle, error);
  }
  if (watchdog != NULL) CloseHandle(watchdog);
  if (watch.opened != NULL) CloseHandle(watch.opened);
  if (watch.thread != NULL) CloseHandle(watch.thread);
  return handle;
}

/* openFile(path): the file opened for reading with read sharing only - refused if another process
 * has it open for writing or without sharing it for reading, and no one can open it for writing
 * while it is held - as an opaque handle, or the Windows error number (ERROR_OPERATION_ABORTED if
 * the open didn't return within OPEN_TIMEOUT_MS). Closed by closeFile, or when the handle is collected. */
static napi_value open_result(napi_env env, HANDLE handle, DWORD error);

static napi_value open_file_call(napi_env env, napi_callback_info info) {
  wchar_t* path = single_wide_arg(env, info);
  if (path == NULL) return NULL;
  DWORD error = ERROR_SUCCESS;
  HANDLE handle = open_for_reading(path, &error);
  free(path);
  return open_result(env, handle, error);
}

/* What openFile returns for an open's outcome: the handle, owned by a new opaque value, or the
 * Windows error number. NULL with an exception pending (the handle closed) if the value can't be made. */
static napi_value open_result(napi_env env, HANDLE handle, DWORD error) {
  if (handle == INVALID_HANDLE_VALUE) return js_uint(env, error);

  open_file* file = malloc(sizeof *file);
  if (file == NULL) {
    CloseHandle(handle);
    napi_throw_error(env, NULL, "hkdfguard_securefile: out of memory");
    return NULL;
  }
  file->handle = handle;
  napi_value result;
  if (napi_create_external(env, file, free_open_file, NULL, &result) != napi_ok) {
    CloseHandle(handle);
    free(file);
    napi_throw_error(env, NULL, "hkdfguard_securefile: napi_create_external failed");
    return NULL;
  }
  if (napi_type_tag_object(env, result, &OPEN_FILE_TAG) != napi_ok) {
    /* The external's finalizer frees file; the handle is closed here, at once. */
    CloseHandle(file->handle);
    file->handle = INVALID_HANDLE_VALUE;
    napi_throw_error(env, NULL, "hkdfguard_securefile: napi_type_tag_object failed");
    return NULL;
  }
  return result;
}

/* --- openFileAsync: timed opens on the add-on's own threads -------------------------------------
 *
 * An open an opportunistic lock holds up keeps its thread for up to OPEN_TIMEOUT_MS. Made on libuv's
 * thread pool - which dns.lookup, async fs, crypto and zlib share, four threads by default - a few
 * such files held every pool thread, process-wide. A cap kept in JavaScript can't stop that: each
 * Worker, and each installed copy of the package, has its own (security review L30, D18). So the
 * opens run here, on OPEN_THREADS threads of this add-on's own, which every Worker and copy in the
 * process shares - the add-on is loaded once per process - and never on the pool. Beside them, as
 * process-wide as they are:
 *  - a queue of opens waiting for a thread, taken in order, except that a path being opened waits
 *    for that open to finish (one open of a path at a time, whoever asked);
 *  - the paths whose open was cancelled in the last OPEN_BACKOFF_MS: one asked for again meanwhile
 *    is answered ERROR_OPERATION_ABORTED at once, without a thread waiting on it again.
 * All of it under opens_lock. The threads are made on first use and live as long as the process, so
 * the add-on is pinned in it first: Node unloads an add-on only Workers loaded when the last of them
 * ends, which would take away the code the threads are running.
 *
 * The environment that asked (a Worker's, say) can end while its open is under way, and its
 * thread-safe function ends with it. So each request has a cleanup hook, which marks it orphaned
 * under opens_lock before Node frees that function, and an open thread hands a request over only
 * under that lock, having seen the mark unset. */

#define OPEN_THREADS 2
#define OPEN_BACKOFF_MS 30000
#define MAX_QUARANTINED_PATHS 256

/* Who has an openFileAsync call's request, changed only under opens_lock. */
typedef enum {
  REQUEST_PENDING = 0, /* the open threads: queued, or being opened */
  REQUEST_SENT,        /* the JavaScript thread that asked: open_complete frees it */
  REQUEST_ORPHANED,    /* the open threads, with no one left to hand it to: they free it */
  REQUEST_UNSENT       /* its environment's cleanup hook: it couldn't be handed over */
} request_state;

/* An openFileAsync call: the path, the outcome its open thread leaves, and how that reaches the
 * JavaScript thread that asked. */
typedef struct open_request {
  struct open_request* next; /* in the queue */
  wchar_t* path;
  HANDLE handle;
  DWORD error;
  napi_deferred deferred;
  napi_threadsafe_function done;
  request_state state;
} open_request;

typedef struct {
  wchar_t* path; /* NULL when the slot is free */
  ULONGLONG until;
} quarantined_path;

static INIT_ONCE opens_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION opens_lock;
static CONDITION_VARIABLE opens_ready;
static open_request* queue_head = NULL;
static open_request* queue_tail = NULL;
static int open_threads = 0;
static const wchar_t* opening[OPEN_THREADS]; /* the path each thread is opening; NULL when idle */
static quarantined_path quarantined[MAX_QUARANTINED_PATHS];

static BOOL CALLBACK init_opens(PINIT_ONCE once, PVOID parameter, PVOID* context) {
  (void)once;
  (void)parameter;
  (void)context;
  InitializeCriticalSection(&opens_lock);
  InitializeConditionVariable(&opens_ready);
  return TRUE;
}

/* Paths compare as Windows compares them: ignoring case. */
static int same_path(const wchar_t* a, const wchar_t* b) {
  return CompareStringOrdinal(a, -1, b, -1, TRUE) == CSTR_EQUAL;
}

/* Under opens_lock: whether path's open was cancelled less than OPEN_BACKOFF_MS ago. Forgets expired entries. */
static int is_quarantined(const wchar_t* path) {
  ULONGLONG now = GetTickCount64();
  int found = 0;
  for (int i = 0; i < MAX_QUARANTINED_PATHS; i++) {
    if (quarantined[i].path == NULL) continue;
    if (now >= quarantined[i].until) {
      free(quarantined[i].path);
      quarantined[i].path = NULL;
    } else if (same_path(quarantined[i].path, path)) {
      found = 1;
    }
  }
  return found;
}

/* Under opens_lock: remembers that path's open was cancelled, for OPEN_BACKOFF_MS - in place of the
 * entry that ends soonest when the table is full. Without memory for the copy, it isn't remembered. */
static void quarantine(const wchar_t* path) {
  int same = -1, empty = -1, soonest = -1;
  for (int i = 0; i < MAX_QUARANTINED_PATHS && same < 0; i++) {
    if (quarantined[i].path == NULL) {
      if (empty < 0) empty = i;
    } else if (same_path(quarantined[i].path, path)) {
      same = i;
    } else if (soonest < 0 || quarantined[i].until < quarantined[soonest].until) {
      soonest = i;
    }
  }
  const int slot = same >= 0 ? same : empty >= 0 ? empty : soonest;
  wchar_t* copy = _wcsdup(path);
  if (copy == NULL) return;
  free(quarantined[slot].path);
  quarantined[slot].path = copy;
  quarantined[slot].until = GetTickCount64() + OPEN_BACKOFF_MS;
}

/* Under opens_lock: takes the first queued request whose path no thread is opening; NULL if none. */
static open_request* take_ready(void) {
  open_request* previous = NULL;
  for (open_request* request = queue_head; request != NULL; previous = request, request = request->next) {
    int busy = 0;
    for (int i = 0; i < OPEN_THREADS; i++) busy |= opening[i] != NULL && same_path(opening[i], request->path);
    if (busy) continue;
    if (previous == NULL) queue_head = request->next;
    else previous->next = request->next;
    if (queue_tail == request) queue_tail = previous;
    request->next = NULL;
    return request;
  }
  return NULL;
}

static void free_request(open_request* request) {
  if (request->handle != INVALID_HANDLE_VALUE) CloseHandle(request->handle);
  free(request->path);
  free(request);
}

/* The cleanup hook of the environment that asked, run on its thread as it ends with the request still
 * registered. Hooks run last added first, so this one runs before the thread-safe function's own,
 * which was added when that was created: the function is still there to give up, and from here on no
 * open thread touches it. */
static void orphan_request(void* argument) {
  open_request* request = argument;
  int unsent;
  EnterCriticalSection(&opens_lock);
  unsent = request->state == REQUEST_UNSENT;
  if (request->state == REQUEST_PENDING) {
    request->state = REQUEST_ORPHANED;
    napi_release_threadsafe_function(request->done, napi_tsfn_abort);
  }
  LeaveCriticalSection(&opens_lock);
  if (unsent) free_request(request);
}

/* On the JavaScript thread that asked: settles the promise with what openFile would have returned.
 * With env NULL the environment is being torn down (a Worker ending): the handle is only closed. */
static void open_complete(napi_env env, napi_value callback, void* context, void* data) {
  (void)callback;
  (void)context;
  open_request* request = data;
  if (env == NULL) {
    free_request(request);
    return;
  }
  /* Taken and given back: the open thread that sent this has then let go of the thread-safe function,
   * so once the hook is gone the environment may end at any time. */
  EnterCriticalSection(&opens_lock);
  LeaveCriticalSection(&opens_lock);
  napi_remove_env_cleanup_hook(env, orphan_request, request);
  napi_value result = open_result(env, request->handle, request->error);
  request->handle = INVALID_HANDLE_VALUE; /* owned by the result now, or closed by open_result */
  if (result != NULL) {
    napi_resolve_deferred(env, request->deferred, result);
  } else {
    napi_value reason = NULL;
    bool pending = false;
    if (napi_is_exception_pending(env, &pending) == napi_ok && pending) napi_get_and_clear_last_exception(env, &reason);
    if (reason == NULL) napi_get_undefined(env, &reason);
    napi_reject_deferred(env, request->deferred, reason);
  }
  free_request(request);
}

/* Under opens_lock: hands a finished request to the JavaScript thread that asked, or frees it if that
 * thread's environment has ended. Either way the open thread is done with it. */
static void deliver(open_request* request) {
  if (request->state == REQUEST_ORPHANED) {
    free_request(request);
    return;
  }
  napi_threadsafe_function done = request->done;
  request->state = REQUEST_SENT; /* before the call: open_complete may free the request at once */
  napi_status status = napi_call_threadsafe_function(done, request, napi_tsfn_nonblocking);
  if (status == napi_ok) {
    napi_release_threadsafe_function(done, napi_tsfn_release);
    return;
  }
  /* Nobody took it. A closing function has already dropped this thread's hold on it, and may be freed
   * at any time: it isn't touched again. The cleanup hook, still registered, frees the request. */
  request->state = REQUEST_UNSENT;
  if (request->handle != INVALID_HANDLE_VALUE) CloseHandle(request->handle);
  request->handle = INVALID_HANDLE_VALUE;
  if (status != napi_closing) napi_release_threadsafe_function(done, napi_tsfn_release);
}

/* An open thread: takes each ready request in turn, and opens its path - unless that path's open was
 * cancelled moments ago - outside the lock. */
static DWORD WINAPI open_thread(LPVOID parameter) {
  const int self = (int)(INT_PTR)parameter;
  EnterCriticalSection(&opens_lock);
  for (;;) {
    open_request* request = take_ready();
    if (request == NULL) {
      SleepConditionVariableCS(&opens_ready, &opens_lock, INFINITE);
      continue;
    }
    if (request->state == REQUEST_ORPHANED) {
      request->error = ERROR_OPERATION_ABORTED; /* nobody wants it: not opened, only freed */
    } else if (is_quarantined(request->path)) {
      request->handle = INVALID_HANDLE_VALUE;
      request->error = ERROR_OPERATION_ABORTED;
    } else {
      opening[self] = request->path;
      LeaveCriticalSection(&opens_lock);
      request->handle = open_for_reading(request->path, &request->error);
      EnterCriticalSection(&opens_lock);
      opening[self] = NULL;
      if (request->handle == INVALID_HANDLE_VALUE && request->error == ERROR_OPERATION_ABORTED) quarantine(request->path);
      /* A request for the same path, passed over meanwhile, is ready now. */
      WakeAllConditionVariable(&opens_ready);
    }
    deliver(request);
  }
  /* No return: the thread lives as long as the process, and MSVC refuses an unreachable one (C4702). */
}

/* Under opens_lock: makes the open threads not yet made, the add-on pinned in the process first.
 * Fails only if there are none at all. */
static int start_open_threads(void) {
  static int pinned = 0;
  if (!pinned) {
    HMODULE module;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)(const void*)&opens_once, &module)) {
      return 0;
    }
    pinned = 1;
  }
  while (open_threads < OPEN_THREADS) {
    HANDLE thread = CreateThread(NULL, 0, open_thread, (LPVOID)(INT_PTR)open_threads, 0, NULL);
    if (thread == NULL) break;
    CloseHandle(thread);
    open_threads++;
  }
  return open_threads > 0;
}

/* openFileAsync(path): openFile, made on one of the add-on's open threads - a promise of the same
 * result - so an open an opportunistic lock holds up keeps neither the JavaScript thread nor libuv's
 * pool. ERROR_OPERATION_ABORTED, at once, for a path whose open was cancelled within OPEN_BACKOFF_MS,
 * by any caller in the process. */
static napi_value open_file_async_call(napi_env env, napi_callback_info info) {
  wchar_t* path = single_wide_arg(env, info);
  if (path == NULL) return NULL;
  InitOnceExecuteOnce(&opens_once, init_opens, NULL, NULL);
  open_request* request = calloc(1, sizeof *request);
  if (request == NULL) {
    free(path);
    napi_throw_error(env, NULL, "hkdfguard_securefile: out of memory");
    return NULL;
  }
  request->path = path;
  request->handle = INVALID_HANDLE_VALUE;
  request->error = ERROR_SUCCESS;
  napi_value promise;
  napi_value name;
  if (napi_create_promise(env, &request->deferred, &promise) != napi_ok
      || napi_create_string_utf8(env, "hkdfguard_securefile.openFileAsync", NAPI_AUTO_LENGTH, &name) != napi_ok
      || napi_create_threadsafe_function(env, NULL, NULL, name, 0, 1, NULL, NULL, NULL, open_complete, &request->done) != napi_ok) {
    free(path);
    free(request);
    napi_throw_error(env, NULL, "hkdfguard_securefile: openFileAsync couldn't be started");
    return NULL;
  }
  /* After the thread-safe function is made, so that it runs before that function's own hook. */
  if (napi_add_env_cleanup_hook(env, orphan_request, request) != napi_ok) {
    napi_release_threadsafe_function(request->done, napi_tsfn_abort);
    free(path);
    free(request);
    napi_throw_error(env, NULL, "hkdfguard_securefile: openFileAsync couldn't be started");
    return NULL;
  }
  EnterCriticalSection(&opens_lock);
  int started = start_open_threads();
  if (started) {
    if (queue_tail == NULL) queue_head = request;
    else queue_tail->next = request;
    queue_tail = request;
    WakeAllConditionVariable(&opens_ready);
  }
  LeaveCriticalSection(&opens_lock);
  if (!started) {
    napi_remove_env_cleanup_hook(env, orphan_request, request);
    napi_release_threadsafe_function(request->done, napi_tsfn_abort);
    free(path);
    free(request);
    napi_throw_error(env, NULL, "hkdfguard_securefile: openFileAsync couldn't start a thread");
    return NULL;
  }
  return promise;
}

/* finalPath(file): GetFinalPathNameByHandleW (FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) - the path of
 * the file the handle actually refers to, after every symbolic link, junction, mount point and
 * substituted drive is resolved, in long-name form (\\?\C:\...). */
static napi_value final_path(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  open_file* file = file_arg(env, argv[0]);
  if (file == NULL) return NULL;

  DWORD capacity = 512;
  for (;;) {
    wchar_t* buffer = malloc(sizeof(wchar_t) * capacity);
    if (buffer == NULL) {
      napi_throw_error(env, NULL, "hkdfguard_securefile: out of memory");
      return NULL;
    }
    DWORD length = GetFinalPathNameByHandleW(file->handle, buffer, capacity, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (length == 0) {
      DWORD error = GetLastError();
      free(buffer);
      throw_win32(env, "GetFinalPathNameByHandleW", error);
      return NULL;
    }
    if (length < capacity) {
      napi_value result = js_wide(env, buffer);
      free(buffer);
      return result;
    }
    free(buffer);
    if (length > MAX_PATH_CHARS) {
      throw_win32(env, "GetFinalPathNameByHandleW", ERROR_FILENAME_EXCED_RANGE);
      return NULL;
    }
    capacity = length; /* too small: length is the size needed, terminator included */
  }
}

/* fileTime(file): when the opened file was last written, read through its handle (GetFileTime) - so
 * it is the time of the very file whose owner and DACL were checked and whose contents are read,
 * never of whatever a path names a moment later - in milliseconds since the Unix epoch. */
static napi_value file_time(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  open_file* file = file_arg(env, argv[0]);
  if (file == NULL) return NULL;

  FILETIME written;
  if (!GetFileTime(file->handle, NULL, NULL, &written)) {
    throw_win32(env, "GetFileTime", GetLastError());
    return NULL;
  }
  ULARGE_INTEGER ticks; /* 100 ns intervals since 1601-01-01 */
  ticks.LowPart = written.dwLowDateTime;
  ticks.HighPart = written.dwHighDateTime;
  napi_value result;
  CHECK(napi_create_double(env, (double)ticks.QuadPart / 10000.0 - 11644473600000.0, &result));
  return result;
}

/* fileSecurity(file): the opened file's owner and DACL, read through its handle - or the Windows
 * error number. */
static napi_value file_security(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  open_file* file = file_arg(env, argv[0]);
  if (file == NULL) return NULL;
  PSECURITY_DESCRIPTOR descriptor = NULL;
  DWORD error = GetSecurityInfo(file->handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                NULL, NULL, NULL, NULL, &descriptor);
  if (error != ERROR_SUCCESS) return js_uint(env, error);
  return describe_and_free(env, descriptor);
}

/* readFile(file, view): ReadFile - up to view.length bytes straight into the Uint8Array, no copy in
 * between. Returns the count; 0 at the end of the file. */
static napi_value read_file(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  if (argc < 2) {
    napi_throw_type_error(env, NULL, "hkdfguard_securefile: expected a key file and a Uint8Array");
    return NULL;
  }
  open_file* file = file_arg(env, argv[0]);
  if (file == NULL) return NULL;

  napi_typedarray_type type;
  size_t length;
  void* data = NULL;
  napi_value buffer;
  size_t offset;
  if (napi_get_typedarray_info(env, argv[1], &type, &length, &data, &buffer, &offset) != napi_ok || type != napi_uint8_array) {
    napi_throw_type_error(env, NULL, "hkdfguard_securefile: expected a Uint8Array");
    return NULL;
  }
  if (length == 0) return js_uint(env, 0);
  DWORD request = length > 0x7FFFFFFF ? 0x7FFFFFFF : (DWORD)length;
  DWORD read = 0;
  if (!ReadFile(file->handle, data, request, &read, NULL)) {
    throw_win32(env, "ReadFile", GetLastError());
    return NULL;
  }
  return js_uint(env, read);
}

/* closeFile(file): closes the handle. Safe to call more than once. */
static napi_value close_file(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  void* data = NULL;
  if (argc >= 1 && is_open_file(env, argv[0]) && napi_get_value_external(env, argv[0], &data) == napi_ok && data != NULL) {
    open_file* file = data;
    if (file->handle != INVALID_HANDLE_VALUE) {
      CloseHandle(file->handle);
      file->handle = INVALID_HANDLE_VALUE;
    }
  }
  return js_undefined(env);
}
#endif

/* --- Linux and macOS: access control lists ------------------------------------------------------ */

#if defined(__linux__) || defined(__APPLE__)
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define UNIX_CHECK(call)                                                  \
  do {                                                                    \
    if ((call) != napi_ok) {                                              \
      napi_throw_error(env, NULL, "hkdfguard_securefile: " #call " failed"); \
      return NULL;                                                        \
    }                                                                     \
  } while (0)

static napi_value unix_number(napi_env env, double number) {
  napi_value value;
  if (napi_create_double(env, number, &value) != napi_ok) return NULL;
  return value;
}

/* The one argument, a path, as a NUL-terminated UTF-8 string the caller frees; NULL (an exception
 * pending) when it isn't a string or holds a NUL, which would cut it short. */
static char* unix_path_arg(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  size_t length = 0;
  if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1
      || napi_get_value_string_utf8(env, argv[0], NULL, 0, &length) != napi_ok) {
    napi_throw_type_error(env, NULL, "hkdfguard_securefile: a path string is required");
    return NULL;
  }
  char* path = malloc(length + 1);
  if (path == NULL) {
    napi_throw_error(env, NULL, "hkdfguard_securefile: out of memory");
    return NULL;
  }
  size_t copied = 0;
  if (napi_get_value_string_utf8(env, argv[0], path, length + 1, &copied) != napi_ok || copied != length || strlen(path) != length) {
    free(path);
    napi_throw_type_error(env, NULL, "hkdfguard_securefile: a path can't contain a NUL character");
    return NULL;
  }
  return path;
}
#endif

#if defined(__linux__)
#include <sys/xattr.h>

static napi_value unix_null(napi_env env) {
  napi_value value;
  if (napi_get_null(env, &value) != napi_ok) return NULL;
  return value;
}

/* posixAcl(path): the system.posix_acl_access extended attribute of path itself (a symbolic link
 * not followed), as a Buffer of its raw bytes; null when it has none (ENODATA) or its filesystem
 * keeps none (ENOTSUP); otherwise the errno, as a number. Decoded in TypeScript (src/unix.ts). */
static napi_value posix_acl(napi_env env, napi_callback_info info) {
  char* path = unix_path_arg(env, info);
  if (path == NULL) return NULL;
  /* The attribute can grow between asking its size and reading it: ask again, a few times. */
  for (int attempt = 0; attempt < 4; attempt++) {
    ssize_t size = lgetxattr(path, "system.posix_acl_access", NULL, 0);
    if (size < 0) {
      int error = errno;
      free(path);
      return error == ENODATA || error == ENOTSUP ? unix_null(env) : unix_number(env, (double)error);
    }
    napi_value result;
    void* unused;
    if (size == 0) {
      /* No bytes: an ACL the decoder refuses. Never read with a size of 0, which only asks the size
       * again and writes nothing - the bytes it reported would be copied from an empty allocation. */
      free(path);
      if (napi_create_buffer(env, 0, &unused, &result) != napi_ok) {
        napi_throw_error(env, NULL, "hkdfguard_securefile: napi_create_buffer failed");
        return NULL;
      }
      return result;
    }
    char* data = malloc((size_t)size);
    if (data == NULL) {
      free(path);
      napi_throw_error(env, NULL, "hkdfguard_securefile: out of memory");
      return NULL;
    }
    ssize_t got = lgetxattr(path, "system.posix_acl_access", data, (size_t)size);
    if (got < 0) {
      int error = errno;
      free(data);
      if (error == ERANGE) continue;
      free(path);
      return error == ENODATA || error == ENOTSUP ? unix_null(env) : unix_number(env, (double)error);
    }
    if (got > size) {
      /* More than the buffer holds was reported: never copied past it. Asked again, as for ERANGE. */
      free(data);
      continue;
    }
    napi_status status = napi_create_buffer_copy(env, (size_t)got, data, &unused, &result);
    free(data);
    free(path);
    if (status != napi_ok) {
      napi_throw_error(env, NULL, "hkdfguard_securefile: napi_create_buffer_copy failed");
      return NULL;
    }
    return result;
  }
  free(path);
  return unix_number(env, (double)ERANGE);
}
#endif

#if defined(__APPLE__)
#include <membership.h>
#include <sys/acl.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <uuid/uuid.h>

/* --- An extended ACL's rights, read whole -------------------------------------------------------
 * libc's acl_perm_t has no names for the generic rights (sys/kauth.h KAUTH_ACE_GENERIC_*), which the
 * kernel expands when it evaluates an entry - GENERIC_WRITE grants write, GENERIC_ALL everything -
 * and acl_get_perm_np can't test them, so an entry carrying only them reads as granting nothing (as
 * ls -le shows it). Each entry's rights word is therefore read whole from the ACL's external form, a
 * struct kauth_filesec in native byte order, which keeps every bit. */
#define FILESEC_MAGIC 0x012cc16dU
#define FILESEC_HEADER_SIZE 44 /* magic, owner and group GUIDs, entry count, ACL flags */
#define FILESEC_COUNT_AT 36
#define FILESEC_NO_ACL 0xffffffffU
#define ACE_SIZE 24 /* GUID, flags, rights */
#define ACE_FLAGS_AT 16
#define ACE_RIGHTS_AT 20
#define ACE_KIND_MASK 0xfU                     /* KAUTH_ACE_PERMIT (1) or DENY (2): ACL_EXTENDED_ALLOW and _DENY */
#define ACE_ONLY_INHERIT ((uint32_t)ACL_ENTRY_ONLY_INHERIT) /* the same bit in both forms */
#define ACE_GENERIC_ALL (1U << 21)
#define ACE_GENERIC_EXECUTE (1U << 22)
#define ACE_GENERIC_WRITE (1U << 23)
#define ACE_GENERIC_READ (1U << 24)
/* Every right this check knows the meaning of; any other bit is taken as granting write. */
#define ACE_KNOWN_RIGHTS                                                                                      \
  ((uint32_t)(ACL_READ_DATA | ACL_WRITE_DATA | ACL_EXECUTE | ACL_DELETE | ACL_APPEND_DATA | ACL_DELETE_CHILD | \
              ACL_READ_ATTRIBUTES | ACL_WRITE_ATTRIBUTES | ACL_READ_EXTATTRIBUTES | ACL_WRITE_EXTATTRIBUTES |  \
              ACL_READ_SECURITY | ACL_WRITE_SECURITY | ACL_CHANGE_OWNER | ACL_SYNCHRONIZE) |                  \
   ACE_GENERIC_ALL | ACE_GENERIC_EXECUTE | ACE_GENERIC_WRITE | ACE_GENERIC_READ)

typedef struct {
  uint32_t flags;  /* kind and entry flags */
  uint32_t rights; /* every right bit */
} raw_ace;

/* acl's entries as its external form records them, in the order acl_get_entry walks them; NULL,
 * with errno set, if it can't be read or isn't the form expected. free() it. */
static raw_ace* raw_aces(acl_t acl, uint32_t* count) {
  *count = 0;
  ssize_t size = acl_size(acl);
  if (size < FILESEC_HEADER_SIZE || size > (1 << 20)) {
    if (size >= 0 || errno == 0) errno = EINVAL;
    return NULL;
  }
  uint8_t* external = malloc((size_t)size);
  if (external == NULL) return NULL;
  ssize_t copied = acl_copy_ext_native(external, acl, size);
  uint32_t magic = 0, entries = 0;
  if (copied >= FILESEC_HEADER_SIZE && copied <= size) {
    memcpy(&magic, external, sizeof magic);
    memcpy(&entries, external + FILESEC_COUNT_AT, sizeof entries);
    if (entries == FILESEC_NO_ACL) entries = 0;
  }
  if (copied < FILESEC_HEADER_SIZE || copied > size || magic != FILESEC_MAGIC
      || (uint64_t)copied != FILESEC_HEADER_SIZE + (uint64_t)entries * ACE_SIZE) {
    int error = copied < 0 && errno != 0 ? errno : EINVAL;
    free(external);
    errno = error;
    return NULL;
  }
  raw_ace* aces = malloc(entries == 0 ? 1 : (size_t)entries * sizeof *aces);
  if (aces != NULL) {
    for (uint32_t i = 0; i < entries; i++) {
      const uint8_t* ace = external + FILESEC_HEADER_SIZE + (size_t)i * ACE_SIZE;
      memcpy(&aces[i].flags, ace + ACE_FLAGS_AT, sizeof aces[i].flags);
      memcpy(&aces[i].rights, ace + ACE_RIGHTS_AT, sizeof aces[i].rights);
    }
    *count = entries;
  }
  free(external);
  return aces;
}

/* Whether the raw entry recorded at index is the one acl_get_entry gave, by its tag and whether it is
 * only inherited: the two forms are paired by position, so a mismatch is refused, never guessed. */
static int raw_ace_matches(const raw_ace* aces, uint32_t count, uint32_t index, acl_tag_t tag, acl_flagset_t flagset) {
  if (index >= count) return 0;
  int only_inherit = acl_get_flag_np(flagset, ACL_ENTRY_ONLY_INHERIT) == 1;
  return (aces[index].flags & ACE_KIND_MASK) == (uint32_t)tag && ((aces[index].flags & ACE_ONLY_INHERIT) != 0) == only_inherit;
}

/* acl_get_entry, ending the list only where it can end. It reports the end as EINVAL after an entry;
 * EINVAL for the first is a failure: macOS reports a path with no entries as having no ACL at all
 * (ENOENT from acl_get_link_np), so an ACL whose first entry can't be read is one that can't be read.
 * 1: an entry; 0: the end; -1, with errno set: a failure. */
static int next_entry(acl_t acl, int which, acl_entry_t* entry) {
  if (acl_get_entry(acl, which, entry) == 0) return 1;
  if (errno == EINVAL && which != ACL_FIRST_ENTRY) return 0;
  if (errno == 0) errno = EIO;
  return -1;
}

/* The rights an extended ACL entry can grant that let a principal change what a path holds, in the
 * order of the bits extendedAcl reports them as; then GENERIC_ALL and GENERIC_WRITE, and last any
 * right this check doesn't know (src/unix.ts MAC_WRITE_RIGHTS names them in the same order). */
static const uint32_t WRITE_RIGHTS[] = {
  ACL_WRITE_DATA, ACL_APPEND_DATA, ACL_DELETE, ACL_DELETE_CHILD, ACL_WRITE_ATTRIBUTES, ACL_WRITE_EXTATTRIBUTES, ACL_WRITE_SECURITY,
  ACL_CHANGE_OWNER, ACE_GENERIC_ALL, ACE_GENERIC_WRITE,
};

/* extendedAcl(path): every entry of path's extended ACL (a symbolic link not followed), as
 * { allow, inheritOnly, kind: 'user' | 'group' | 'unknown', id, rights } - rights the WRITE_RIGHTS it
 * grants or denies, one bit each, then one bit for any right not known (read whole: see raw_aces); [] when it has none; otherwise the errno, as a number. Decided in
 * TypeScript (src/unix.ts). */
/* UNIX_CHECK, freeing the ACL first. */
#define ACL_CHECK(call)                                                   \
  do {                                                                    \
    if ((call) != napi_ok) {                                              \
      free(aces);                                                         \
      acl_free(acl);                                                      \
      napi_throw_error(env, NULL, "hkdfguard_securefile: " #call " failed"); \
      return NULL;                                                        \
    }                                                                     \
  } while (0)

static napi_value extended_acl(napi_env env, napi_callback_info info) {
  char* path = unix_path_arg(env, info);
  if (path == NULL) return NULL;
  acl_t acl = acl_get_link_np(path, ACL_TYPE_EXTENDED);
  int error = errno;
  free(path);
  napi_value entries;
  if (napi_create_array(env, &entries) != napi_ok) {
    if (acl != NULL) acl_free(acl);
    napi_throw_error(env, NULL, "hkdfguard_securefile: napi_create_array failed");
    return NULL;
  }
  if (acl == NULL) {
    /* ENOENT is "no ACL" here; the path itself was found by lstat first. */
    return error == ENOENT ? entries : unix_number(env, (double)error);
  }

  uint32_t raw_count = 0;
  raw_ace* aces = raw_aces(acl, &raw_count);
  if (aces == NULL) {
    error = errno;
    acl_free(acl);
    return unix_number(env, (double)(error == 0 ? EIO : error));
  }
  uint32_t count = 0;
  acl_entry_t entry;
  for (int which = ACL_FIRST_ENTRY;; which = ACL_NEXT_ENTRY) {
    int found = next_entry(acl, which, &entry);
    if (found == 0) break;
    acl_tag_t tag;
    acl_flagset_t flagset;
    if (found < 0 || acl_get_tag_type(entry, &tag) != 0 || acl_get_flagset_np(entry, &flagset) != 0
        || !raw_ace_matches(aces, raw_count, count, tag, flagset)) {
      error = found < 0 || errno != 0 ? errno : EINVAL;
      free(aces);
      acl_free(acl);
      return unix_number(env, (double)(error == 0 ? EINVAL : error));
    }
    const uint32_t raw = aces[count].rights;
    uint32_t rights = 0;
    for (size_t i = 0; i < sizeof WRITE_RIGHTS / sizeof WRITE_RIGHTS[0]; i++) {
      if ((raw & WRITE_RIGHTS[i]) != 0) rights |= 1u << i;
    }
    if ((raw & ~ACE_KNOWN_RIGHTS) != 0) rights |= 1u << (sizeof WRITE_RIGHTS / sizeof WRITE_RIGHTS[0]);
    const char* kind = "unknown";
    double id = -1;
    void* qualifier = acl_get_qualifier(entry);
    if (qualifier != NULL) {
      uuid_t uuid;
      id_t resolved = 0;
      int type = 0;
      memcpy(uuid, qualifier, sizeof uuid);
      acl_free(qualifier);
      if (mbr_uuid_to_id(uuid, &resolved, &type) == 0) {
        if (type == ID_TYPE_UID) kind = "user";
        else if (type == ID_TYPE_GID) kind = "group";
        if (type == ID_TYPE_UID || type == ID_TYPE_GID) id = (double)resolved;
      }
    }

    napi_value item;
    napi_value value;
    ACL_CHECK(napi_create_object(env, &item));
    ACL_CHECK(napi_get_boolean(env, tag == ACL_EXTENDED_ALLOW, &value));
    ACL_CHECK(napi_set_named_property(env, item, "allow", value));
    ACL_CHECK(napi_get_boolean(env, acl_get_flag_np(flagset, ACL_ENTRY_ONLY_INHERIT) == 1, &value));
    ACL_CHECK(napi_set_named_property(env, item, "inheritOnly", value));
    ACL_CHECK(napi_create_string_utf8(env, kind, NAPI_AUTO_LENGTH, &value));
    ACL_CHECK(napi_set_named_property(env, item, "kind", value));
    ACL_CHECK(napi_create_double(env, id, &value));
    ACL_CHECK(napi_set_named_property(env, item, "id", value));
    ACL_CHECK(napi_create_uint32(env, rights, &value));
    ACL_CHECK(napi_set_named_property(env, item, "rights", value));
    ACL_CHECK(napi_set_element(env, entries, count++, item));
  }
  free(aces);
  acl_free(acl);
  /* Every entry the external form records was walked. */
  if (count != raw_count) return unix_number(env, (double)EINVAL);
  return entries;
}
#undef ACL_CHECK

/* filesystem(path): the filesystem path is on (statfs), as { local, type, ownershipIgnored } - local
 * whether the kernel counts it a local one (MNT_LOCAL: not NFS, SMB, AFP or WebDAV), type its name
 * ("apfs", "nfs", "smbfs"), ownershipIgnored whether it is mounted with owners ignored
 * (MNT_IGNORE_OWNERSHIP, as removable volumes often are: every file then reads as the caller's own);
 * otherwise the errno, as a number. Node's own statfs gives neither on macOS,
 * where a filesystem's type number isn't fixed. Decided in TypeScript (src/unix.ts). */
static napi_value filesystem(napi_env env, napi_callback_info info) {
  char* path = unix_path_arg(env, info);
  if (path == NULL) return NULL;
  struct statfs mounted;
  int failed = statfs(path, &mounted);
  int error = errno;
  free(path);
  if (failed != 0) return unix_number(env, (double)(error == 0 ? EIO : error));

  mounted.f_fstypename[sizeof mounted.f_fstypename - 1] = '\0';
  napi_value result;
  napi_value value;
  UNIX_CHECK(napi_create_object(env, &result));
  UNIX_CHECK(napi_get_boolean(env, (mounted.f_flags & MNT_LOCAL) != 0, &value));
  UNIX_CHECK(napi_set_named_property(env, result, "local", value));
  UNIX_CHECK(napi_create_string_utf8(env, mounted.f_fstypename, NAPI_AUTO_LENGTH, &value));
  UNIX_CHECK(napi_set_named_property(env, result, "type", value));
  UNIX_CHECK(napi_get_boolean(env, (mounted.f_flags & MNT_IGNORE_OWNERSHIP) != 0, &value));
  UNIX_CHECK(napi_set_named_property(env, result, "ownershipIgnored", value));
  /* Who mounted it: 0 for the system's volumes; an ordinary user for a disk image they attached or
     a FUSE volume, whose owners and modes that user's image or daemon chose. */
  UNIX_CHECK(napi_create_uint32(env, (uint32_t)mounted.f_owner, &value));
  UNIX_CHECK(napi_set_named_property(env, result, "owner", value));
  return result;
}
#endif

/* --- Module ------------------------------------------------------------------------------------- */

NAPI_MODULE_INIT() {
#if defined(_WIN32)
  napi_property_descriptor properties[] = {
    { "fullPath", NULL, full_path, NULL, NULL, NULL, napi_enumerable, NULL },
    { "longPath", NULL, long_path, NULL, NULL, NULL, napi_enumerable, NULL },
    { "driveType", NULL, drive_type, NULL, NULL, NULL, napi_enumerable, NULL },
    { "fileAttributes", NULL, file_attributes, NULL, NULL, NULL, napi_enumerable, NULL },
    { "openFile", NULL, open_file_call, NULL, NULL, NULL, napi_enumerable, NULL },
    { "openFileAsync", NULL, open_file_async_call, NULL, NULL, NULL, napi_enumerable, NULL },
    { "finalPath", NULL, final_path, NULL, NULL, NULL, napi_enumerable, NULL },
    { "fileSecurity", NULL, file_security, NULL, NULL, NULL, napi_enumerable, NULL },
    { "fileTime", NULL, file_time, NULL, NULL, NULL, napi_enumerable, NULL },
    { "readFile", NULL, read_file, NULL, NULL, NULL, napi_enumerable, NULL },
    { "closeFile", NULL, close_file, NULL, NULL, NULL, napi_enumerable, NULL },
    { "namedSecurity", NULL, named_security, NULL, NULL, NULL, napi_enumerable, NULL },
    { "sddlSecurity", NULL, sddl_security, NULL, NULL, NULL, napi_enumerable, NULL },
    { "canonicalSid", NULL, canonical_sid, NULL, NULL, NULL, napi_enumerable, NULL },
    { "accountName", NULL, account_name, NULL, NULL, NULL, napi_enumerable, NULL },
    { "currentUserSid", NULL, current_user_sid, NULL, NULL, NULL, napi_enumerable, NULL },
  };
  if (napi_define_properties(env, exports, sizeof properties / sizeof properties[0], properties) != napi_ok) {
    return NULL;
  }
#elif defined(__linux__)
  napi_property_descriptor properties[] = {
    { "posixAcl", NULL, posix_acl, NULL, NULL, NULL, napi_enumerable, NULL },
  };
  if (napi_define_properties(env, exports, 1, properties) != napi_ok) return NULL;
#elif defined(__APPLE__)
  napi_property_descriptor properties[] = {
    { "extendedAcl", NULL, extended_acl, NULL, NULL, NULL, napi_enumerable, NULL },
    { "filesystem", NULL, filesystem, NULL, NULL, NULL, napi_enumerable, NULL },
  };
  if (napi_define_properties(env, exports, sizeof properties / sizeof properties[0], properties) != napi_ok) return NULL;
#else
  (void)env;
#endif
  return exports;
}
