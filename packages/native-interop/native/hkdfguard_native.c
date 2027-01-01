/*
 * The native half of @runsecure/hkdfguard-native-interop: only what TypeScript can't do.
 *
 *   - load / unload / bind: map the verified HkdfGuard library (dlopen, LoadLibraryExW) and resolve
 *     its exports into function groups (capabilities). The TypeScript loader decides whether a file
 *     may be loaded; this never searches.
 *   - encrypt / decrypt / encryptWrapped / decryptWrapped / openSecretFile / unwrapSecret: the
 *     library's in-memory calls, made synchronously over the caller's buffers, with no copy.
 *   - generateAndWrapDek / encryptAsync / encryptWrappedAsync / releaseWrappedKey: the calls that
 *     can reach a KEK (a TPM or Secure Enclave), on libuv's thread pool over the add-on's own
 *     copies, so they never block the event loop. encryptAsync opens a key's session.
 *   - hardenProcess: the library's opt-in process hardening, hkdfguard_harden_process_with_flags -
 *     on every platform. Only ever called when the application asks for it.
 *   - symbolImagePath (Unix): which file the dynamic linker mapped an export from (dladdr).
 *   - loadedPath (Linux): which file an already-loaded soname is bound to (RTLD_NOLOAD + dlinfo).
 *   - checkCodeSignature / productVersion (macOS): SecStaticCodeCheckValidity (optionally with
 *     kSecCSEnforceRevocationChecks); kern.osproductversion.
 *   - aclWriteGrants (macOS): who a path's extended ACL lets change it (acl_get_link_np).
 *   - accountHome (macOS): the effective user's home from the account database (getpwuid_r).
 *   - programFilesPath / fileAttributes / securityDescriptor / describeSid / verifiedSigner (Windows):
 *     the known folder, reparse-point attributes, owner and DACL, account names, and the signer of the
 *     chain WinVerifyTrust itself validated.
 *
 * Every policy decision is made in TypeScript (the src policy files), where it is tested on every platform.
 */
#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* dladdr, dlinfo, RTLD_NOLOAD - before any system header */
#endif

#define NAPI_VERSION 8
/* FORTIFY_SOURCE: level 2 unless the toolchain already sets one (a distribution's default of 3 is
 * kept, not lowered), and only in an optimised build, where glibc applies it - before any include. */
#if !defined(_FORTIFY_SOURCE) && defined(__OPTIMIZE__) && !defined(_MSC_VER)
#define _FORTIFY_SOURCE 2
#endif
#include <stddef.h>
#include <node_api.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
#else
#include <dlfcn.h>
#if defined(__linux__)
#include <link.h>
#endif
#if defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <sys/sysctl.h>
#include <errno.h>
#include <membership.h>
#include <pwd.h>
#include <sys/acl.h>
#include <unistd.h>
#include <uuid/uuid.h>
#endif
#endif

/* --- N-API helpers ------------------------------------------------------------------------------ */

#define CHECK(call)                                                   \
  do {                                                                \
    if ((call) != napi_ok) {                                          \
      napi_throw_error(env, NULL, "hkdfguard_native: " #call " failed"); \
      return NULL;                                                    \
    }                                                                 \
  } while (0)

static napi_value js_undefined(napi_env env) {
  napi_value value;
  napi_get_undefined(env, &value);
  return value;
}

static napi_value js_null(napi_env env) {
  napi_value value;
  napi_get_null(env, &value);
  return value;
}

static napi_value js_string(napi_env env, const char* s) {
  napi_value value;
  napi_create_string_utf8(env, s, NAPI_AUTO_LENGTH, &value);
  return value;
}

static napi_value js_int(napi_env env, int64_t n) {
  napi_value value;
  napi_create_int64(env, n, &value);
  return value;
}

/* A UTF-8 copy of a JS string argument; free() it. NULL (with an exception pending) on failure. */
static char* utf8_arg(napi_env env, napi_value value) {
  size_t length;
  if (napi_get_value_string_utf8(env, value, NULL, 0, &length) != napi_ok) {
    napi_throw_type_error(env, NULL, "hkdfguard_native: expected a string");
    return NULL;
  }
  char* s = malloc(length + 1);
  if (s == NULL) {
    napi_throw_error(env, NULL, "hkdfguard_native: out of memory");
    return NULL;
  }
  napi_get_value_string_utf8(env, value, s, length + 1, &length);
  if (strlen(s) != length) { /* an embedded NUL would truncate the name native code sees */
    free(s);
    napi_throw_type_error(env, NULL, "hkdfguard_native: a string argument contains NUL");
    return NULL;
  }
  return s;
}

/* The bytes of a Uint8Array argument. */
static int bytes_arg(napi_env env, napi_value value, uint8_t** data, size_t* length) {
  napi_typedarray_type type;
  napi_value buffer;
  size_t offset;
  void* raw;
  if (napi_get_typedarray_info(env, value, &type, length, &raw, &buffer, &offset) != napi_ok || type != napi_uint8_array) {
    napi_throw_type_error(env, NULL, "hkdfguard_native: expected a Uint8Array");
    return 0;
  }
  if (*length > INT32_MAX) {
    napi_throw_range_error(env, NULL, "hkdfguard_native: buffer longer than 2^31-1 bytes");
    return 0;
  }
  *data = *length == 0 ? NULL : (uint8_t*)raw; /* the library rejects a NULL buffer with its invalid-argument status */
  return 1;
}

/* --- Library handle ------------------------------------------------------------------------------ */

typedef int32_t (*encrypt_fn)(const char*, const char*, int32_t, const uint8_t*, int32_t, const uint8_t*, int32_t, char*, int32_t*);
typedef int32_t (*decrypt_fn)(const char*, const char*, int32_t, const uint8_t*, int32_t, const char*, int32_t, uint8_t*, int32_t*);
typedef int32_t (*encrypt_wrapped_fn)(const char*, const uint8_t*, int32_t, int32_t, const uint8_t*, int32_t, const uint8_t*, int32_t, char*, int32_t*);
typedef int32_t (*decrypt_wrapped_fn)(const char*, const uint8_t*, int32_t, int32_t, const uint8_t*, int32_t, const char*, int32_t, uint8_t*, int32_t*);
typedef int32_t (*release_fn)(const char*, const uint8_t*, int32_t);
typedef int32_t (*generate_fn)(const char*, uint8_t*, int32_t*);
typedef int32_t (*open_secret_fn)(const char*, uint8_t*, int32_t*);
typedef int32_t (*unwrap_secret_fn)(const char*, const char*, const uint8_t*, int32_t, uint8_t*, int32_t*);
typedef int32_t (*harden_fn)(unsigned int);

/* The function groups, as HkdfGuardNative.Capabilities numbers them in every port. */
#define CAP_AEAD 1
#define CAP_SECRETS 2
#define CAP_HARDENING 4
#define CAP_WRAPPED 8

typedef struct {
  void* handle; /* dlopen handle or HMODULE */
  int32_t capabilities;
  void* encrypt;
  void* decrypt;
  void* open_secret_file;
  void* unwrap_secret;
  void* harden;
  void* generate;
  void* encrypt_wrapped;
  void* decrypt_wrapped;
  void* release;
} hkdfguard_library;

/* A loaded library is never unloaded by the garbage collector: only unload() releases it. */
static void free_library(napi_env env, void* data, void* hint) {
  (void)env;
  (void)hint;
  free(data);
}

/* Marks this add-on's library externals: any other external - another add-on's, or one a test made -
 * is refused before its data is cast, rather than read as a library. */
static const napi_type_tag LIBRARY_TAG = { 0x6b5d0f3c9e2a4817ULL, 0xa1c4e7f20b39d856ULL };

static hkdfguard_library* library_arg(napi_env env, napi_value value) {
  void* data = NULL;
  bool tagged = false;
  if (napi_check_object_type_tag(env, value, &LIBRARY_TAG, &tagged) != napi_ok || !tagged
      || napi_get_value_external(env, value, &data) != napi_ok || data == NULL || ((hkdfguard_library*)data)->handle == NULL) {
    napi_throw_type_error(env, NULL, "hkdfguard_native: expected a loaded library");
    return NULL;
  }
  return (hkdfguard_library*)data;
}

static void* find_symbol(void* handle, const char* name) {
#if defined(_WIN32)
  return (void*)GetProcAddress((HMODULE)handle, name);
#else
  return dlsym(handle, name);
#endif
}

#if defined(_WIN32)
/* UTF-8 -> UTF-16; free() it. */
static wchar_t* to_wide(const char* s) {
  int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
  if (length <= 0) return NULL;
  wchar_t* w = malloc(sizeof(wchar_t) * (size_t)length);
  if (w != NULL) MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, length);
  return w;
}

/* UTF-16 -> UTF-8 JS string. */
static napi_value js_wide(napi_env env, const wchar_t* w) {
  napi_value value;
  napi_create_string_utf16(env, (const char16_t*)w, NAPI_AUTO_LENGTH, &value);
  return value;
}

static void throw_last_error(napi_env env, const char* what) {
  char message[256];
  snprintf(message, sizeof message, "%s failed with Windows error %lu", what, (unsigned long)GetLastError());
  napi_throw_error(env, NULL, message);
}
#endif

/* load(path): maps the library at an absolute path, resolving every symbol now (Unix) / taking its
 * dependencies from System32 only (Windows). */
static napi_value load(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  char* path = utf8_arg(env, argv[0]);
  if (path == NULL) return NULL;

  void* handle;
#if defined(_WIN32)
  wchar_t* wide = to_wide(path);
  handle = wide == NULL ? NULL : (void*)LoadLibraryExW(wide, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
  free(wide);
  if (handle == NULL) {
    free(path);
    throw_last_error(env, "LoadLibraryExW");
    return NULL;
  }
#else
  handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  if (handle == NULL) {
    const char* error = dlerror();
    char message[1024];
    snprintf(message, sizeof message, "dlopen('%s') failed: %s", path, error != NULL ? error : "unknown error");
    free(path);
    napi_throw_error(env, NULL, message);
    return NULL;
  }
#endif
  free(path);

  hkdfguard_library* library = calloc(1, sizeof(hkdfguard_library));
  if (library == NULL) {
    napi_throw_error(env, NULL, "hkdfguard_native: out of memory");
    return NULL;
  }
  library->handle = handle;
  napi_value result;
  CHECK(napi_create_external(env, library, free_library, NULL, &result));
  CHECK(napi_type_tag_object(env, result, &LIBRARY_TAG));
  return result;
}

/* unload(library): releases a library that failed verification after loading. */
static napi_value unload(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  hkdfguard_library* library = library_arg(env, argv[0]);
  if (library == NULL) return NULL;
#if defined(_WIN32)
  FreeLibrary((HMODULE)library->handle);
#else
  dlclose(library->handle);
#endif
  memset(library, 0, sizeof *library);
  return js_undefined(env);
}

/*
 * bind(library): resolves the exports and returns the function groups the library has, as the
 * CAP_* bits. A group counts only when every function in it is exported; a function of a group
 * that is incomplete is never called (its pointer is cleared), so a call into it reports
 * "not supported" from TypeScript without reaching native code.
 */
static napi_value bind(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  hkdfguard_library* library = library_arg(env, argv[0]);
  if (library == NULL) return NULL;

  struct { const char* name; void** target; int32_t group; } exports[] = {
    { "hkdfguard_encrypt", &library->encrypt, CAP_AEAD },
    { "hkdfguard_decrypt", &library->decrypt, CAP_AEAD },
    { "hkdfguard_open_secret_file", &library->open_secret_file, CAP_SECRETS },
    { "hkdfguard_unwrap_secret", &library->unwrap_secret, CAP_SECRETS },
    { "hkdfguard_harden_process_with_flags", &library->harden, CAP_HARDENING },
    { "hkdfguard_generate_and_wrap_dek", &library->generate, CAP_WRAPPED },
    { "hkdfguard_encrypt_wrapped", &library->encrypt_wrapped, CAP_WRAPPED },
    { "hkdfguard_decrypt_wrapped", &library->decrypt_wrapped, CAP_WRAPPED },
    { "hkdfguard_wrapped_key_release", &library->release, CAP_WRAPPED },
  };
  const size_t count = sizeof exports / sizeof exports[0];

  int32_t incomplete = 0, present = 0;
  for (size_t i = 0; i < count; i++) {
    *exports[i].target = find_symbol(library->handle, exports[i].name);
    if (*exports[i].target == NULL) incomplete |= exports[i].group;
    else present |= exports[i].group;
  }
  for (size_t i = 0; i < count; i++) {
    if ((incomplete & exports[i].group) != 0) *exports[i].target = NULL;
  }
  library->capabilities = present & ~incomplete;
  return js_int(env, library->capabilities);
}

/* --- Calls --------------------------------------------------------------------------------------- */

/* Zeroes memory in a way the compiler may not remove as a dead store. */
static void secure_zero(void* data, size_t length) {
  if (data == NULL) return;
#if defined(_WIN32)
  SecureZeroMemory(data, length);
#else
  volatile uint8_t* p = (volatile uint8_t*)data;
  while (length-- > 0) *p++ = 0;
#endif
}

/* Never NULL for an empty buffer: the library refuses a NULL pointer even with a zero length. */
static uint8_t empty_buffer[1];

static const uint8_t* nonnull(const uint8_t* data) {
  return data == NULL ? empty_buffer : data;
}

/* The bytes of a Uint8Array, without throwing; 0 if it isn't one. */
static int typed_bytes(napi_env env, napi_value value, uint8_t** data, size_t* length) {
  napi_typedarray_type type;
  napi_value buffer;
  size_t offset;
  void* raw = NULL;
  if (napi_get_typedarray_info(env, value, &type, length, &raw, &buffer, &offset) != napi_ok || type != napi_uint8_array) return 0;
  *data = (uint8_t*)raw;
  return 1;
}

static int algorithm_arg(napi_env env, napi_value value, int32_t* algorithm) {
  napi_valuetype type;
  if (napi_typeof(env, value, &type) != napi_ok || type != napi_number || napi_get_value_int32(env, value, algorithm) != napi_ok) {
    napi_throw_type_error(env, NULL, "hkdfguard_native: expected the algorithm as a number");
    return 0;
  }
  return 1;
}

static napi_value status_and_written(napi_env env, int32_t status, int32_t written) {
  napi_value result;
  napi_create_array_with_length(env, 2, &result);
  napi_set_element(env, result, 0, js_int(env, status));
  napi_set_element(env, result, 1, js_int(env, written));
  return result;
}

static int bound(napi_env env, void* fn) {
  if (fn == NULL) {
    napi_throw_error(env, NULL, "hkdfguard_native: the library does not export this function");
    return 0;
  }
  return 1;
}

/*
 * The synchronous calls: hkdfguard_encrypt and hkdfguard_decrypt (and their wrapped-key forms),
 * hkdfguard_open_secret_file and hkdfguard_unwrap_secret. They run on the calling (main) thread,
 * straight over the caller's buffers - no JavaScript runs meanwhile, so no buffer can be detached
 * or resized under the call, and no copy of a plaintext, value or secret is made. An encrypt or
 * decrypt is in-memory AEAD; only the call that (re)opens a session reaches a KEK. Each returns
 * [status, written]; on any status but OK, the whole output buffer is zeroed here, whatever the
 * library left in it.
 */

/* encrypt(library, service, keyFilePath, algorithm, aad, plaintext, value) */
static napi_value encrypt_sync(napi_env env, napi_callback_info info) {
  size_t argc = 7;
  napi_value argv[7];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  hkdfguard_library* library = library_arg(env, argv[0]);
  if (library == NULL || !bound(env, library->encrypt)) return NULL;
  int32_t algorithm;
  uint8_t *aad, *plaintext, *out;
  size_t aad_length, plaintext_length, out_length;
  if (!algorithm_arg(env, argv[3], &algorithm) || !bytes_arg(env, argv[4], &aad, &aad_length)
      || !bytes_arg(env, argv[5], &plaintext, &plaintext_length) || !bytes_arg(env, argv[6], &out, &out_length)) return NULL;
  char* service = utf8_arg(env, argv[1]);
  if (service == NULL) return NULL;
  char* path = utf8_arg(env, argv[2]);
  if (path == NULL) {
    free(service);
    return NULL;
  }
  int32_t written = (int32_t)out_length;
  int32_t status = ((encrypt_fn)library->encrypt)(service, path, algorithm, nonnull(aad), (int32_t)aad_length,
    nonnull(plaintext), (int32_t)plaintext_length, (char*)(out == NULL ? empty_buffer : out), &written);
  if (status != 0) secure_zero(out, out_length);
  free(service);
  free(path);
  return status_and_written(env, status, written);
}

/* decrypt(library, service, keyFilePath, algorithm, aad, value, plaintext) */
static napi_value decrypt_sync(napi_env env, napi_callback_info info) {
  size_t argc = 7;
  napi_value argv[7];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  hkdfguard_library* library = library_arg(env, argv[0]);
  if (library == NULL || !bound(env, library->decrypt)) return NULL;
  int32_t algorithm;
  uint8_t *aad, *value, *out;
  size_t aad_length, value_length, out_length;
  if (!algorithm_arg(env, argv[3], &algorithm) || !bytes_arg(env, argv[4], &aad, &aad_length)
      || !bytes_arg(env, argv[5], &value, &value_length) || !bytes_arg(env, argv[6], &out, &out_length)) return NULL;
  char* service = utf8_arg(env, argv[1]);
  if (service == NULL) return NULL;
  char* path = utf8_arg(env, argv[2]);
  if (path == NULL) {
    free(service);
    return NULL;
  }
  int32_t written = (int32_t)out_length;
  int32_t status = ((decrypt_fn)library->decrypt)(service, path, algorithm, nonnull(aad), (int32_t)aad_length,
    (const char*)nonnull(value), (int32_t)value_length, out == NULL ? empty_buffer : out, &written);
  if (status != 0) secure_zero(out, out_length);
  free(service);
  free(path);
  return status_and_written(env, status, written);
}

/* encryptWrapped(library, service, payload, algorithm, aad, plaintext, value) */
static napi_value encrypt_wrapped_sync(napi_env env, napi_callback_info info) {
  size_t argc = 7;
  napi_value argv[7];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  hkdfguard_library* library = library_arg(env, argv[0]);
  if (library == NULL || !bound(env, library->encrypt_wrapped)) return NULL;
  int32_t algorithm;
  uint8_t *payload, *aad, *plaintext, *out;
  size_t payload_length, aad_length, plaintext_length, out_length;
  if (!bytes_arg(env, argv[2], &payload, &payload_length) || !algorithm_arg(env, argv[3], &algorithm)
      || !bytes_arg(env, argv[4], &aad, &aad_length) || !bytes_arg(env, argv[5], &plaintext, &plaintext_length)
      || !bytes_arg(env, argv[6], &out, &out_length)) return NULL;
  char* service = utf8_arg(env, argv[1]);
  if (service == NULL) return NULL;
  int32_t written = (int32_t)out_length;
  int32_t status = ((encrypt_wrapped_fn)library->encrypt_wrapped)(service, nonnull(payload), (int32_t)payload_length, algorithm,
    nonnull(aad), (int32_t)aad_length, nonnull(plaintext), (int32_t)plaintext_length, (char*)(out == NULL ? empty_buffer : out), &written);
  if (status != 0) secure_zero(out, out_length);
  free(service);
  return status_and_written(env, status, written);
}

/* decryptWrapped(library, service, payload, algorithm, aad, value, plaintext) */
static napi_value decrypt_wrapped_sync(napi_env env, napi_callback_info info) {
  size_t argc = 7;
  napi_value argv[7];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  hkdfguard_library* library = library_arg(env, argv[0]);
  if (library == NULL || !bound(env, library->decrypt_wrapped)) return NULL;
  int32_t algorithm;
  uint8_t *payload, *aad, *value, *out;
  size_t payload_length, aad_length, value_length, out_length;
  if (!bytes_arg(env, argv[2], &payload, &payload_length) || !algorithm_arg(env, argv[3], &algorithm)
      || !bytes_arg(env, argv[4], &aad, &aad_length) || !bytes_arg(env, argv[5], &value, &value_length)
      || !bytes_arg(env, argv[6], &out, &out_length)) return NULL;
  char* service = utf8_arg(env, argv[1]);
  if (service == NULL) return NULL;
  int32_t written = (int32_t)out_length;
  int32_t status = ((decrypt_wrapped_fn)library->decrypt_wrapped)(service, nonnull(payload), (int32_t)payload_length, algorithm,
    nonnull(aad), (int32_t)aad_length, (const char*)nonnull(value), (int32_t)value_length, out == NULL ? empty_buffer : out, &written);
  if (status != 0) secure_zero(out, out_length);
  free(service);
  return status_and_written(env, status, written);
}

/* openSecretFile(library, path, wrapped) */
static napi_value open_secret_file(napi_env env, napi_callback_info info) {
  size_t argc = 3;
  napi_value argv[3];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  hkdfguard_library* library = library_arg(env, argv[0]);
  if (library == NULL || !bound(env, library->open_secret_file)) return NULL;
  uint8_t* out;
  size_t out_length;
  if (!bytes_arg(env, argv[2], &out, &out_length)) return NULL;
  char* path = utf8_arg(env, argv[1]);
  if (path == NULL) return NULL;
  int32_t written = (int32_t)out_length;
  int32_t status = ((open_secret_fn)library->open_secret_file)(path, out == NULL ? empty_buffer : out, &written);
  if (status != 0) secure_zero(out, out_length);
  free(path);
  return status_and_written(env, status, written);
}

/* unwrapSecret(library, service, secretName, wrapped, secret) */
static napi_value unwrap_secret(napi_env env, napi_callback_info info) {
  size_t argc = 5;
  napi_value argv[5];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  hkdfguard_library* library = library_arg(env, argv[0]);
  if (library == NULL || !bound(env, library->unwrap_secret)) return NULL;
  uint8_t *wrapped, *out;
  size_t wrapped_length, out_length;
  if (!bytes_arg(env, argv[3], &wrapped, &wrapped_length) || !bytes_arg(env, argv[4], &out, &out_length)) return NULL;
  char* service = utf8_arg(env, argv[1]);
  if (service == NULL) return NULL;
  char* name = utf8_arg(env, argv[2]);
  if (name == NULL) {
    free(service);
    return NULL;
  }
  int32_t written = (int32_t)out_length;
  int32_t status = ((unwrap_secret_fn)library->unwrap_secret)(service, name, nonnull(wrapped), (int32_t)wrapped_length,
    out == NULL ? empty_buffer : out, &written);
  if (status != 0) secure_zero(out, out_length);
  free(service);
  free(name);
  return status_and_written(env, status, written);
}

/*
 * The calls that may take a KEK operation - generating a DEK, opening a session with its first
 * encrypt, releasing a wrapped key's session - run on libuv's thread pool, so a TPM or Secure
 * Enclave never blocks the event loop. The thread-pool thread never touches JavaScript memory:
 * the library reads the add-on's own copies of the inputs and writes the add-on's own output
 * buffer, and the result is copied into the caller's buffer on the main thread when the call
 * completes - a caller's ArrayBuffer can be detached or resized while the call runs. Every copy is
 * zeroed before it is freed (a plaintext is copied for an encrypt). Each resolves to
 * [status, written], or, for a release, to [status, 0].
 */
enum call_kind { CALL_GENERATE, CALL_ENCRYPT, CALL_ENCRYPT_WRAPPED, CALL_RELEASE };

typedef struct {
  napi_async_work work;
  napi_deferred deferred;
  enum call_kind kind;
  void* fn;
  char* service;
  char* path; /* CALL_ENCRYPT's key file path */
  int32_t algorithm;
  uint8_t* payload; /* CALL_ENCRYPT_WRAPPED's and CALL_RELEASE's wrapped key; never NULL once set up */
  int32_t payload_length;
  uint8_t* aad;
  int32_t aad_length;
  uint8_t* plaintext;
  int32_t plaintext_length;
  uint8_t* output; /* the add-on's output buffer */
  int32_t output_capacity;
  int32_t output_length; /* in: the capacity; out: what the library reports */
  napi_ref output_ref; /* the caller's output buffer, written only on the main thread */
  int32_t status;
} async_call;

static void free_copy(uint8_t* data, int32_t length) {
  if (data == NULL) return;
  secure_zero(data, (size_t)length);
  free(data);
}

static void free_call(napi_env env, async_call* call) {
  free_copy(call->payload, call->payload_length);
  free_copy(call->aad, call->aad_length);
  free_copy(call->plaintext, call->plaintext_length);
  free_copy(call->output, call->output_capacity);
  if (call->output_ref != NULL) napi_delete_reference(env, call->output_ref);
  free(call->service);
  free(call->path);
  free(call);
}

/* A zero-filled copy of at least one byte (so never NULL), holding `length` bytes of `data` - or, with
 * no `data` (an output buffer), `length` zero bytes. */
static uint8_t* copy_of(const uint8_t* data, size_t length) {
  uint8_t* copy = calloc(1, length == 0 ? 1 : length);
  if (copy != NULL && data != NULL && length > 0) memcpy(copy, data, length);
  return copy;
}

static void execute_call(napi_env env, void* data) {
  (void)env;
  async_call* call = data;
  switch (call->kind) {
    case CALL_GENERATE:
      call->status = ((generate_fn)call->fn)(call->service, call->output, &call->output_length);
      break;
    case CALL_ENCRYPT:
      call->status = ((encrypt_fn)call->fn)(call->service, call->path, call->algorithm, call->aad, call->aad_length,
        call->plaintext, call->plaintext_length, (char*)call->output, &call->output_length);
      break;
    case CALL_ENCRYPT_WRAPPED:
      call->status = ((encrypt_wrapped_fn)call->fn)(call->service, call->payload, call->payload_length, call->algorithm,
        call->aad, call->aad_length, call->plaintext, call->plaintext_length, (char*)call->output, &call->output_length);
      break;
    case CALL_RELEASE:
      call->status = ((release_fn)call->fn)(call->service, call->payload, call->payload_length);
      call->output_length = 0;
      break;
  }
}

static void complete_call(napi_env env, napi_status status, void* data) {
  async_call* call = data;
  const char* failure = status == napi_ok ? NULL : "hkdfguard_native: the native call was cancelled";

  /* On success, copy what the library wrote into the caller's buffer - provided it is still there at
   * its full size. A count out of range is not copied; it is reported, and refused by the caller. */
  int32_t written = call->output_length;
  if (failure == NULL && call->kind != CALL_RELEASE && call->status == 0 && written > 0 && written <= call->output_capacity) {
    napi_value target_value = NULL;
    uint8_t* target = NULL;
    size_t target_length = 0;
    if (napi_get_reference_value(env, call->output_ref, &target_value) != napi_ok || target_value == NULL
        || !typed_bytes(env, target_value, &target, &target_length) || target == NULL || target_length < (size_t)written) {
      failure = "hkdfguard_native: the output buffer was detached or shrunk during the native call";
    } else {
      memcpy(target, call->output, (size_t)written);
    }
  }

  if (failure == NULL) {
    napi_resolve_deferred(env, call->deferred, status_and_written(env, call->status, written));
  } else {
    napi_value message, error;
    napi_create_string_utf8(env, failure, NAPI_AUTO_LENGTH, &message);
    napi_create_error(env, NULL, message, &error);
    napi_reject_deferred(env, call->deferred, error);
  }
  napi_delete_async_work(env, call->work);
  free_call(env, call);
}

/*
 * start_call(env, info, kind):
 *   generateAndWrapDek(library, service, payload)
 *   encryptAsync(library, service, keyFilePath, algorithm, aad, plaintext, value)
 *   encryptWrappedAsync(library, service, payload, algorithm, aad, plaintext, value)
 *   releaseWrappedKey(library, service, payload)
 */
static napi_value start_call(napi_env env, napi_callback_info info, enum call_kind kind) {
  size_t argc = 7;
  napi_value argv[7];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  hkdfguard_library* library = library_arg(env, argv[0]);
  if (library == NULL) return NULL;
  void* fn = kind == CALL_GENERATE ? library->generate : kind == CALL_ENCRYPT ? library->encrypt
    : kind == CALL_ENCRYPT_WRAPPED ? library->encrypt_wrapped : library->release;
  if (!bound(env, fn)) return NULL;

  async_call* call = calloc(1, sizeof(async_call));
  if (call == NULL) {
    napi_throw_error(env, NULL, "hkdfguard_native: out of memory");
    return NULL;
  }
  call->kind = kind;
  call->fn = fn;

  uint8_t *payload = NULL, *aad = NULL, *plaintext = NULL, *output = NULL;
  size_t payload_length = 0, aad_length = 0, plaintext_length = 0, output_length = 0;
  napi_value output_value = NULL;
  int ok = (call->service = utf8_arg(env, argv[1])) != NULL;
  switch (kind) {
    case CALL_GENERATE:
      output_value = argv[2];
      ok = ok && bytes_arg(env, output_value, &output, &output_length);
      break;
    case CALL_ENCRYPT:
    case CALL_ENCRYPT_WRAPPED:
      output_value = argv[6];
      ok = ok && (kind == CALL_ENCRYPT ? (call->path = utf8_arg(env, argv[2])) != NULL : bytes_arg(env, argv[2], &payload, &payload_length))
        && algorithm_arg(env, argv[3], &call->algorithm) && bytes_arg(env, argv[4], &aad, &aad_length)
        && bytes_arg(env, argv[5], &plaintext, &plaintext_length) && bytes_arg(env, output_value, &output, &output_length);
      break;
    case CALL_RELEASE:
      ok = ok && bytes_arg(env, argv[2], &payload, &payload_length);
      break;
  }
  if (!ok) {
    free_call(env, call);
    return NULL;
  }

  /* The library gets copies (see async_call), each at least one byte so never NULL. */
  call->payload_length = (int32_t)payload_length;
  call->aad_length = (int32_t)aad_length;
  call->plaintext_length = (int32_t)plaintext_length;
  call->output_capacity = call->output_length = (int32_t)output_length;
  call->payload = copy_of(payload, payload_length);
  call->aad = copy_of(aad, aad_length);
  call->plaintext = copy_of(plaintext, plaintext_length);
  call->output = copy_of(NULL, output_length);
  if (call->payload == NULL || call->aad == NULL || call->plaintext == NULL || call->output == NULL) {
    free_call(env, call);
    napi_throw_error(env, NULL, "hkdfguard_native: out of memory");
    return NULL;
  }

  napi_value promise, name;
  if ((output_value != NULL && napi_create_reference(env, output_value, 1, &call->output_ref) != napi_ok)
      || napi_create_promise(env, &call->deferred, &promise) != napi_ok
      || napi_create_string_utf8(env, "hkdfguard_native_call", NAPI_AUTO_LENGTH, &name) != napi_ok
      || napi_create_async_work(env, NULL, name, execute_call, complete_call, call, &call->work) != napi_ok) {
    free_call(env, call);
    napi_throw_error(env, NULL, "hkdfguard_native: the native call could not be started");
    return NULL;
  }
  if (napi_queue_async_work(env, call->work) != napi_ok) {
    napi_delete_async_work(env, call->work);
    free_call(env, call);
    napi_throw_error(env, NULL, "hkdfguard_native: the native call could not be queued");
    return NULL;
  }
  return promise;
}

static napi_value generate_and_wrap_dek(napi_env env, napi_callback_info info) { return start_call(env, info, CALL_GENERATE); }
static napi_value encrypt_async(napi_env env, napi_callback_info info) { return start_call(env, info, CALL_ENCRYPT); }
static napi_value encrypt_wrapped_async(napi_env env, napi_callback_info info) { return start_call(env, info, CALL_ENCRYPT_WRAPPED); }
static napi_value release_wrapped_key(napi_env env, napi_callback_info info) { return start_call(env, info, CALL_RELEASE); }

/* hardenProcess(library, flags): hkdfguard_harden_process_with_flags' status. Synchronous, on the
 * main thread: it changes process-wide state once, at startup, and returns quickly. The TypeScript
 * caller refuses unknown flags first; the library refuses them too (HKDFGUARD_ERR_INVALID_ARGUMENT). */
static napi_value harden_process(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  hkdfguard_library* library = library_arg(env, argv[0]);
  if (library == NULL) return NULL;
  napi_valuetype type;
  uint32_t flags = 0;
  if (argc < 2 || napi_typeof(env, argv[1], &type) != napi_ok || type != napi_number
      || napi_get_value_uint32(env, argv[1], &flags) != napi_ok) {
    napi_throw_type_error(env, NULL, "hkdfguard_native: expected the hardening flags as a number");
    return NULL;
  }
  if (!bound(env, library->harden)) return NULL;
  return js_int(env, ((harden_fn)library->harden)((unsigned int)flags));
}

/* --- What the loader actually mapped ------------------------------------------------------------ */

/* symbolImagePath(library, symbol): the file the export was mapped from (dladdr on Unix; the module
 * containing its address, then GetModuleFileNameW, on Windows), or null. */
static napi_value symbol_image_path(napi_env env, napi_callback_info info) {
  size_t argc = 2;
  napi_value argv[2];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  hkdfguard_library* library = library_arg(env, argv[0]);
  if (library == NULL) return NULL;
  char* symbol = utf8_arg(env, argv[1]);
  if (symbol == NULL) return NULL;

  void* address = find_symbol(library->handle, symbol);
  free(symbol);
  if (address == NULL) return js_null(env);
#if defined(_WIN32)
  HMODULE module;
  if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                          (LPCWSTR)address, &module)) {
    return js_null(env);
  }
  const DWORD capacity = 32768; /* the longest path Windows supports, plus its terminator */
  wchar_t* name = malloc(sizeof(wchar_t) * capacity);
  if (name == NULL) return js_null(env);
  DWORD length = GetModuleFileNameW(module, name, capacity);
  napi_value result = (length == 0 || length >= capacity) ? js_null(env) : js_wide(env, name);
  free(name);
  return result;
#else
  Dl_info dl;
  if (dladdr(address, &dl) == 0 || dl.dli_fname == NULL) return js_null(env);
  return js_string(env, dl.dli_fname);
#endif
}

#if defined(__linux__)
/* loadedPath(soname): the path the linker recorded for the loaded object it would bind soname to,
 * or null if none is loaded. Never loads anything. */
static napi_value loaded_path(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  char* soname = utf8_arg(env, argv[0]);
  if (soname == NULL) return NULL;

  void* handle = dlopen(soname, RTLD_LAZY | RTLD_NOLOAD);
  free(soname);
  if (handle == NULL) return js_null(env);

  napi_value result = js_null(env);
  struct link_map* map = NULL;
  if (dlinfo(handle, RTLD_DI_LINKMAP, &map) == 0 && map != NULL && map->l_name != NULL && map->l_name[0] != '\0') {
    result = js_string(env, map->l_name);
  }
  dlclose(handle); /* RTLD_NOLOAD still took a reference; give it back */
  return result;
}
#endif

/* --- macOS --------------------------------------------------------------------------------------- */

#if defined(__APPLE__)
/* checkCodeSignature(path, requirement, enforceRevocation?): 0 (errSecSuccess) when the signature
 * is valid for every architecture under strict validation and satisfies requirement, else the
 * failing OSStatus. With enforceRevocation true, also kSecCSEnforceRevocationChecks: the signer's
 * certificates are checked for revocation with Apple's servers, whatever the user's preference;
 * which of the results that brings refuse the load is the caller's to decide. */
static napi_value check_code_signature(napi_env env, napi_callback_info info) {
  size_t argc = 3;
  napi_value argv[3];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  if (argc < 2) {
    napi_throw_type_error(env, NULL, "checkCodeSignature(path, requirement, enforceRevocation?)");
    return NULL;
  }
  bool enforce_revocation = false;
  if (argc >= 3) {
    napi_valuetype type;
    CHECK(napi_typeof(env, argv[2], &type));
    if (type == napi_boolean) {
      CHECK(napi_get_value_bool(env, argv[2], &enforce_revocation));
    } else if (type != napi_undefined) {
      napi_throw_type_error(env, NULL, "enforceRevocation must be a boolean");
      return NULL;
    }
  }
  SecCSFlags flags = kSecCSCheckAllArchitectures | kSecCSStrictValidate;
  if (enforce_revocation) flags |= kSecCSEnforceRevocationChecks;
  char* path = utf8_arg(env, argv[0]);
  if (path == NULL) return NULL;
  char* requirement_text = utf8_arg(env, argv[1]);
  if (requirement_text == NULL) {
    free(path);
    return NULL;
  }

  CFURLRef url = NULL;
  SecStaticCodeRef code = NULL;
  CFStringRef requirement_string = NULL;
  SecRequirementRef requirement = NULL;
  OSStatus status = -1;

  url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8*)path, (CFIndex)strlen(path), false);
  if (url == NULL) goto done;
  status = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
  if (status != errSecSuccess) goto done;
  requirement_string = CFStringCreateWithCString(NULL, requirement_text, kCFStringEncodingUTF8);
  if (requirement_string == NULL) {
    status = -1;
    goto done;
  }
  status = SecRequirementCreateWithString(requirement_string, kSecCSDefaultFlags, &requirement);
  if (status != errSecSuccess) goto done;
  status = SecStaticCodeCheckValidity(code, flags, requirement);

done:
  if (requirement != NULL) CFRelease(requirement);
  if (requirement_string != NULL) CFRelease(requirement_string);
  if (code != NULL) CFRelease(code);
  if (url != NULL) CFRelease(url);
  free(path);
  free(requirement_text);
  return js_int(env, status);
}

/* productVersion(): the macOS version, e.g. "15.4.1", or "" if it can't be read. */
static napi_value product_version(napi_env env, napi_callback_info info) {
  (void)info;
  char version[64] = "";
  size_t length = sizeof version;
  if (sysctlbyname("kern.osproductversion", version, &length, NULL, 0) != 0) version[0] = '\0';
  version[sizeof version - 1] = '\0';
  return js_string(env, version);
}

/* inSharedCache(path): whether the dyld shared cache this process maps holds an image at path
 * (_dyld_shared_cache_contains_path). Reads nothing from the file system. */
static napi_value in_shared_cache(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  char* path = utf8_arg(env, argv[0]);
  if (path == NULL) return NULL;
  bool contained = _dyld_shared_cache_contains_path(path);
  free(path);
  napi_value result;
  CHECK(napi_get_boolean(env, contained, &result));
  return result;
}

/* loadedImageNames(): the path dyld gives each image it has loaded into this process. */
static napi_value loaded_image_names(napi_env env, napi_callback_info info) {
  (void)info;
  uint32_t count = _dyld_image_count();
  napi_value result;
  CHECK(napi_create_array(env, &result));
  uint32_t length = 0;
  for (uint32_t i = 0; i < count; i++) {
    const char* name = _dyld_get_image_name(i); /* NULL if another thread unloaded it meanwhile */
    if (name == NULL) continue;
    CHECK(napi_set_element(env, result, length++, js_string(env, name)));
  }
  return result;
}

/* mappedLoadCommands(library, symbol, limit): the mach header and load commands of the image dyld
 * mapped the export from, copied from memory at dladdr's dli_fbase; null if dyld can't say, it
 * isn't a 64-bit image, or they run past limit bytes. */
static napi_value mapped_load_commands(napi_env env, napi_callback_info info) {
  size_t argc = 3;
  napi_value argv[3];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  hkdfguard_library* library = library_arg(env, argv[0]);
  if (library == NULL) return NULL;
  char* symbol = utf8_arg(env, argv[1]);
  if (symbol == NULL) return NULL;
  uint32_t limit = 0;
  if (napi_get_value_uint32(env, argv[2], &limit) != napi_ok) {
    free(symbol);
    napi_throw_type_error(env, NULL, "hkdfguard_native: the limit must be a number");
    return NULL;
  }
  void* address = find_symbol(library->handle, symbol);
  free(symbol);
  Dl_info dl;
  if (address == NULL || dladdr(address, &dl) == 0 || dl.dli_fbase == NULL) return js_null(env);
  const struct mach_header_64* header = (const struct mach_header_64*)dl.dli_fbase;
  if (header->magic != MH_MAGIC_64) return js_null(env);
  size_t total = sizeof *header + (size_t)header->sizeofcmds;
  if (total > limit) return js_null(env);
  void* bytes = NULL;
  napi_value buffer, array;
  CHECK(napi_create_arraybuffer(env, total, &bytes, &buffer));
  memcpy(bytes, header, total);
  CHECK(napi_create_typedarray(env, napi_uint8_array, total, buffer, 0, &array));
  return array;
}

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

/* The rights an extended ACL entry can grant that change a file or directory, what is in it, or
 * who may: write data or add a file, append or add a subdirectory, delete, delete a child, write
 * attributes or extended attributes, write the ACL and mode, change the owner - and GENERIC_ALL and
 * GENERIC_WRITE, which the kernel expands to them. A right this check doesn't know counts too. */
#define ACE_WRITE_RIGHTS                                                                                        \
  ((uint32_t)(ACL_WRITE_DATA | ACL_APPEND_DATA | ACL_DELETE | ACL_DELETE_CHILD | ACL_WRITE_ATTRIBUTES |          \
              ACL_WRITE_EXTATTRIBUTES | ACL_WRITE_SECURITY | ACL_CHANGE_OWNER) |                                \
   ACE_GENERIC_ALL | ACE_GENERIC_WRITE)

/* aclWriteGrants(path): every principal an allow entry of path's own extended ACL (a symbolic link
 * not followed) gives a write-type right, as [{ kind: 'user' | 'group' | 'unknown', id }] - unknown,
 * id -1, when the entry's GUID maps to no local user or group; [] when it has no ACL. Deny entries
 * and inherit-only ones (which don't apply to path itself) are left out. On failure, the errno as a
 * number. Decided in TypeScript (src/macpolicy.ts). The mode bits don't show an ACL: chmod +a
 * "user:someone allow write" leaves a 0755 directory 0755. */
static napi_value acl_write_grants(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  if (argc < 1) {
    napi_throw_type_error(env, NULL, "aclWriteGrants(path)");
    return NULL;
  }
  char* path = utf8_arg(env, argv[0]);
  if (path == NULL) return NULL;
  acl_t acl = acl_get_link_np(path, ACL_TYPE_EXTENDED);
  int error = errno;
  free(path);
  if (acl == NULL) {
    /* No ACL at all is ENOENT; so is a path that vanished, which the caller's lstat sees. */
    if (error == ENOENT) {
      napi_value empty;
      CHECK(napi_create_array(env, &empty));
      return empty;
    }
    return js_int(env, error);
  }

  uint32_t raw_count = 0;
  raw_ace* aces = raw_aces(acl, &raw_count);
  if (aces == NULL) {
    error = errno;
    acl_free(acl);
    return js_int(env, error == 0 ? EIO : error);
  }
  napi_value grants;
  if (napi_create_array(env, &grants) != napi_ok) goto napi_failed;
  uint32_t count = 0;
  uint32_t index = 0;
  acl_entry_t entry;
  for (int which = ACL_FIRST_ENTRY;; which = ACL_NEXT_ENTRY, index++) {
    int found = next_entry(acl, which, &entry);
    if (found == 0) break;
    acl_tag_t tag;
    acl_flagset_t flagset;
    if (found < 0 || acl_get_tag_type(entry, &tag) != 0 || acl_get_flagset_np(entry, &flagset) != 0
        || !raw_ace_matches(aces, raw_count, index, tag, flagset)) {
      error = found < 0 || errno != 0 ? errno : EINVAL;
      free(aces);
      acl_free(acl);
      return js_int(env, error == 0 ? EINVAL : error);
    }
    if (tag != ACL_EXTENDED_ALLOW || acl_get_flag_np(flagset, ACL_ENTRY_ONLY_INHERIT) == 1) continue;
    const uint32_t raw = aces[index].rights;
    if ((raw & ACE_WRITE_RIGHTS) == 0 && (raw & ~ACE_KNOWN_RIGHTS) == 0) continue;

    const char* kind = "unknown";
    int64_t id = -1;
    void* qualifier = acl_get_qualifier(entry);
    if (qualifier != NULL) {
      uuid_t uuid;
      id_t resolved = 0;
      int type = 0;
      memcpy(uuid, qualifier, sizeof uuid);
      acl_free(qualifier);
      if (mbr_uuid_to_id(uuid, &resolved, &type) == 0 && (type == ID_TYPE_UID || type == ID_TYPE_GID)) {
        kind = type == ID_TYPE_UID ? "user" : "group";
        id = (int64_t)resolved;
      }
    }
    napi_value item;
    napi_value value;
    if (napi_create_object(env, &item) != napi_ok) goto napi_failed;
    if (napi_create_string_utf8(env, kind, NAPI_AUTO_LENGTH, &value) != napi_ok) goto napi_failed;
    if (napi_set_named_property(env, item, "kind", value) != napi_ok) goto napi_failed;
    if (napi_create_int64(env, id, &value) != napi_ok) goto napi_failed;
    if (napi_set_named_property(env, item, "id", value) != napi_ok) goto napi_failed;
    if (napi_set_element(env, grants, count++, item) != napi_ok) goto napi_failed;
  }
  free(aces);
  acl_free(acl);
  /* Every entry the external form records was walked. */
  if (index != raw_count) return js_int(env, EINVAL);
  return grants;

napi_failed:
  free(aces);
  acl_free(acl);
  napi_throw_error(env, NULL, "hkdfguard_native: aclWriteGrants failed");
  return NULL;
}

/* accountHome(): the effective user's home folder from the account database (getpwuid_r), never
   from $HOME; null if there is no entry or the lookup fails. */
static napi_value account_home(napi_env env, napi_callback_info info) {
  (void)info;
  struct passwd pwd;
  struct passwd* result = NULL;
  size_t size = 16 * 1024;
  for (;;) {
    char* buf = malloc(size);
    if (buf == NULL) return js_null(env);
    int rc = getpwuid_r(geteuid(), &pwd, buf, size, &result);
    if (rc == ERANGE && size < 1024 * 1024) {
      free(buf);
      size *= 2;
      continue;
    }
    napi_value home = (rc == 0 && result != NULL && pwd.pw_dir != NULL) ? js_string(env, pwd.pw_dir) : js_null(env);
    free(buf);
    return home;
  }
}
#endif

/* --- Windows ------------------------------------------------------------------------------------- */

#if defined(_WIN32)
/* programFilesPath(): %ProgramFiles% from the known-folder registry setting, not the environment. */
static napi_value program_files_path(napi_env env, napi_callback_info info) {
  (void)info;
  PWSTR path = NULL;
  if (FAILED(SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KF_FLAG_DONT_VERIFY, NULL, &path))) {
    CoTaskMemFree(path);
    napi_throw_error(env, NULL, "SHGetKnownFolderPath(FOLDERID_ProgramFiles) failed");
    return NULL;
  }
  napi_value result = js_wide(env, path);
  CoTaskMemFree(path);
  return result;
}

/* fileVersion(path): [major, minor, patch] from the file's version resource (VS_FIXEDFILEINFO), or
 * null if it has none or it can't be read. */
static napi_value file_version(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  char* path = utf8_arg(env, argv[0]);
  if (path == NULL) return NULL;
  wchar_t* wide = to_wide(path);
  free(path);
  if (wide == NULL) return js_null(env);

  int found = 0;
  uint32_t parts[3] = { 0, 0, 0 };
  DWORD size = GetFileVersionInfoSizeW(wide, NULL);
  void* block = size == 0 ? NULL : malloc(size);
  VS_FIXEDFILEINFO* fixed = NULL;
  UINT length = 0;
  if (block != NULL && GetFileVersionInfoW(wide, 0, size, block) &&
      VerQueryValueW(block, L"\\", (void**)&fixed, &length) && fixed != NULL &&
      length >= sizeof(VS_FIXEDFILEINFO) && fixed->dwSignature == 0xFEEF04BD) {
    parts[0] = fixed->dwFileVersionMS >> 16;
    parts[1] = fixed->dwFileVersionMS & 0xFFFF;
    parts[2] = fixed->dwFileVersionLS >> 16;
    found = 1;
  }
  free(block);
  free(wide);
  if (!found) return js_null(env);

  napi_value result;
  CHECK(napi_create_array_with_length(env, 3, &result));
  for (uint32_t i = 0; i < 3; i++) CHECK(napi_set_element(env, result, i, js_int(env, parts[i])));
  return result;
}

/* fileAttributes(path): GetFileAttributesW. */
static napi_value file_attributes(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  char* path = utf8_arg(env, argv[0]);
  if (path == NULL) return NULL;
  wchar_t* wide = to_wide(path);
  free(path);
  DWORD attributes = wide == NULL ? INVALID_FILE_ATTRIBUTES : GetFileAttributesW(wide);
  free(wide);
  if (attributes == INVALID_FILE_ATTRIBUTES) {
    throw_last_error(env, "GetFileAttributesW");
    return NULL;
  }
  return js_int(env, attributes);
}

/* workingSetSize(): this process's [minimum, maximum, flags] from GetProcessWorkingSetSizeEx, the
 * sizes as bigints; or, if Windows refuses, its error code as a number. NativeSessionMemory
 * (src/sessionmemory.ts) decides what to set. */
static napi_value working_set_size(napi_env env, napi_callback_info info) {
  (void)info;
  SIZE_T minimum = 0, maximum = 0;
  DWORD flags = 0;
  if (!GetProcessWorkingSetSizeEx(GetCurrentProcess(), &minimum, &maximum, &flags)) {
    return js_int(env, (int64_t)GetLastError());
  }
  napi_value result, item;
  CHECK(napi_create_array_with_length(env, 3, &result));
  CHECK(napi_create_bigint_uint64(env, (uint64_t)minimum, &item));
  CHECK(napi_set_element(env, result, 0, item));
  CHECK(napi_create_bigint_uint64(env, (uint64_t)maximum, &item));
  CHECK(napi_set_element(env, result, 1, item));
  CHECK(napi_create_uint32(env, (uint32_t)flags, &item));
  CHECK(napi_set_element(env, result, 2, item));
  return result;
}

/* A working-set size argument: a bigint that fits SIZE_T. 0 (with a RangeError pending) if not. */
static int size_arg(napi_env env, napi_value value, SIZE_T* size) {
  uint64_t number = 0;
  bool lossless = false;
  if (napi_get_value_bigint_uint64(env, value, &number, &lossless) != napi_ok) {
    napi_throw_type_error(env, NULL, "A working-set size must be a bigint.");
    return 0;
  }
  if (!lossless || number > (uint64_t)SIZE_MAX) {
    napi_throw_range_error(env, NULL, "A working-set size must be from 0 to the largest SIZE_T.");
    return 0;
  }
  *size = (SIZE_T)number;
  return 1;
}

/* setWorkingSetSize(minimum, maximum, flags): SetProcessWorkingSetSizeEx for this process; 0, or
 * Windows' error code if it refuses. */
static napi_value set_working_set_size(napi_env env, napi_callback_info info) {
  size_t argc = 3;
  napi_value argv[3];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  if (argc != 3) {
    napi_throw_type_error(env, NULL, "setWorkingSetSize takes a minimum, a maximum and flags.");
    return NULL;
  }
  SIZE_T minimum = 0, maximum = 0;
  uint32_t flags = 0;
  if (!size_arg(env, argv[0], &minimum) || !size_arg(env, argv[1], &maximum)) return NULL;
  if (napi_get_value_uint32(env, argv[2], &flags) != napi_ok) {
    napi_throw_type_error(env, NULL, "The working-set flags must be a number.");
    return NULL;
  }
  if (!SetProcessWorkingSetSizeEx(GetCurrentProcess(), minimum, maximum, (DWORD)flags)) {
    return js_int(env, (int64_t)GetLastError());
  }
  return js_int(env, 0);
}

static napi_value sid_string(napi_env env, PSID sid) {
  LPSTR text = NULL;
  if (sid == NULL || !ConvertSidToStringSidA(sid, &text)) return js_string(env, "");
  napi_value value = js_string(env, text);
  LocalFree(text);
  return value;
}

/* securityDescriptor(path): { owner, daclAbsent, aces: [{ type, flags, mask, sid }] }. The SID is
 * read only for the ACE types whose layout puts it after the mask; any other type's is "". */
static napi_value security_descriptor(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  char* path = utf8_arg(env, argv[0]);
  if (path == NULL) return NULL;
  wchar_t* wide = to_wide(path);
  free(path);

  PSID owner = NULL;
  PACL dacl = NULL;
  PSECURITY_DESCRIPTOR descriptor = NULL;
  DWORD error = wide == NULL ? ERROR_INVALID_NAME
    : GetNamedSecurityInfoW(wide, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, NULL, &dacl, NULL, &descriptor);
  free(wide);
  if (error != ERROR_SUCCESS) {
    SetLastError(error);
    throw_last_error(env, "GetNamedSecurityInfoW");
    return NULL;
  }

  BOOL present = FALSE, defaulted = FALSE;
  PACL actual = NULL;
  GetSecurityDescriptorDacl(descriptor, &present, &actual, &defaulted);

  napi_value result, aces, absent;
  napi_create_object(env, &result);
  napi_set_named_property(env, result, "owner", sid_string(env, owner));
  napi_get_boolean(env, !present || actual == NULL, &absent);
  napi_set_named_property(env, result, "daclAbsent", absent);
  napi_create_array(env, &aces);
  if (present && actual != NULL) {
    for (DWORD i = 0; i < actual->AceCount; i++) {
      LPVOID raw = NULL;
      if (!GetAce(actual, i, &raw)) {
        LocalFree(descriptor);
        throw_last_error(env, "GetAce");
        return NULL;
      }
      ACE_HEADER* header = raw;
      ACCESS_ALLOWED_ACE* ace = raw; /* the mask follows the header in every standard ACE */
      int sid_follows_mask = header->AceType == ACCESS_ALLOWED_ACE_TYPE || header->AceType == ACCESS_DENIED_ACE_TYPE
        || header->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE || header->AceType == ACCESS_DENIED_CALLBACK_ACE_TYPE;
      /* Nothing past the ACE's own size is read: an ACE too short for its mask, or for the SID its
         type puts after the mask (checked count first, then the length the count gives), refuses
         the whole descriptor rather than reading the next ACE or past the ACL. */
      DWORD sid_offset = (DWORD)offsetof(ACCESS_ALLOWED_ACE, SidStart);
      BOOL too_short = header->AceSize < sizeof(ACE_HEADER) + sizeof(ACCESS_MASK);
      if (!too_short && sid_follows_mask) {
        too_short = header->AceSize < sid_offset + GetSidLengthRequired(0)
          || header->AceSize < sid_offset + GetSidLengthRequired(((SID*)&ace->SidStart)->SubAuthorityCount)
          || !IsValidSid((PSID)&ace->SidStart);
      }
      if (too_short) {
        LocalFree(descriptor);
        napi_throw_error(env, NULL, "hkdfguard_native: the DACL holds an access control entry too short for what its type says it holds");
        return NULL;
      }
      napi_value entry;
      napi_create_object(env, &entry);
      napi_set_named_property(env, entry, "type", js_int(env, header->AceType));
      napi_set_named_property(env, entry, "flags", js_int(env, header->AceFlags));
      napi_set_named_property(env, entry, "mask", js_int(env, ace->Mask));
      napi_set_named_property(env, entry, "sid", sid_follows_mask ? sid_string(env, (PSID)&ace->SidStart) : js_string(env, ""));
      napi_set_element(env, aces, i, entry);
    }
  }
  napi_set_named_property(env, result, "aces", aces);
  LocalFree(descriptor);
  return result;
}

/* describeSid(sid): "DOMAIN\account (S-...)", or the SID itself if it maps to no account here. */
static napi_value describe_sid(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  char* text = utf8_arg(env, argv[0]);
  if (text == NULL) return NULL;

  PSID sid = NULL;
  napi_value result = js_string(env, text);
  if (ConvertStringSidToSidA(text, &sid)) {
    char name[256], domain[256], described[600];
    DWORD name_length = sizeof name, domain_length = sizeof domain;
    SID_NAME_USE use;
    if (LookupAccountSidA(NULL, sid, name, &name_length, domain, &domain_length, &use)) {
      snprintf(described, sizeof described, "%s%s%s (%s)", domain, domain[0] != '\0' ? "\\" : "", name, text);
      result = js_string(env, described);
    }
    LocalFree(sid);
  }
  free(text);
  return result;
}

/* verifiedSigner(path): WinVerifyTrust (generic Authenticode policy, no revocation, no network) and
 * the signer read from the chain it validated: { subject, ekus, rootCertificate } - or { status }
 * when the signature isn't valid and trusted, or { error } when the chain can't be read. */
static napi_value verified_signer(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  char* path = utf8_arg(env, argv[0]);
  if (path == NULL) return NULL;
  wchar_t* wide = to_wide(path);
  free(path);
  if (wide == NULL) {
    napi_throw_error(env, NULL, "verifiedSigner: invalid path");
    return NULL;
  }

  WINTRUST_FILE_INFO file = { sizeof file };
  file.pcwszFilePath = wide;
  WINTRUST_DATA data = { sizeof data };
  data.dwUIChoice = WTD_UI_NONE;
  data.fdwRevocationChecks = WTD_REVOKE_NONE;
  data.dwUnionChoice = WTD_CHOICE_FILE;
  data.pFile = &file;
  data.dwStateAction = WTD_STATEACTION_VERIFY;
  data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
  GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

  napi_value result;
  napi_create_object(env, &result);
  LONG status = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &data);
  const char* problem = NULL;

  if (status != 0) {
    napi_set_named_property(env, result, "status", js_int(env, (uint32_t)status));
    goto close;
  }

  CRYPT_PROVIDER_DATA* provider = WTHelperProvDataFromStateData(data.hWVTStateData);
  CRYPT_PROVIDER_SGNR* signer = provider == NULL ? NULL : WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0);
  const CERT_CHAIN_CONTEXT* chain = signer == NULL ? NULL : signer->pChainContext;
  /* An Authenticode signer's chain is a single simple chain, leaf first and root last; anything
   * else is refused rather than guessed at. */
  if (chain == NULL || chain->cChain != 1 || chain->rgpChain[0]->cElement == 0) {
    problem = "the signer's certificate chain could not be read, or is not a single chain";
    goto close;
  }
  const CERT_SIMPLE_CHAIN* simple = chain->rgpChain[0];
  const CERT_CONTEXT* leaf = simple->rgpElement[0]->pCertContext;
  const CERT_CONTEXT* root = simple->rgpElement[simple->cElement - 1]->pCertContext;

  /* The subject as Windows (and .NET's X509Certificate.Subject) renders it: X.500, CN first. */
  DWORD flags = CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG;
  DWORD length = CertNameToStrW(X509_ASN_ENCODING, &leaf->pCertInfo->Subject, flags, NULL, 0);
  wchar_t* subject = length == 0 ? NULL : malloc(sizeof(wchar_t) * length);
  if (subject == NULL) {
    problem = "the signer's subject could not be read";
    goto close;
  }
  CertNameToStrW(X509_ASN_ENCODING, &leaf->pCertInfo->Subject, flags, subject, length);
  napi_set_named_property(env, result, "subject", js_wide(env, subject));
  free(subject);

  napi_value ekus;
  napi_create_array(env, &ekus);
  CERT_EXTENSION* extension = CertFindExtension(szOID_ENHANCED_KEY_USAGE, leaf->pCertInfo->cExtension, leaf->pCertInfo->rgExtension);
  if (extension != NULL) {
    DWORD size = 0;
    if (!CryptDecodeObject(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, extension->Value.pbData, extension->Value.cbData, 0, NULL, &size)) {
      problem = "the signer's extended key usage could not be decoded";
      goto close;
    }
    CERT_ENHKEY_USAGE* usage = malloc(size);
    if (usage == NULL
        || !CryptDecodeObject(X509_ASN_ENCODING, X509_ENHANCED_KEY_USAGE, extension->Value.pbData, extension->Value.cbData, 0, usage, &size)) {
      free(usage);
      problem = "the signer's extended key usage could not be decoded";
      goto close;
    }
    for (DWORD i = 0; i < usage->cUsageIdentifier; i++) {
      napi_set_element(env, ekus, i, js_string(env, usage->rgpszUsageIdentifier[i]));
    }
    free(usage);
  }
  napi_set_named_property(env, result, "ekus", ekus);

  void* copy;
  napi_value root_bytes, root_array;
  napi_create_arraybuffer(env, root->cbCertEncoded, &copy, &root_bytes);
  memcpy(copy, root->pbCertEncoded, root->cbCertEncoded);
  napi_create_typedarray(env, napi_uint8_array, root->cbCertEncoded, root_bytes, 0, &root_array);
  napi_set_named_property(env, result, "rootCertificate", root_array);

close:
  /* Release the state the verify call allocated, whatever it returned; everything read from the
   * chain was copied out above. */
  data.dwStateAction = WTD_STATEACTION_CLOSE;
  WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &data);
  free(wide);
  if (problem != NULL) {
    napi_create_object(env, &result);
    napi_set_named_property(env, result, "error", js_string(env, problem));
  }
  return result;
}
/* revocationStatus(path): a second, separate WinVerifyTrust pass, run once every other check has
 * passed: the same generic Authenticode policy, checking revocation across the whole chain except
 * the root, with network retrieval of revocation data allowed (not cache-only) and no state kept.
 * Returns WinVerifyTrust's HRESULT; the caller (windowspolicy.ts) decides which refuse. Lifetime signing is
 * deliberately not requested: Artifact Signing certificates live about three days, and it would make
 * every timestamped signature expire with them. */
static napi_value revocation_status(napi_env env, napi_callback_info info) {
  size_t argc = 1;
  napi_value argv[1];
  CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
  char* path = utf8_arg(env, argv[0]);
  if (path == NULL) return NULL;
  wchar_t* wide = to_wide(path);
  free(path);
  if (wide == NULL) {
    napi_throw_error(env, NULL, "revocationStatus: invalid path");
    return NULL;
  }

  WINTRUST_FILE_INFO file = { sizeof file };
  file.pcwszFilePath = wide;
  WINTRUST_DATA data = { sizeof data };
  data.dwUIChoice = WTD_UI_NONE;
  data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
  data.dwUnionChoice = WTD_CHOICE_FILE;
  data.pFile = &file;
  data.dwStateAction = WTD_STATEACTION_IGNORE;
  data.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;
  GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

  LONG status = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &data);
  free(wide);
  return js_int(env, (uint32_t)status);
}
#endif

/* --- Module -------------------------------------------------------------------------------------- */

NAPI_MODULE_INIT() {
  napi_property_descriptor properties[] = {
    { "load", NULL, load, NULL, NULL, NULL, napi_enumerable, NULL },
    { "unload", NULL, unload, NULL, NULL, NULL, napi_enumerable, NULL },
    { "bind", NULL, bind, NULL, NULL, NULL, napi_enumerable, NULL },
    { "encrypt", NULL, encrypt_sync, NULL, NULL, NULL, napi_enumerable, NULL },
    { "decrypt", NULL, decrypt_sync, NULL, NULL, NULL, napi_enumerable, NULL },
    { "encryptWrapped", NULL, encrypt_wrapped_sync, NULL, NULL, NULL, napi_enumerable, NULL },
    { "decryptWrapped", NULL, decrypt_wrapped_sync, NULL, NULL, NULL, napi_enumerable, NULL },
    { "openSecretFile", NULL, open_secret_file, NULL, NULL, NULL, napi_enumerable, NULL },
    { "unwrapSecret", NULL, unwrap_secret, NULL, NULL, NULL, napi_enumerable, NULL },
    { "generateAndWrapDek", NULL, generate_and_wrap_dek, NULL, NULL, NULL, napi_enumerable, NULL },
    { "encryptAsync", NULL, encrypt_async, NULL, NULL, NULL, napi_enumerable, NULL },
    { "encryptWrappedAsync", NULL, encrypt_wrapped_async, NULL, NULL, NULL, napi_enumerable, NULL },
    { "releaseWrappedKey", NULL, release_wrapped_key, NULL, NULL, NULL, napi_enumerable, NULL },
    { "hardenProcess", NULL, harden_process, NULL, NULL, NULL, napi_enumerable, NULL },
    { "symbolImagePath", NULL, symbol_image_path, NULL, NULL, NULL, napi_enumerable, NULL },
#if defined(__linux__)
    { "loadedPath", NULL, loaded_path, NULL, NULL, NULL, napi_enumerable, NULL },
#endif
#if defined(__APPLE__)
    { "checkCodeSignature", NULL, check_code_signature, NULL, NULL, NULL, napi_enumerable, NULL },
    { "productVersion", NULL, product_version, NULL, NULL, NULL, napi_enumerable, NULL },
    { "accountHome", NULL, account_home, NULL, NULL, NULL, napi_enumerable, NULL },
    { "aclWriteGrants", NULL, acl_write_grants, NULL, NULL, NULL, napi_enumerable, NULL },
    { "inSharedCache", NULL, in_shared_cache, NULL, NULL, NULL, napi_enumerable, NULL },
    { "loadedImageNames", NULL, loaded_image_names, NULL, NULL, NULL, napi_enumerable, NULL },
    { "mappedLoadCommands", NULL, mapped_load_commands, NULL, NULL, NULL, napi_enumerable, NULL },
#endif
#if defined(_WIN32)
    { "programFilesPath", NULL, program_files_path, NULL, NULL, NULL, napi_enumerable, NULL },
    { "fileAttributes", NULL, file_attributes, NULL, NULL, NULL, napi_enumerable, NULL },
    { "fileVersion", NULL, file_version, NULL, NULL, NULL, napi_enumerable, NULL },
    { "securityDescriptor", NULL, security_descriptor, NULL, NULL, NULL, napi_enumerable, NULL },
    { "describeSid", NULL, describe_sid, NULL, NULL, NULL, napi_enumerable, NULL },
    { "verifiedSigner", NULL, verified_signer, NULL, NULL, NULL, napi_enumerable, NULL },
    { "revocationStatus", NULL, revocation_status, NULL, NULL, NULL, napi_enumerable, NULL },
    { "workingSetSize", NULL, working_set_size, NULL, NULL, NULL, napi_enumerable, NULL },
    { "setWorkingSetSize", NULL, set_working_set_size, NULL, NULL, NULL, napi_enumerable, NULL },
#endif
  };
  if (napi_define_properties(env, exports, sizeof properties / sizeof properties[0], properties) != napi_ok) {
    return NULL;
  }
  return exports;
}
