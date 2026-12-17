/*
** Name:        sqlite3mc.c
** Purpose:     Amalgamation of the SQLite3 Multiple Ciphers encryption extension for SQLite
** Author:      Ulrich Telle
** Created:     2020-02-28
** Copyright:   (c) 2006-2026 Ulrich Telle
** License:     MIT
*/

#if defined(SQLITE_ENABLE_ATOMIC_WRITE)
#error "SQLite3 Multiple Ciphers does not support SQLITE_ENABLE_ATOMIC_WRITE: \
the in-memory rollback journal would be spilled to disk unencrypted."
#endif

#if defined(SQLITE_ENABLE_BATCH_ATOMIC_WRITE)
#error "SQLite3 Multiple Ciphers does not support SQLITE_ENABLE_BATCH_ATOMIC_WRITE: \
the in-memory rollback journal would be spilled to disk unencrypted."
#endif

/*
** Keep temporary data in memory by default
**
** Temporary files (for example temporary tables, sort data and transient
** databases) are not encrypted. The default applies only if SQLITE_TEMP_STORE
** is not defined. Possible values:
**   0 = always use temporary files
**   1 = use temporary files, unless PRAGMA temp_store=MEMORY (SQLite's default)
**   2 = use memory, unless PRAGMA temp_store=FILE
**   3 = always use memory
*/
#ifndef SQLITE_TEMP_STORE
#define SQLITE_TEMP_STORE 2
#endif

/*
** If SQLite functions should be called through a dispatch table,
** thus hiding all SQLite function symbols from the linker,
** define the symbol SQLITE3MC_USE_DISPATCH_TABLE.
*/

#ifdef SQLITE3MC_USE_DISPATCH_TABLE
#ifdef SQLITE_API
#undef SQLITE_API
#endif
#ifdef SQLITE_PRIVATE
#undef SQLITE_PRIVATE
#endif
#define SQLITE_API static
#define SQLITE_PRIVATE static
#endif

/*
** Force some options required for WASM builds
*/

#ifdef __WASM__

/* Disable User Authentication Extension */
#ifdef SQLITE_USER_AUTHENTICATION
#undef SQLITE_USER_AUTHENTICATION
#endif

/* Disable AES hardware support */
/* Note: this may be changed in the future depending on available support */
#ifdef SQLITE3MC_OMIT_AES_HARDWARE_SUPPORT
#undef SQLITE3MC_OMIT_AES_HARDWARE_SUPPORT
#endif
#define SQLITE3MC_OMIT_AES_HARDWARE_SUPPORT 1

#endif

/*
** Enable SQLite debug assertions if requested
*/

#ifndef SQLITE_DEBUG
#if defined(SQLITE_ENABLE_DEBUG) && (SQLITE_ENABLE_DEBUG == 1)
#define SQLITE_DEBUG 1
#endif
#endif

/*
** Declare all internal functions as 'static' unless told otherwise
*/
#ifndef SQLITE_PRIVATE
#define SQLITE_PRIVATE static
#endif

SQLITE_PRIVATE int sqlite3mc_initialize(const char* arg);
SQLITE_PRIVATE void sqlite3mc_shutdown(void);

/*
** To enable the extension functions define SQLITE_ENABLE_EXTFUNC on compiling this module
** To enable the reading CSV files define SQLITE_ENABLE_CSV on compiling this module
** To enable the SHA3 support define SQLITE_ENABLE_SHA3 on compiling this module
** To enable the FILEIO support define SQLITE_ENABLE_FILEIO on compiling this module
** To enable the SERIES support define SQLITE_ENABLE_SERIES on compiling this module
** To enable the UUID support define SQLITE_ENABLE_UUID on compiling this module
**
** Extensions for which the SQLite amalgamation contains now the sources:
** To enable the CARRAY support define SQLITE_ENABLE_CARRAY on compiling this module
** To enable the PERCENTILE support define SQLITE_ENABLE_PERCENTILE on compiling this module
*/

/*
** Disable the user authentication feature by default
*/
#ifdef SQLITE_USER_AUTHENTICATION
/* Option defined and disabled, therefore undefine option */
#undef SQLITE_USER_AUTHENTICATION
#endif

#if defined(_WIN32) || defined(WIN32)

#ifndef SQLITE3MC_USE_RAND_S
#define SQLITE3MC_USE_RAND_S 1
#endif

#if SQLITE3MC_USE_RAND_S
/* Force header stdlib.h to define rand_s() */
#if !defined(_CRT_RAND_S)
#define _CRT_RAND_S
#endif

#else /* !WIN32 */

/* Define this before <string.h> is included to */
/* retrieve memset_s() declaration if available. */
#define __STDC_WANT_LIB_EXT1__ 1

#endif

#ifndef SQLITE_API
#define SQLITE_API
#endif

/*
** We need to do the following check here BEFORE including <windows.h>,
** because the header <arm_neon.h> is included from somewhere within
** <windows.h>, and we need support for the new Neon intrinsics, if
** AES hardware support is enabled.
*/
#if defined (_MSC_VER)
#if defined _M_ARM
#define _ARM_USE_NEW_NEON_INTRINSICS
#endif
#endif

#include <windows.h>

/* SQLite functions only needed on Win32 */
SQLITE_API void sqlite3_win32_write_debug(const char*, int);
SQLITE_API char *sqlite3_win32_unicode_to_utf8(LPCWSTR);
SQLITE_API char *sqlite3_win32_mbcs_to_utf8(const char*);
SQLITE_API char *sqlite3_win32_mbcs_to_utf8_v2(const char*, int);
SQLITE_API char *sqlite3_win32_utf8_to_mbcs(const char*);
SQLITE_API char *sqlite3_win32_utf8_to_mbcs_v2(const char*, int);
SQLITE_API LPWSTR sqlite3_win32_utf8_to_unicode(const char*);
#endif

/*
** Include SQLite3 amalgamation
*/
#include "sqlite3patched.c"

/*
** Include SQLite3MultiCipher components
*/
#include "sqlite3mc_config.h"
#include "sqlite3mc.h"

SQLITE_API const char*
sqlite3mc_version()
{
  static const char* version = SQLITE3MC_VERSION_STRING;
  return version;
}

SQLITE_PRIVATE void
sqlite3mcVersion(sqlite3_context* context, int argc, sqlite3_value** argv)
{
  assert(argc == 0);
  sqlite3_result_text(context, sqlite3mc_version(), -1, 0);
}

#ifndef SQLITE3MC_SECURE_MEMORY
#define SQLITE3MC_SECURE_MEMORY 0
#endif

#if SQLITE3MC_SECURE_MEMORY

#define SECURE_MEMORY_NONE 0
#define SECURE_MEMORY_FILL 1
#define SECURE_MEMORY_LOCK 2

SQLITE_PRIVATE void sqlite3mcSetMemorySecurity(int value);
SQLITE_PRIVATE int sqlite3mcGetMemorySecurity();

/* Memory locking is currently not supported */
#ifdef SQLITE3MC_ENABLE_MEMLOCK
#undef SQLITE3MC_ENABLE_MEMLOCK
#endif
#define SQLITE3MC_ENABLE_MEMLOCK 0

#endif

/*
** Check for hardware features
*/
#include "hwcheck.c"

/*
** Crypto algorithms
*/
#include "md5.c"
#include "sha1.c"
#include "sha2.c"

/* Prototypes for several crypto functions to make pedantic compilers happy */
SQLITE_PRIVATE void chacha20_xor(void* data, size_t n, const uint8_t key[32], const uint8_t nonce[12], uint32_t counter);
SQLITE_PRIVATE void poly1305(const uint8_t* msg, size_t n, const uint8_t key[32], uint8_t tag[16]);
SQLITE_PRIVATE int poly1305_tagcmp(const uint8_t tag1[16], const uint8_t tag2[16]);
SQLITE_PRIVATE void chacha20_rng(void* out, size_t n);

SQLITE_PRIVATE void sqlite3mcSecureZeroMemory(void* v, size_t n);

/* Hardware accelerated implementation of chacha20-poly1305 */
#include "chacha20/libchacha20.c"

#if HAVE_CIPHER_CHACHA20 || HAVE_CIPHER_SQLCIPHER || HAVE_CIPHER_ASCON128 || HAVE_CIPHER_AEGIS || HAVE_CIPHER_AES256GCM
#include "fastpbkdf2.c"
#endif

/*
** ChaCha20 and the random number generator are part of every build, whatever
** cipher schemes are enabled: key salts and nonces of all cipher schemes
** (including dynamically registered ones) are taken from chacha20_rng(), and
** temporary files are encrypted with chacha20_xor().
*/
#include "csprng_entropy.c"
#include "chacha20poly1305.c"

/*
** Declare function prototype for registering the codec extension functions
*/
static int
mcRegisterCodecExtensions(sqlite3* db, char** pzErrMsg, const sqlite3_api_routines* pApi);

/*
** Common cipher header
**
** Must be included here unconditionally: the amalgamation script expands each
** header only at its first occurrence. Otherwise its content would end up
** inside the conditional AES section below (via aes_rijndael.c) and would be
** missing, if all AES based cipher schemes are disabled.
*/
#include "cipher_common.h"

/*
** Codec implementation
*/
#if HAVE_CIPHER_AES_128_CBC || HAVE_CIPHER_AES_256_CBC || HAVE_CIPHER_SQLCIPHER || HAVE_CIPHER_AES256GCM
/* The AES implementation is part of this build (see PRAGMA mc_aes_backend) */
#define SQLITE3MC_HAVE_AES_CORE 1
#include "rijndael.c"
#include "aes_hardware.c"
#include "aes_hw_blocks.c"
#include "aes_rijndael.c"
#include "aes_vpaes.c"
#include "aes_core.c"
#include "aes_gcm.c"
#else
#define SQLITE3MC_HAVE_AES_CORE 0
#endif

#if HAVE_CIPHER_AEGIS

/* Incremental encryption/decryption not needed */
#define AEGIS_OMIT_INCREMENTAL
/* API for generating MAC not needed */
#define AEGIS_OMIT_MAC_API

#include "aegis/libaegis.c"
#endif

#if HAVE_CIPHER_AEGIS || HAVE_CIPHER_AES256GCM
#include "argon2/libargon2.c"
#endif

#include "codec_algos.c"

#include "cipher_wxaes128.c"
#include "cipher_wxaes256.c"
#include "cipher_chacha20.c"
#include "cipher_sqlcipher.c"
#include "cipher_sds_rc4.c"
#include "cipher_ascon.c"
#include "cipher_aegis.c"
#include "cipher_aes256gcm.c"
#include "cipher_common.c"
#include "cipher_config.c"

#include "codecext.c"

/*
** Functions for securing allocated memory
*/
#include "memory_secure.c"

/*
** The initialization functions of the built-in extensions are only used internally
** (see sqlite3mc_builtin_extensions). SQLITE_API_EXT is used for these functions in
** the sources of the extensions. It is defined as static here, so that they are not
** exported: exported symbols would clash with identically named functions of
** other code (for example the same extensions linked as separate code) in the
** same application. If an extension source is compiled stand-alone as loadable
** extension, SQLITE_API_EXT defaults to SQLITE_API.
*/
#ifndef SQLITE_API_EXT
#define SQLITE_API_EXT static
#endif

/*
** Extension functions
*/
#ifdef SQLITE_ENABLE_EXTFUNC
/* Prototype for initialization function of EXTENSIONFUNCTIONS extension */
SQLITE_API_EXT
int RegisterExtensionFunctions(sqlite3* db);
#include "extensionfunctions.c"
#endif

/*
** CSV import
*/
#ifdef SQLITE_ENABLE_CSV
/* Prototype for initialization function of CSV extension */
SQLITE_API_EXT
int sqlite3_csv_init(sqlite3* db, char** pzErrMsg, const sqlite3_api_routines* pApi);
#include "csv.c"
#endif

/*
** VSV import
*/
#ifdef SQLITE_ENABLE_VSV
/* Prototype for initialization function of VSV extension */
SQLITE_API_EXT
int sqlite3_vsv_init(sqlite3* db, char** pzErrMsg, const sqlite3_api_routines* pApi);
#include "vsv.c"
#endif

/*
** SHA3
*/
#ifdef SQLITE_ENABLE_SHA3
/* Prototype for initialization function of SHA3 extension */
SQLITE_API_EXT
int sqlite3_shathree_init(sqlite3* db, char** pzErrMsg, const sqlite3_api_routines* pApi);
#include "shathree.c"
#endif

/*
** FILEIO
*/
#ifdef SQLITE_ENABLE_FILEIO
/* Prototype for initialization function of FILEIO extension */
SQLITE_API_EXT
int sqlite3_fileio_init(sqlite3* db, char** pzErrMsg, const sqlite3_api_routines* pApi);

/* MinGW specifics */
#if (!defined(_WIN32) && !defined(WIN32)) || defined(__MINGW32__)
# include <unistd.h>
# include <dirent.h>
# if defined(__MINGW32__)
#  define DIRENT dirent
#  ifndef S_ISLNK
#   define S_ISLNK(mode) (0)
#  endif
# endif
#endif

#include "fileio.c"
#endif

/*
** SERIES
*/
#ifdef SQLITE_ENABLE_SERIES
/* Prototype for initialization function of SERIES extension */
SQLITE_API_EXT
int sqlite3_series_init(sqlite3* db, char** pzErrMsg, const sqlite3_api_routines* pApi);
#include "series.c"
#endif

/*
** UUID
*/
#ifdef SQLITE_ENABLE_UUID
/* Prototype for initialization function of UUID extension */
SQLITE_API_EXT
int sqlite3_uuid_init(sqlite3* db, char** pzErrMsg, const sqlite3_api_routines* pApi);
#include "uuid.c"
#endif

/*
** REGEXP
*/
#ifdef SQLITE_ENABLE_REGEXP
/* Prototype for initialization function of REGEXP extension */
SQLITE_API_EXT
int sqlite3_regexp_init(sqlite3* db, char** pzErrMsg, const sqlite3_api_routines* pApi);
#include "regexp.c"
#endif

#if defined(SQLITE_ENABLE_COMPRESS) || defined(SQLITE_ENABLE_SQLAR) || defined(SQLITE_ENABLE_ZIPFILE)

#if SQLITE3MC_USE_MINIZ != 0
/*
** The miniz functions are only used internally. MINIZ_EXPORT is used for all
** public miniz functions; it is defined as static here, so that they are not
** exported: exported symbols would clash with identically named functions of
** another copy of miniz in the same application.
*/
#ifndef MINIZ_EXPORT
#if defined(__GNUC__) || defined(__clang__)
#define MINIZ_EXPORT static __attribute__((unused))
#else
#define MINIZ_EXPORT static
#endif
#endif
#include "miniz.c"
#endif

/*
** Include the zlib wrapper here, because it is used by COMPRESS, SQLAR and
** ZIPFILE. Otherwise the amalgamation would contain it only inside the
** COMPRESS section, and SQLAR or ZIPFILE would fail to compile without
** COMPRESS (if zlib is used instead of miniz).
*/
#include "zlibwrap.h"

#endif

/*
** COMPRESS
*/
#ifdef SQLITE_ENABLE_COMPRESS
SQLITE_API_EXT
int sqlite3_compress_init(sqlite3 *db, char **pzErrMsg, const sqlite3_api_routines *pApi);
#include "compress.c"
#endif

/*
** SQLAR
*/
#ifdef SQLITE_ENABLE_SQLAR
SQLITE_API_EXT
int sqlite3_sqlar_init(sqlite3 *db, char **pzErrMsg, const sqlite3_api_routines *pApi);
#include "sqlar.c"
#endif

/*
** ZIPFILE
*/
#ifdef SQLITE_ENABLE_ZIPFILE
SQLITE_API_EXT
int sqlite3_zipfile_init(sqlite3 *db, char **pzErrMsg, const sqlite3_api_routines *pApi);
#include "zipfile.c"
#endif

/*
** VLE - Value Level Encryption
*/

#ifdef SQLITE3MC_ENABLE_VLE
SQLITE_API_EXT
int sqlite3_vle_init(sqlite3* db, char** pzErrMsg, const sqlite3_api_routines* pApi);
#include "sqlite3mc_vle.c"
#endif

/*
** Multi cipher VFS
*/
#include "sqlite3mc_vfs.c"

static int
mcRegisterCodecExtensions(sqlite3* db, char** pzErrMsg, const sqlite3_api_routines* pApi)
{
  int rc = SQLITE_OK;
  CodecParameter* codecParameterTable = NULL;
  CodecConfig* codecConfig = NULL;

  if (db->mcConfig != NULL)
  {
    /* Return if codec extension functions are already defined */
    return rc;
  }

  codecConfig = sqlite3_malloc(sizeof(CodecConfig));
  if (codecConfig == NULL)
  {
    return SQLITE_NOMEM;
  }
  memset(codecConfig, 0, sizeof(CodecConfig));

  /* Generate copy of global codec parameter table (before registering) */
  sqlite3_mutex_enter(sqlite3_mutex_alloc(SQLITE_MUTEX_STATIC_MAIN));
  codecParameterTable = sqlite3mcCloneCodecParameterTable();
  sqlite3_mutex_leave(sqlite3_mutex_alloc(SQLITE_MUTEX_STATIC_MAIN));
  if (codecParameterTable == NULL)
  {
    sqlite3_free(codecConfig);
    return SQLITE_NOMEM;
  }
  codecConfig->m_globalConfigTable = codecParameterTable;

  /* Register as client data, so that the codec configuration will be freed on closing the connection */
  rc = sqlite3_set_clientdata(db, globalConfigName, codecConfig, sqlite3mcFreeCodecConfig);
  if (rc != SQLITE_OK)
  {
    /* sqlite3_set_clientdata failed with OOM */
    return rc;
  }
  codecConfig->m_db = db;
  db->mcConfig = codecConfig;

  if (rc == SQLITE_OK)
  {
    rc = sqlite3_create_function(db, "sqlite3mc_config", 1, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                                 codecParameterTable, sqlite3mcConfigParams, 0, 0);
  }
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_create_function(db, "sqlite3mc_config", 2, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                                 codecParameterTable, sqlite3mcConfigParams, 0, 0);
  }
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_create_function(db, "sqlite3mc_config", 3, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                                 codecParameterTable, sqlite3mcConfigParams, 0, 0);
  }
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_create_function(db, "sqlite3mc_codec_data", 1, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                                 NULL, sqlite3mcCodecDataSql, 0, 0);
  }
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_create_function(db, "sqlite3mc_codec_data", 2, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                                 NULL, sqlite3mcCodecDataSql, 0, 0);
  }
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_create_function(db, "sqlite3mc_version", 0, SQLITE_UTF8 | SQLITE_DETERMINISTIC,
                                 NULL, sqlite3mcVersion, 0, 0);
  }
  return rc;
}

#ifdef SQLITE_ENABLE_EXTFUNC
static int
sqlite3_extfunc_init(sqlite3 *db, char **pzErrMsg, const sqlite3_api_routines *pApi)
{
  return RegisterExtensionFunctions(db);
}
#endif

static int
mcCheckValidName(const char* name)
{
  size_t nl;
  if (!name)
    return SQLITE_ERROR;

  /* Check for valid cipher name length */
  nl = strlen(name);
  if (nl < 1 || nl >= CIPHER_NAME_MAXLEN)
    return SQLITE_ERROR;

  /* Check for already registered names */
  CipherName* cipherNameTable = &globalCipherNameTable[0];
  for (; cipherNameTable->m_name[0] != 0; ++cipherNameTable)
  {
    if (sqlite3_stricmp(name, cipherNameTable->m_name) == 0) break;
  }
  if (cipherNameTable->m_name[0] != 0)
    return SQLITE_ERROR;

  /* Check for valid character set (1st char = alpha, rest = alpha-numeric or underscore) */
  if (sqlite3Isalpha(name[0]))
  {
    size_t j;
    for (j = 1; j < nl && (name[j] == '_' || sqlite3Isalnum(name[j])); ++j) {}
    if (j == nl)
      return SQLITE_OK;
  }
  return SQLITE_ERROR;
}

SQLITE_PRIVATE int
sqlite3mcGetGlobalCipherCount()
{
  int cipherCount = 0;
  sqlite3_mutex_enter(sqlite3_mutex_alloc(SQLITE_MUTEX_STATIC_MAIN));
  cipherCount = globalCipherCount;
  sqlite3_mutex_leave(sqlite3_mutex_alloc(SQLITE_MUTEX_STATIC_MAIN));
  return cipherCount;
}

/*
** Plausibility check of the alias names of a parameter
** (1st char = alpha, rest = alphanumeric, underscore, hyphen or dot; so an alias is never a number)
*/
static int
mcCheckAliasName(const char* name)
{
  size_t nl, j;
  if (name == NULL)
    return 0;
  nl = strlen(name);
  if (nl < 1 || nl >= CIPHER_NAME_MAXLEN || !sqlite3Isalpha(name[0]))
    return 0;
  for (j = 1; j < nl; ++j)
  {
    char c = name[j];
    if (!(c == '_' || c == '-' || c == '.' || sqlite3Isalnum(c)))
      return 0;
  }
  return 1;
}

#define CIPHER_PARAM_FLAGS_ALL        0x7f
#define CIPHER_PARAM_ALIAS_COUNT_MAX  256

/*
** Plausibility check of a table of parameters (terminated by a sentinel entry)
** Returns NULL if the table is valid, otherwise a description of the first problem found;
** *pIndex is set to the index of the offending parameter.
** isCommon: the table is the table of the common parameters (no check for shadowed names).
*/
static const char*
mcCheckParamTable(const CipherParams* params, int isCommon, int* pIndex)
{
  int np, k;
  for (np = 0; np < CIPHER_PARAMS_COUNT_MAX && params[np].m_name != NULL && params[np].m_name[0] != 0; ++np)
  {
    const CipherParams* p = &params[np];
    int nAlias = 0;
    *pIndex = np;

    /* Unique parameter names; no name of a common parameter (it would never be reached by a PRAGMA) */
    for (k = 0; k < np; ++k)
    {
      if (sqlite3_stricmp(p->m_name, params[k].m_name) == 0)
        return "duplicate parameter name";
    }
    if (!isCommon)
    {
      const CipherParams* common = globalCodecParameterTable[0].m_params;
      for (; common != NULL && common->m_name[0] != 0; ++common)
      {
        if (sqlite3_stricmp(p->m_name, common->m_name) == 0)
          return "parameter name is already used by a common parameter";
      }
    }

    /* Flags */
    if ((p->m_flags & ~((unsigned int) CIPHER_PARAM_FLAGS_ALL)) != 0)
      return "unknown flags";

    /* Additional behaviour: name conversions come in pairs */
    if (p->m_ops != NULL && ((p->m_ops->m_nameToValue == NULL) != (p->m_ops->m_valueToName == NULL)))
      return "m_nameToValue and m_valueToName must be given both or none";

    /* Aliases */
    if (p->m_aliases != NULL)
    {
      const CipherParamAlias* a = p->m_aliases;
      for (; a->m_name != NULL; ++a, ++nAlias)
      {
        const CipherParamAlias* b;
        if (nAlias >= CIPHER_PARAM_ALIAS_COUNT_MAX)
          return "alias table is not terminated";
        if (!mcCheckAliasName(a->m_name))
          return "invalid alias name";
        if (a->m_value < p->m_minValue || a->m_value > p->m_maxValue)
          return "alias value out of the range of the parameter";
        for (b = p->m_aliases; b < a; ++b)
        {
          if (sqlite3_stricmp(a->m_name, b->m_name) == 0)
            return "duplicate alias name";
        }
      }
      /* If only names are accepted, every value needs a name */
      if ((p->m_flags & CIPHER_PARAM_FLAG_NAME_ONLY) != 0 && p->m_maxValue - p->m_minValue < CIPHER_PARAM_ALIAS_COUNT_MAX)
      {
        int v;
        for (v = p->m_minValue; v <= p->m_maxValue; ++v)
        {
          const CipherParamAlias* c = p->m_aliases;
          while (c->m_name != NULL && c->m_value != v)
            ++c;
          if (c->m_name == NULL)
            return "NAME_ONLY parameter has a value without alias";
        }
      }
    }

    /* Flags that need names */
    if ((p->m_flags & CIPHER_PARAM_FLAG_NAME_ONLY) != 0 &&
        p->m_aliases == NULL && (p->m_ops == NULL || p->m_ops->m_nameToValue == NULL))
      return "flag NAME_ONLY requires aliases";
    if ((p->m_flags & (CIPHER_PARAM_FLAG_NAMED_PRAGMA | CIPHER_PARAM_FLAG_NAMED_SQL)) != 0 &&
        p->m_aliases == NULL && (p->m_ops == NULL || p->m_ops->m_valueToName == NULL))
      return "flags NAMED_PRAGMA/NAMED_SQL require aliases";
  }
  return NULL;
}

static int
sqlite3mcRegisterCipher(const CipherDescriptor* desc, const CipherParams* params, int makeDefault)
{
  int np;
  CipherParams* cipherParams;
  char* cipherName;

  /* Sanity checks */

  /* Cipher description AND parameter are required */
  if (!desc || !params)
    return SQLITE_ERROR;

  /* Check whether the global cipher table has room for another cipher */
  if (globalCipherCount >= CODEC_COUNT_MAX)
    return SQLITE_ERROR;

  /* ALL methods of the cipher descriptor need to be defined */
  if (!desc->m_name ||
      !desc->m_allocateCipher ||
      !desc->m_freeCipher ||
      !desc->m_cloneCipher ||
      !desc->m_getLegacy ||
      !desc->m_getPageSize ||
      !desc->m_getReserved ||
      !desc->m_getSalt ||
      !desc->m_generateKey ||
      !desc->m_encryptPage ||
      !desc->m_decryptPage)
    return SQLITE_ERROR;

  /* Check for valid cipher name */
  if (mcCheckValidName(desc->m_name) != SQLITE_OK)
    return SQLITE_ERROR;

  /* Check cipher parameters */
  for (np = 0; np < CIPHER_PARAMS_COUNT_MAX; ++np)
  {
    CipherParams entry = params[np];
    /* Check for sentinel parameter */
    if (entry.m_name == 0 || entry.m_name[0] == 0)
      break;
    /* Check for valid parameter name */
    if (mcCheckValidName(entry.m_name) != SQLITE_OK)
      return SQLITE_ERROR;
    /* Check for valid parameter specification */
    if (!(entry.m_minValue >= 0 && entry.m_maxValue >= 0 && entry.m_minValue <= entry.m_maxValue &&
          entry.m_value >= entry.m_minValue && entry.m_value <= entry.m_maxValue &&
          entry.m_default >= entry.m_minValue && entry.m_default <= entry.m_maxValue))
      return SQLITE_ERROR;
  }

  /* Check for parameter count in valid range and valid sentinel parameter */
  if (np >= CIPHER_PARAMS_COUNT_MAX || params[np].m_name == 0)
    return SQLITE_ERROR;

  /* Check flags, aliases and additional behaviour of the parameters */
  {
    int errIndex = 0;
    const char* errReason = mcCheckParamTable(params, 0, &errIndex);
    if (errReason != NULL)
    {
      sqlite3_log(SQLITE_ERROR, "sqlite3mc_register_cipher: cipher '%s', parameter '%s': %s",
                  desc->m_name, params[errIndex].m_name, errReason);
      return SQLITE_ERROR;
    }
  }

  /* Sanity checks were successful, now register cipher */

  cipherParams = (CipherParams*) sqlite3_malloc((np+1) * sizeof(CipherParams));
  if (!cipherParams)
    return SQLITE_NOMEM;

  /* Copy parameters */
  {
    int n;
    for (n = 0; n < np; ++n)
    {
      char* paramName = (char*)sqlite3_malloc((int)strlen(params[n].m_name) + 1);
      if (paramName == NULL)
      {
        /* Memory allocation for parameter names failed, clean up */
        int k;
        for (k = n - 1; k >= 0; --k)
        {
          sqlite3_free((char*)cipherParams[k].m_name);
        }
        sqlite3_free(cipherParams);
        return SQLITE_NOMEM;
      }
      strcpy(paramName, params[n].m_name);
      cipherParams[n] = params[n];
      cipherParams[n].m_name = paramName;
    }
    /* Add sentinel */
    cipherParams[n] = params[n];
    cipherParams[n].m_name = globalSentinelName;
  }

  ++globalCipherCount;
  cipherName = globalCipherNameTable[globalCipherCount].m_name;
  strcpy(cipherName, desc->m_name);

  globalCodecDescriptorTable[globalCipherCount - 1] = *desc;
  globalCodecDescriptorTable[globalCipherCount - 1].m_name = cipherName;

  globalCodecParameterTable[globalCipherCount].m_name = cipherName;
  globalCodecParameterTable[globalCipherCount].m_id = globalCipherCount;
  globalCodecParameterTable[globalCipherCount].m_params = cipherParams;

  /* Make cipher default, if requested */
  if (makeDefault)
  {
    CipherParams* param = globalCodecParameterTable[0].m_params;
    for (; param->m_name[0] != 0; ++param)
    {
      if (sqlite3_stricmp("cipher", param->m_name) == 0) break;
    }
    if (param->m_name[0] != 0)
    {
      param->m_value = param->m_default = globalCipherCount;
    }
  }
  return SQLITE_OK;
}

SQLITE_API int
sqlite3mc_register_cipher(const CipherDescriptor* desc, const CipherParams* params, int makeDefault)
{
  int rc;
#ifndef SQLITE_OMIT_AUTOINIT
  rc = sqlite3_initialize();
  if (rc) return rc;
#endif
  sqlite3_mutex_enter(sqlite3_mutex_alloc(SQLITE_MUTEX_STATIC_MAIN));
  rc = sqlite3mcRegisterCipher(desc, params, makeDefault);
  sqlite3_mutex_leave(sqlite3_mutex_alloc(SQLITE_MUTEX_STATIC_MAIN));
  return rc;
}

SQLITE_PRIVATE int
sqlite3mcInitCipherTables()
{
  size_t n;

  /* Initialize global configuration table name */
  sqlite3_randomness(CIPHER_NAME_MAXLEN, globalConfigName);
  for (n = 0; n < CIPHER_NAME_MAXLEN-1; ++n)
  {
    if (globalConfigName[n] == 0)
      globalConfigName[n] = '@';
  }
  globalConfigName[CIPHER_NAME_MAXLEN-1] = 0;

  /* Initialize cipher name table */
  strcpy(globalCipherNameTable[0].m_name, "global");
  for (n = 1; n < CODEC_COUNT_MAX + 2; ++n)
  {
    strcpy(globalCipherNameTable[n].m_name, "");
  }

  /* Initialize cipher descriptor table */
  for (n = 0; n < CODEC_COUNT_MAX + 1; ++n)
  {
    globalCodecDescriptorTable[n] = mcSentinelDescriptor;
  }

  /* Initialize cipher parameter table */
  globalCodecParameterTable[0] = globalCommonParams;
  for (n = 1; n < CODEC_COUNT_MAX + 2; ++n)
  {
    globalCodecParameterTable[n] = globalSentinelParams;
  }

#ifdef SQLITE_DEBUG
  {
    int errIndex = 0;
    const char* errReason = mcCheckParamTable(globalCommonParams.m_params, 1, &errIndex);
    assert(errReason == NULL);
    (void) errReason;
  }
#endif

  return SQLITE_OK;
}

SQLITE_PRIVATE void
sqlite3mcTermCipherTables()
{
  size_t n;
  for (n = CODEC_COUNT_MAX+1; n > 0; --n)
  {
    if (globalCodecParameterTable[n].m_name[0] != 0)
    {
      int k;
      CipherParams* params = globalCodecParameterTable[n].m_params;
      for (k = 0; params[k].m_name[0] != 0; ++k)
      {
        sqlite3_free((char*) params[k].m_name);
      }
      sqlite3_free(globalCodecParameterTable[n].m_params);
      globalCodecParameterTable[n].m_params = NULL;
      globalCodecParameterTable[n].m_name[0] = 0;
    }
  }
  globalCipherCount = 0;
}

/*
** sqlite3mc_initialize is SQLITE_PRIVATE (normally static) and is called
** exclusively from the patched sqlite3_initialize, under the init mutex
** and before isInit is set. The accessors for the global cipher tables
** first call sqlite3_initialize and therefore cannot run in parallel with
** initialization; subsequent changes (sqlite3mc_register_cipher) are
** serialized under SQLITE_MUTEX_STATIC_MAIN.
**
** sqlite3mc_shutdown is called from the patched sqlite3_shutdown before all
** other components are cleaned up; it does not acquire any mutexes and
** performs a complete cleanup (including ciphers registered at runtime);
* it is subject to the sqlite3_shutdown contract that no other thread is
** using SQLite. Calling sqlite3_initialize again performs a complete
** reinitialization. An atexit handler is intentionally not registered.
*/

SQLITE_PRIVATE int
sqlite3mc_initialize(const char* arg)
{
  int rc = sqlite3mcInitCipherTables();
#if HAVE_CIPHER_AES_128_CBC
  if (rc == SQLITE_OK)
  {
    rc = sqlite3mcRegisterCipher(&mcAES128Descriptor, mcAES128Params, (CODEC_TYPE_AES128 == CODEC_TYPE));
  }
#endif
#if HAVE_CIPHER_AES_256_CBC
  if (rc == SQLITE_OK)
  {
    rc = sqlite3mcRegisterCipher(&mcAES256Descriptor, mcAES256Params, (CODEC_TYPE_AES256 == CODEC_TYPE));
  }
#endif
#if HAVE_CIPHER_CHACHA20
  if (rc == SQLITE_OK)
  {
    rc = sqlite3mcRegisterCipher(&mcChaCha20Descriptor, mcChaCha20Params, (CODEC_TYPE_CHACHA20 == CODEC_TYPE));
  }
#endif
#if HAVE_CIPHER_SQLCIPHER
  if (rc == SQLITE_OK)
  {
    rc = sqlite3mcRegisterCipher(&mcSQLCipherDescriptor, mcSQLCipherParams, (CODEC_TYPE_SQLCIPHER == CODEC_TYPE));
  }
#endif
#if HAVE_CIPHER_RC4
  if (rc == SQLITE_OK)
  {
    rc = sqlite3mcRegisterCipher(&mcRC4Descriptor, mcRC4Params, (CODEC_TYPE_RC4 == CODEC_TYPE));
  }
#endif
#if HAVE_CIPHER_ASCON128
  if (rc == SQLITE_OK)
  {
    rc = sqlite3mcRegisterCipher(&mcAscon128Descriptor, mcAscon128Params, (CODEC_TYPE_ASCON128 == CODEC_TYPE));
  }
#endif
#if HAVE_CIPHER_AEGIS
  if (rc == SQLITE_OK)
  {
    aegis_init();
    rc = sqlite3mcRegisterCipher(&mcAegisDescriptor, mcAegisParams, (CODEC_TYPE_AEGIS == CODEC_TYPE));
  }
#endif
#if HAVE_CIPHER_AES256GCM
  if (rc == SQLITE_OK)
  {
    rc = sqlite3mcRegisterCipher(&mcAes256GcmDescriptor, mcAes256GcmParams, (CODEC_TYPE_AES256GCM == CODEC_TYPE));
  }
#endif

  if (rc != SQLITE_OK)
  {
    /* Initialization failed, clean up cipher tables */
    sqlite3mcTermCipherTables();
  }

  /*
  ** Initialize and register MultiCipher VFS as default VFS
  ** if it isn't already registered
  */
  if (rc == SQLITE_OK)
  {
    /* Check whether a default VFS is configured */
    if (sqlite3_vfs_find(NULL))
    {
      /* Add encryption VFS shim to default VFS */
      rc = sqlite3mc_vfs_create(NULL, 1);
      if (rc != SQLITE_OK)
      {
        /* Registering MultiCipher VFS failed, clean up */
        sqlite3mc_shutdown();
      }
    }
  }
  return rc;
}

SQLITE_PRIVATE int
sqlite3mc_builtin_extensions(sqlite3* db)
{
  char* errmsg = NULL;
  int rc = SQLITE_OK;

  /*
  ** Register Multi Cipher extension
  */
  if (rc == SQLITE_OK)
  {
    rc = mcRegisterCodecExtensions(db, &errmsg, NULL);
  }
#ifdef SQLITE_ENABLE_EXTFUNC
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_extfunc_init(db, &errmsg, NULL);
  }
#endif
#ifdef SQLITE_ENABLE_CSV
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_csv_init(db, &errmsg, NULL);
  }
#endif
#ifdef SQLITE_ENABLE_VSV
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_vsv_init(db, &errmsg, NULL);
  }
#endif
#ifdef SQLITE_ENABLE_SHA3
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_shathree_init(db, &errmsg, NULL);
  }
#endif
#ifdef SQLITE_ENABLE_FILEIO
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_fileio_init(db, &errmsg, NULL);
  }
#endif
#ifdef SQLITE_ENABLE_SERIES
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_series_init(db, &errmsg, NULL);
  }
#endif
#ifdef SQLITE_ENABLE_UUID
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_uuid_init(db, &errmsg, NULL);
  }
#endif
#ifdef SQLITE_ENABLE_REGEXP
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_regexp_init(db, &errmsg, NULL);
  }
#endif
#ifdef SQLITE_ENABLE_COMPRESS
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_compress_init(db, &errmsg, NULL);
  }
#endif
#ifdef SQLITE_ENABLE_SQLAR
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_sqlar_init(db, &errmsg, NULL);
  }
#endif
#ifdef SQLITE_ENABLE_ZIPFILE
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_zipfile_init(db, &errmsg, NULL);
  }
#endif
#ifdef SQLITE3MC_ENABLE_VLE
  if (rc == SQLITE_OK)
  {
    rc = sqlite3_vle_init(db, &errmsg, NULL);
  }
#endif
  return rc;
}

SQLITE_PRIVATE void
sqlite3mc_shutdown(void)
{
  sqlite3mc_vfs_shutdown();
  sqlite3mcTermCipherTables();
}

/*
** TCL/TK Extension and/or Shell
*/
#ifdef SQLITE_ENABLE_TCL
#include "tclsqlite.c"
#endif

#ifdef SQLITE3MC_USE_DISPATCH_TABLE

/*
** Dispatch table
*/

static const sqlite3mc_core_routines sqlite3mcCoreApis =
{
  sqlite3_initialize,
  sqlite3_shutdown,
  sqlite3_config,
  sqlite3_enable_load_extension,
#ifndef SQLITE_OMIT_DEPRECATED
  sqlite3_memory_alarm,
#else
  0,
#endif
#ifndef NDEBUG
  sqlite3_mutex_held,
  sqlite3_mutex_notheld,
#else
  0,
  0,
#endif
  sqlite3_os_init,
  sqlite3_os_end,

#ifdef SQLITE_ENABLE_PREUPDATE_HOOK
  sqlite3_preupdate_blobwrite,
  sqlite3_preupdate_count,
  sqlite3_preupdate_depth,
  sqlite3_preupdate_hook,
  sqlite3_preupdate_old,
  sqlite3_preupdate_new,
#else
  0,
  0,
  0,
  0,
  0,
  0,
#endif
#ifdef SQLITE_ENABLE_SNAPSHOT
  sqlite3_snapshot_cmp,
  sqlite3_snapshot_free,
  sqlite3_snapshot_get,
  sqlite3_snapshot_open,
  sqlite3_snapshot_recover,
#else
  0,
  0,
  0,
  0,
  0,
#endif
#ifdef SQLITE_ENABLE_STMT_SCANSTATUS
  sqlite3_stmt_scanstatus,
  sqlite3_stmt_scanstatus_v2,
  sqlite3_stmt_scanstatus_reset,
#else
  0,
  0,
  0,
#endif
#if SQLITE_OS_WIN == 1
  sqlite3_win32_set_directory,
  sqlite3_win32_set_directory8,
  sqlite3_win32_set_directory16,
#else
  0,
  0,
  0,
#endif
};

static const sqlite3mc_api_routines sqlite3mcApis =
{
  sqlite3_activate_see,
  sqlite3_key,
  sqlite3_key_v2,
  sqlite3_rekey,
  sqlite3_rekey_v2,

  sqlite3mc_version,
  sqlite3mc_cipher_count,
  sqlite3mc_cipher_index,
  sqlite3mc_cipher_name,
  sqlite3mc_cipher_name_copy,
  sqlite3mc_config,
  sqlite3mc_config_cipher,
  sqlite3mc_codec_data,

  sqlite3mc_vfs_create,
  sqlite3mc_vfs_destroy,
  sqlite3mc_vfs_shutdown,
};

/*
** Global pointers to the dispatch tables
*/

const sqlite3_api_routines*    SQLITE3MC_API_TABLE_EXT  = &sqlite3Apis;
const sqlite3mc_core_routines* SQLITE3MC_API_TABLE_CORE = &sqlite3mcCoreApis;
const sqlite3mc_api_routines*  SQLITE3MC_API_TABLE_MC   = &sqlite3mcApis;

#endif
