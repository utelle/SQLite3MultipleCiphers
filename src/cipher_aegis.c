/*
** Name:        cipher_aegis.c
** Purpose:     Implementation of cipher AEGIS
** Author:      Ulrich Telle
** Created:     2024-12-10
** Copyright:   (c) 2024-2026 Ulrich Telle
** License:     MIT
*/

#include "cipher_common.h"

/* --- Aegis --- */
#if HAVE_CIPHER_AEGIS

#define CIPHER_NAME_AEGIS "aegis"

/*
** Configuration parameters for "aegis"
**
** - tcost     : number of iterations for key derivation with Argon2
** - mcost     : amount of memory in kB for key derivation with Argon2
** - pcost     : parallelism, number of threads for key derivation with Argon2
** - algorithm : AEGIS variant to be used for page encryption
** - revision : format revision (0 or 1, default 0), see below
**
** Parameter revision (format revision, default 0):
**   0 - original format: the additional data (AD) of every page is empty. On page 1
**       the unencrypted header bytes (bytes 16..23 of the database header, or all
**       bytes up to plaintext_header_size) are not authenticated.
**   1 - as revision 0, but page 1 is sealed with AD = the unencrypted header bytes
**       behind the key salt, that is the file bytes 16 .. offset-1 as stored (as for
**       cipher aes256gcm). So e.g. the file format numbers (bytes 18/19, WAL mode)
**       or, with a plaintext header, user_version can not be modified unnoticed.
**       All other pages are unchanged (empty AD; the page number is part of the
**       one-time key).
**   The revision is not recorded in the database file: it must be configured
**   whenever a database written with revision 1 is opened (as for SQLCipher's
**   "legacy"); with the wrong setting page 1 fails to authenticate ("file is not
**   a database"). A database is converted by rekeying it with the new setting,
**   e.g. PRAGMA key='...'; PRAGMA revision=1; PRAGMA rekey='...';
*/

#define AEGIS_ALGORITHM_128L  1
#define AEGIS_ALGORITHM_128X2 2
#define AEGIS_ALGORITHM_128X4 3
#define AEGIS_ALGORITHM_256   4
#define AEGIS_ALGORITHM_256X2 5
#define AEGIS_ALGORITHM_256X4 6

#define AEGIS_ALGORITHM_MIN      AEGIS_ALGORITHM_128L
#define AEGIS_ALGORITHM_MAX      AEGIS_ALGORITHM_256X4
#define AEGIS_ALGORITHM_DEFAULT  AEGIS_ALGORITHM_256

#define AEGIS_TCOST_DEFAULT  2
#define AEGIS_MCOST_DEFAULT  (19*1024)
#define AEGIS_PCOST_DEFAULT  1

/* Names of the algorithms (aliases for the values of parameter "algorithm") */
static const CipherParamAlias mcAegisAlgorithmAliases[] =
{
  { "aegis-128l",   AEGIS_ALGORITHM_128L  },
  { "aegis-128x2",  AEGIS_ALGORITHM_128X2 },
  { "aegis-128x4",  AEGIS_ALGORITHM_128X4 },
  { "aegis-256",    AEGIS_ALGORITHM_256   },
  { "aegis-256x2",  AEGIS_ALGORITHM_256X2 },
  { "aegis-256x4",  AEGIS_ALGORITHM_256X4 },
  CIPHER_PARAM_ALIAS_SENTINEL
};

typedef int (*AegisEncryptDetached_t)(uint8_t* c, uint8_t* mac, size_t maclen, 
                                      const uint8_t* m, size_t mlen,
                                      const uint8_t* ad, size_t adlen,
                                      const uint8_t* npub, const uint8_t* k);

typedef int (*AegisDecryptDetached_t)(uint8_t* m, const uint8_t* c, size_t clen,
                                      const uint8_t* mac, size_t maclen,
                                      const uint8_t* ad, size_t adlen,
                                      const uint8_t* npub, const uint8_t* k);

typedef void (*AegisEncryptUnauthenticated_t)(uint8_t* c, const uint8_t* m, size_t mlen,
                                              const uint8_t* npub, const uint8_t* k);

typedef void (*AegisDecryptUnauthenticated_t)(uint8_t* m, const uint8_t* c, size_t clen,
                                              const uint8_t* npub, const uint8_t* k);

typedef void (*AegisStream_t)(uint8_t* out, size_t len, const uint8_t* npub, const uint8_t* k);

typedef struct _AegisCryptFunctions
{
  AegisEncryptDetached_t encrypt;
  AegisDecryptDetached_t decrypt;
  AegisEncryptUnauthenticated_t encryptNoTag;
  AegisEncryptUnauthenticated_t decryptNoTag;
  AegisStream_t stream;
} AegisCryptFunctions;

SQLITE_PRIVATE const AegisCryptFunctions mcAegisCryptFunctions[] =
{
  { NULL,                        NULL }, /* Dummy entry */
  { aegis128l_encrypt_detached,         aegis128l_decrypt_detached,
    aegis128l_encrypt_unauthenticated,  aegis128l_decrypt_unauthenticated,
    aegis128l_stream },
  { aegis128x2_encrypt_detached,        aegis128x2_decrypt_detached,
    aegis128x2_encrypt_unauthenticated, aegis128x2_decrypt_unauthenticated,
    aegis128x2_stream },
  { aegis128x4_encrypt_detached,        aegis128x4_decrypt_detached,
    aegis128x4_encrypt_unauthenticated, aegis128x4_decrypt_unauthenticated,
    aegis128x4_stream },
  { aegis256_encrypt_detached,          aegis256_decrypt_detached,
    aegis256_encrypt_unauthenticated,   aegis256_decrypt_unauthenticated,
    aegis256_stream },
  { aegis256x2_encrypt_detached,        aegis256x2_decrypt_detached,
    aegis256x2_encrypt_unauthenticated, aegis256x2_decrypt_unauthenticated,
    aegis256x2_stream },
  { aegis256x4_encrypt_detached,        aegis256x4_decrypt_detached,
    aegis256x4_encrypt_unauthenticated, aegis256x4_decrypt_unauthenticated,
    aegis256x4_stream }
};

SQLITE_PRIVATE CipherParams mcAegisParams[] =
{
  { "tcost",                 AEGIS_TCOST_DEFAULT,     AEGIS_TCOST_DEFAULT,     ARGON2_MIN_TIME,     0x7fffffff },
  { "mcost",                 AEGIS_MCOST_DEFAULT,     AEGIS_MCOST_DEFAULT,     ARGON2_MIN_MEMORY,   0x7fffffff },
  { "pcost",                 AEGIS_PCOST_DEFAULT,     AEGIS_PCOST_DEFAULT,     ARGON2_MIN_LANES,    ARGON2_MAX_LANES},
  { "algorithm",             AEGIS_ALGORITHM_DEFAULT, AEGIS_ALGORITHM_DEFAULT, AEGIS_ALGORITHM_MIN, AEGIS_ALGORITHM_MAX, CIPHER_PARAM_FLAG_NAMED_PRAGMA, mcAegisAlgorithmAliases, NULL },
  { "plaintext_header_size", 0,                       0,                       0, 100 /* restrict to db header size */ },
  { "revision",              0,                       0,                       0, 1 },
  CIPHER_PARAMS_SENTINEL
};

#define KEYLENGTH_AEGIS_128       16
#define KEYLENGTH_AEGIS_256       32
#define KEYLENGTH_AEGIS_MAX       32

#define PAGE_NONCE_LEN_AEGIS_128  16
#define PAGE_NONCE_LEN_AEGIS_256  32
#define PAGE_NONCE_LEN_AEGIS_MAX  32

#if AEGIS_ALGORITHM_DEFAULT < AEGIS_ALGORITHM_256
#define KEYLENGTH_AEGIS_DEFAULT      KEYLENGTH_AEGIS_128
#define PAGE_NONCE_LEN_AEGIS_DEFAULT PAGE_NONCE_LEN_AEGIS_128
#else
#define KEYLENGTH_AEGIS_DEFAULT      KEYLENGTH_AEGIS_256
#define PAGE_NONCE_LEN_AEGIS_DEFAULT PAGE_NONCE_LEN_AEGIS_256
#endif

#define SALTLENGTH_AEGIS          16

#define PAGE_TAG_LEN_AEGIS        32
#define PAGE_RESERVED_AEGIS   (PAGE_NONCE_LEN_AEGIS + PAGE_TAG_LEN_AEGIS)

#define OTK_LEN_MAX_AEGIS (PAGE_TAG_LEN_AEGIS + PAGE_NONCE_LEN_AEGIS_MAX + 4)

typedef struct _aegisCipher
{
  int     m_argon2Tcost;
  int     m_argon2Mcost;
  int     m_argon2Pcost;
  int     m_aegisAlgorithm;
  int     m_plaintextHeaderSize;
  int     m_revision;
  int     m_keyLength;
  int     m_nonceLength;
  uint8_t m_key[KEYLENGTH_AEGIS_MAX];
  uint8_t m_salt[SALTLENGTH_AEGIS];
} AegisCipher;

static void*
AllocateAegisCipher(sqlite3* db)
{
  AegisCipher* aegisCipher = (AegisCipher*) sqlite3_malloc(sizeof(AegisCipher));
  if (aegisCipher != NULL)
  {
    memset(aegisCipher, 0, sizeof(AegisCipher));
    aegisCipher->m_keyLength = 0;
    memset(aegisCipher->m_key, 0, KEYLENGTH_AEGIS_MAX);
    memset(aegisCipher->m_salt, 0, SALTLENGTH_AEGIS);
  }
  if (aegisCipher != NULL)
  {
    CipherParams* cipherParams = sqlite3mcGetCipherParams(db, CIPHER_NAME_AEGIS);
    aegisCipher->m_argon2Tcost = sqlite3mcGetCipherParameter(cipherParams, "tcost");
    aegisCipher->m_argon2Mcost = sqlite3mcGetCipherParameter(cipherParams, "mcost");
    aegisCipher->m_argon2Pcost = sqlite3mcGetCipherParameter(cipherParams, "pcost");
    aegisCipher->m_aegisAlgorithm = sqlite3mcGetCipherParameter(cipherParams, "algorithm");
    if (aegisCipher->m_aegisAlgorithm < AEGIS_ALGORITHM_256)
    {
      aegisCipher->m_keyLength = KEYLENGTH_AEGIS_128;
      aegisCipher->m_nonceLength = PAGE_NONCE_LEN_AEGIS_128;
    }
    else
    {
      aegisCipher->m_keyLength = KEYLENGTH_AEGIS_256;
      aegisCipher->m_nonceLength = PAGE_NONCE_LEN_AEGIS_256;
    }
    aegisCipher->m_plaintextHeaderSize = sqlite3mcGetCipherParameter(cipherParams, "plaintext_header_size");
    aegisCipher->m_revision = sqlite3mcGetCipherParameter(cipherParams, "revision");
  }
  return aegisCipher;
}

static void
FreeAegisCipher(void* cipher)
{
  AegisCipher* aegisCipher = (AegisCipher*) cipher;
  sqlite3mcSecureZeroMemory(aegisCipher, sizeof(AegisCipher));
  sqlite3_free(aegisCipher);
}

static void
CloneAegisCipher(void* cipherTo, void* cipherFrom)
{
  AegisCipher* aegisCipherTo = (AegisCipher*) cipherTo;
  AegisCipher* aegisCipherFrom = (AegisCipher*) cipherFrom;

  aegisCipherTo->m_argon2Tcost = aegisCipherFrom->m_argon2Tcost;
  aegisCipherTo->m_argon2Mcost = aegisCipherFrom->m_argon2Mcost;
  aegisCipherTo->m_argon2Pcost = aegisCipherFrom->m_argon2Pcost;

  aegisCipherTo->m_aegisAlgorithm = aegisCipherFrom->m_aegisAlgorithm;
  aegisCipherTo->m_plaintextHeaderSize = aegisCipherFrom->m_plaintextHeaderSize;
  aegisCipherTo->m_revision = aegisCipherFrom->m_revision;
  aegisCipherTo->m_keyLength = aegisCipherFrom->m_keyLength;
  aegisCipherTo->m_nonceLength = aegisCipherFrom->m_nonceLength;

  memcpy(aegisCipherTo->m_key, aegisCipherFrom->m_key, aegisCipherFrom->m_keyLength);
  memcpy(aegisCipherTo->m_salt, aegisCipherFrom->m_salt, SALTLENGTH_AEGIS);
}

static int
GetLegacyAegisCipher(void* cipher)
{
  AegisCipher* aegisCipher = (AegisCipher*) cipher;
  return 0;
}

static int
GetPageSizeAegisCipher(void* cipher)
{
  AegisCipher* aegisCipher = (AegisCipher*) cipher;
  int pageSize = 0;
  return pageSize;
}

static int
GetReservedAegisCipher(void* cipher)
{
  AegisCipher* aegisCipher = (AegisCipher*) cipher;
  return (aegisCipher->m_nonceLength + PAGE_TAG_LEN_AEGIS);
}

static unsigned char*
GetSaltAegisCipher(void* cipher)
{
  AegisCipher* aegisCipher = (AegisCipher*) cipher;
  return aegisCipher->m_salt;
}

static int
GenerateKeyAegisCipher(void* cipher, char* userPassword, int passwordLength, int rekey, unsigned char* cipherSalt)
{
  AegisCipher* aegisCipher = (AegisCipher*) cipher;
  int rc = ARGON2_OK;

  int keyOnly = 0;
  if (cipherSalt == NULL)
  {
    chacha20_rng(aegisCipher->m_salt, SALTLENGTH_AEGIS);
  }
  else
  {
    memcpy(aegisCipher->m_salt, cipherSalt, SALTLENGTH_AEGIS);
  }

  /* Bypass key derivation, if raw key (and optionally salt) are given */
  int bypass = sqlite3mcExtractRawKey(userPassword, passwordLength,
                                      keyOnly, aegisCipher->m_keyLength, SALTLENGTH_AEGIS,
                                      aegisCipher->m_key, aegisCipher->m_salt, &rc);
  if (rc != SQLITE_OK)
    return rc;

  if (!bypass)
  {
    rc = argon2id_hash_raw((uint32_t) aegisCipher->m_argon2Tcost,
                           (uint32_t) aegisCipher->m_argon2Mcost,
                           (uint32_t) aegisCipher->m_argon2Pcost,
                           userPassword, passwordLength,
                           aegisCipher->m_salt, SALTLENGTH_AEGIS,
                           aegisCipher->m_key, aegisCipher->m_keyLength);
  }
  else
  {
    rc = ARGON2_OK;
  }
  SQLITE3MC_DEBUG_LOG("generate: codec=%p\n", aegisCipher);
  SQLITE3MC_DEBUG_HEX("generate  key:", aegisCipher->m_key, aegisCipher->m_keyLength);
  SQLITE3MC_DEBUG_HEX("generate salt:", aegisCipher->m_salt, SALTLENGTH_AEGIS);
  return (rc == ARGON2_OK) ? SQLITE_OK : SQLITE_ERROR;
}

static int
AegisGenOtk(AegisCipher* aegisCipher, uint8_t* out, int outLength, uint8_t* nonce, int nonceLength, int page)
{
  mcAegisCryptFunctions[aegisCipher->m_aegisAlgorithm].stream(out, outLength, nonce, aegisCipher->m_key);
  STORE32_BE(out + (outLength - 4), page);
  return 0;
}

static int
EncryptPageAegisCipher(void* cipher, int page, unsigned char* data, int len, int reserved)
{
  AegisCipher* aegisCipher = (AegisCipher*) cipher;
  int rc = SQLITE_OK;
  int nReserved = GetReservedAegisCipher(cipher);
  int n = len - nReserved;
  uint64_t mlen = n;
  int usePlaintextHeader = 0;

  /* Generate one-time keys */
  uint8_t otk[OTK_LEN_MAX_AEGIS];
  int offset = 0;
  const uint8_t* ad = NULL;
  int adLen = 0;
  memset(otk, 0, OTK_LEN_MAX_AEGIS);

  /* Check whether a plaintext header should be used */
  if (page == 1)
  {
    int plaintextHeaderSize = aegisCipher->m_plaintextHeaderSize;
    if (plaintextHeaderSize > 0)
    {
      usePlaintextHeader = 1;
      offset = (plaintextHeaderSize > CIPHER_PAGE1_OFFSET) ? plaintextHeaderSize : CIPHER_PAGE1_OFFSET;
    }
    else
    {
      offset = CIPHER_PAGE1_OFFSET;
    }
  }

  /* Check whether number of required reserved bytes and actually reserved bytes match */
  if (nReserved != reserved)
  {
    return SQLITE_CORRUPT;
  }

  /*
  ** revision=1: on page 1 the AD is the unencrypted header bytes behind the key salt,
  ** data[SALTLENGTH_AEGIS .. offset), as they will be stored in the file
  */
  if (aegisCipher->m_revision && offset > SALTLENGTH_AEGIS)
  {
    ad = data + SALTLENGTH_AEGIS;
    adLen = offset - SALTLENGTH_AEGIS;
  }

  /* Encrypt and authenticate */

  /* Generate nonce */
  chacha20_rng(data + n + PAGE_TAG_LEN_AEGIS, aegisCipher->m_nonceLength);
  AegisGenOtk(aegisCipher, otk, aegisCipher->m_keyLength + aegisCipher->m_nonceLength,
              data + n + PAGE_TAG_LEN_AEGIS, aegisCipher->m_nonceLength, page);

  mcAegisCryptFunctions[aegisCipher->m_aegisAlgorithm].encrypt(
    data + offset, data + n, PAGE_TAG_LEN_AEGIS,
    data + offset, mlen - offset, 
    (adLen > 0) ? ad : NULL, (size_t) adLen, otk + aegisCipher->m_keyLength, otk);
    
  if (page == 1 && usePlaintextHeader == 0)
  {
    memcpy(data, aegisCipher->m_salt, SALTLENGTH_AEGIS);
  }

  /* Zero out otk array */
  sqlite3mcSecureZeroMemory(otk, OTK_LEN_MAX_AEGIS);

  return rc;
}

static int
DecryptPageAegisCipher(void* cipher, int page, unsigned char* data, int len, int reserved, int hmacCheck)
{
  AegisCipher* aegisCipher = (AegisCipher*) cipher;
  int rc = SQLITE_OK;
  int nReserved = GetReservedAegisCipher(cipher);
  int n = len - nReserved;
  uint64_t clen = n;
  int tagOk;
  int usePlaintextHeader = 0;

  /* Generate one-time keys */
  uint8_t otk[OTK_LEN_MAX_AEGIS];
  int offset = 0;
  memset(otk, 0, OTK_LEN_MAX_AEGIS);

  /* Check whether a plaintext header should be used */
  if (page == 1)
  {
    int plaintextHeaderSize = aegisCipher->m_plaintextHeaderSize;
    if (plaintextHeaderSize > 0)
    {
      usePlaintextHeader = 1;
      offset = (plaintextHeaderSize > CIPHER_PAGE1_OFFSET) ? plaintextHeaderSize : CIPHER_PAGE1_OFFSET;
    }
    else
    {
      offset = CIPHER_PAGE1_OFFSET;
    }
  }

  /* Check whether number of required reserved bytes and actually reserved bytes match */
  if (nReserved != reserved)
  {
    return (page == 1) ? SQLITE_NOTADB : SQLITE_CORRUPT;
  }

  /*
  ** Page 1: the reserved size in the database header (offset 20, not encrypted) must match
  ** the reserved size of this cipher scheme. SQLite takes the usable size of the pages from
  ** the header; a modified value would make SQLite interpret the (authenticated) pages
  ** with a wrong layout. Not checked in recovery mode (hmac_check=0).
  */
  if (page == 1 && hmacCheck != 0 && data[20] != (unsigned char) nReserved)
  {
    return SQLITE_NOTADB;
  }

  /* Decrypt and verify MAC */
  AegisGenOtk(aegisCipher, otk, aegisCipher->m_keyLength + aegisCipher->m_nonceLength,
              data + n + PAGE_TAG_LEN_AEGIS, aegisCipher->m_nonceLength, page);

  /* Determine MAC and decrypt */
  if (hmacCheck != 0)
  {
    /* Verify the MAC */
    tagOk = mcAegisCryptFunctions[aegisCipher->m_aegisAlgorithm].decrypt(
              data + offset,
              data + offset, clen - offset,
              data + n, PAGE_TAG_LEN_AEGIS,
              /* revision=1: page 1 AD = unencrypted header bytes behind the key salt */
              (aegisCipher->m_revision && offset > SALTLENGTH_AEGIS) ? data + SALTLENGTH_AEGIS : NULL,
              (aegisCipher->m_revision && offset > SALTLENGTH_AEGIS) ? (size_t) (offset - SALTLENGTH_AEGIS) : 0,
              otk + aegisCipher->m_keyLength, otk);
    if (tagOk != 0)
    {
      SQLITE3MC_DEBUG_LOG("decrypt: codec=%p page=%d\n", aegisCipher, page);
      SQLITE3MC_DEBUG_HEX("decrypt key:", aegisCipher->m_key, aegisCipher->m_keyLength);
      SQLITE3MC_DEBUG_HEX("decrypt otk:", otk, 64);
      SQLITE3MC_DEBUG_HEX("decrypt data+00:", data, 16);
      SQLITE3MC_DEBUG_HEX("decrypt data+24:", data + 24, 16);
      SQLITE3MC_DEBUG_HEX("decrypt data+n:", data + n, PAGE_TAG_LEN_AEGIS);
      /* Bad MAC */
      rc = (page == 1) ? SQLITE_NOTADB : SQLITE_CORRUPT;
    }
  }
  else
  {
    mcAegisCryptFunctions[aegisCipher->m_aegisAlgorithm].decryptNoTag(
      data + offset,
      data + offset, clen - offset,
      otk + aegisCipher->m_keyLength, otk);
  }

  if (page == 1 && usePlaintextHeader == 0 && rc == SQLITE_OK)
  {
    memcpy(data, SQLITE_FILE_HEADER, 16);
  }

  /* Zero out otk array */
  sqlite3mcSecureZeroMemory(otk, OTK_LEN_MAX_AEGIS);

  return rc;
}

SQLITE_PRIVATE const CipherDescriptor mcAegisDescriptor =
{
  CIPHER_NAME_AEGIS,
  AllocateAegisCipher,
  FreeAegisCipher,
  CloneAegisCipher,
  GetLegacyAegisCipher,
  GetPageSizeAegisCipher,
  GetReservedAegisCipher,
  GetSaltAegisCipher,
  GenerateKeyAegisCipher,
  EncryptPageAegisCipher,
  DecryptPageAegisCipher
};
#endif
