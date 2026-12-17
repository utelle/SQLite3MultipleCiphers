/*
** Name:        cipher_common.c
** Purpose:     Implementation of SQLite codecs
** Author:      Ulrich Telle
** Created:     2020-02-02
** Copyright:   (c) 2006-2026 Ulrich Telle
** License:     MIT
*/

#include "cipher_common.h"

static unsigned char padding[] =
"\x28\xBF\x4E\x5E\x4E\x75\x8A\x41\x64\x00\x4E\x56\xFF\xFA\x01\x08\x2E\x2E\x00\xB6\xD0\x68\x3E\x80\x2F\x0C\xA9\xFE\x64\x53\x69\x7A";

/* --- Codec Descriptor Table --- */

#define CIPHER_NAME_GLOBAL "global"

static CodecParameter globalSentinelParams = { "",                 CODEC_TYPE_UNKNOWN, NULL };

SQLITE_PRIVATE int
sqlite3mcGetCipherParameter(CipherParams* cipherParams, const char* paramName)
{
  int value = -1;
  for (; cipherParams->m_name[0] != 0; ++cipherParams)
  {
    if (sqlite3_stricmp(paramName, cipherParams->m_name) == 0) break;
  }
  if (cipherParams->m_name[0] != 0)
  {
    value = cipherParams->m_value;
    cipherParams->m_value = cipherParams->m_default;
  }
  return value;
}

typedef struct _CipherName
{
  char m_name[CIPHER_NAME_MAXLEN];
} CipherName;

static char globalConfigName[CIPHER_NAME_MAXLEN] = "";
static int globalCipherCount = 0;
static char* globalSentinelName = "";
static CipherName globalCipherNameTable[CODEC_COUNT_LIMIT + 2] = { 0 };
static CodecParameter globalCodecParameterTable[CODEC_COUNT_LIMIT + 2];

SQLITE_PRIVATE CodecParameter*
sqlite3mcCloneCodecParameterTable()
{
  /* Count number of codecs and cipher parameters */
  int nTables = 0;
  int nParams = 0;
  int j, k, n;
  CipherParams* cloneCipherParams;
  CodecParameter* cloneCodecParams;

  for (j = 0; globalCodecParameterTable[j].m_name[0] != 0; ++j)
  {
    CipherParams* params = globalCodecParameterTable[j].m_params;
    for (k = 0; params[k].m_name[0] != 0; ++k);
    nParams += k;
  }
  nTables = j;

  /* Allocate memory for cloned codec parameter tables (including sentinel for each table) */
  cloneCipherParams = (CipherParams*) sqlite3_malloc((nParams + nTables) * sizeof(CipherParams));
  cloneCodecParams = (CodecParameter*) sqlite3_malloc((nTables + 1) * sizeof(CodecParameter));

  /* Create copy of tables */
  if (cloneCodecParams != NULL && cloneCipherParams != NULL)
  {
    int offset = 0;
    for (j = 0; j < nTables; ++j)
    {
      CipherParams* params = globalCodecParameterTable[j].m_params;
      cloneCodecParams[j].m_name = globalCodecParameterTable[j].m_name;
      cloneCodecParams[j].m_id = globalCodecParameterTable[j].m_id;
      cloneCodecParams[j].m_params = &cloneCipherParams[offset];
      for (n = 0; params[n].m_name[0] != 0; ++n);
      /* Copy all parameters of the current table (including sentinel) */
      for (k = 0; k <= n; ++k)
      {
        cloneCipherParams[offset + k].m_name     = params[k].m_name;
        cloneCipherParams[offset + k].m_value    = params[k].m_value;
        cloneCipherParams[offset + k].m_default  = params[k].m_default;
        cloneCipherParams[offset + k].m_minValue = params[k].m_minValue;
        cloneCipherParams[offset + k].m_maxValue = params[k].m_maxValue;
        /* Flags, aliases and operations are immutable and therefore shared */
        cloneCipherParams[offset + k].m_flags    = params[k].m_flags;
        cloneCipherParams[offset + k].m_aliases  = params[k].m_aliases;
        cloneCipherParams[offset + k].m_ops      = params[k].m_ops;
      }
      offset += (n + 1);
    }
    cloneCodecParams[nTables].m_name = globalCodecParameterTable[nTables].m_name;
    cloneCodecParams[nTables].m_id = globalCodecParameterTable[nTables].m_id;
    cloneCodecParams[nTables].m_params = NULL;
  }
  else
  {
    sqlite3_free(cloneCodecParams);
    sqlite3_free(cloneCipherParams);
    cloneCodecParams = NULL;
  }
  return cloneCodecParams;
}

SQLITE_PRIVATE void
sqlite3mcFreeCodecParameterTable(void* ptr)
{
  if (ptr != NULL)
  {
    CodecParameter* codecParams = (CodecParameter*)ptr;
    sqlite3_free(codecParams[0].m_params);
    sqlite3_free(codecParams);
  }
}

SQLITE_PRIVATE void
sqlite3mcFreeCodecConfig(void* ptr)
{
  CodecConfig* codecConfig = (CodecConfig*)ptr;
  if (codecConfig != NULL)
  {
    /*
    ** SQLite destroys the client data of a connection in sqlite3_close(),
    ** before the b-trees are closed, and a connection closed with
    ** sqlite3_close_v2() lives on as long as it has unfinalized statements.
    ** db->mcConfig must not keep pointing to the freed configuration.
    */
    if (codecConfig->m_db != NULL && codecConfig->m_db->mcConfig == (void*) codecConfig)
    {
      codecConfig->m_db->mcConfig = NULL;
    }
    sqlite3mcFreeCodecParameterTable(codecConfig->m_globalConfigTable);
    sqlite3_free(codecConfig);
  }
}

static const CipherDescriptor mcSentinelDescriptor =
{
  "", NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

static const CipherDescriptor mcDummyDescriptor =
{
  "@dummy@", NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

static CipherDescriptor globalCodecDescriptorTable[CODEC_COUNT_MAX + 1];

/*
** Operations of the common parameter "cipher"
**
** The cipher index depends on the set of ciphers compiled into the library
** and on the registration order. Therefore the cipher name is the only stable
** way to select a cipher.
** These functions deliberately do not take any mutex: they are called while the
** database connection mutex (or the static main mutex) is already held.
*/

static int
cipherOpsCipherCount(void)
{
  return globalCipherCount;
}

static int
cipherOpsCipherNameToValue(const char* zName)
{
  int j;
  for (j = 0; j < globalCipherCount && globalCodecDescriptorTable[j].m_name != NULL && globalCodecDescriptorTable[j].m_name[0] != 0; ++j)
  {
    if (sqlite3_stricmp(zName, globalCodecDescriptorTable[j].m_name) == 0) return j + 1;
  }
  return -1;
}

static const char*
cipherOpsCipherValueToName(int iValue)
{
  return (iValue >= 1 && iValue <= globalCipherCount) ? globalCodecDescriptorTable[iValue - 1].m_name : NULL;
}

static const CipherParamOps cipherParamOpsCipher =
{
  cipherOpsCipherNameToValue, cipherOpsCipherValueToName, NULL, NULL, cipherOpsCipherCount
};

/*
** Common configuration parameters
**
** - cipher          : default cipher type
** - hmac_check      : flag whether page hmac should be verified on read
** - encrypt_temp_db : flag whether temporary databases are always encrypted
*/

static CipherParams commonParams[] =
{
  { "cipher",          CODEC_TYPE_UNKNOWN, CODEC_TYPE_UNKNOWN, 1, CODEC_COUNT_MAX,
    CIPHER_PARAM_FLAG_SELECTOR | CIPHER_PARAM_FLAG_NAME_ONLY | CIPHER_PARAM_FLAG_NAMED_PRAGMA | CIPHER_PARAM_FLAG_NAMED_SQL,
    NULL, &cipherParamOpsCipher },
  { "hmac_check",      1, 1, 0, 1, CIPHER_PARAM_FLAG_DEFAULT_LOCKED, cipherParamAliasBool, NULL },
  { "encrypt_temp_db", 0, 0, 0, 1, CIPHER_PARAM_FLAG_ENABLE_ONLY,    cipherParamAliasBool, NULL },
  CIPHER_PARAMS_SENTINEL
};

static CodecParameter globalCommonParams = { CIPHER_NAME_GLOBAL, CODEC_TYPE_UNKNOWN, commonParams };

/* --- Codec --- */

SQLITE_PRIVATE CodecParameter*
sqlite3mcGetCodecParams(sqlite3* db);

SQLITE_PRIVATE int
sqlite3mcGetCipherType(sqlite3* db)
{
  CodecParameter* codecParams = (db != NULL) ? sqlite3mcGetCodecParams(db) : globalCodecParameterTable;
  CipherParams* cipherParamTable = (codecParams != NULL) ? codecParams[0].m_params : commonParams;
  int cipherType = CODEC_TYPE_UNKNOWN;
  CipherParams* cipher = cipherParamTable;
  for (; cipher->m_name[0] != 0; ++cipher)
  {
    if (sqlite3_stricmp("cipher", cipher->m_name) == 0) break;
  }
  if (cipher->m_name[0] != 0)
  {
    cipherType = cipher->m_value;
    cipher->m_value = cipher->m_default;
  }
  return cipherType;
}

SQLITE_PRIVATE CipherParams*
sqlite3mcGetCipherParams(sqlite3* db, const char* cipherName)
{
  int j = 0;
  int cipherType = sqlite3mc_cipher_index(cipherName);
  CodecParameter* codecParams = (db != NULL) ? sqlite3mcGetCodecParams(db) : globalCodecParameterTable;
  if (codecParams == NULL)
  {
    codecParams = globalCodecParameterTable;
  }
  if (cipherType > 0)
  {
    for (j = 1; codecParams[j].m_id > 0; ++j)
    {
      if (cipherType == codecParams[j].m_id) break;
    }
  }
  CipherParams* cipherParamTable = codecParams[j].m_params;
  return cipherParamTable;
}

/* Cipher scheme the next key operation will use, without consuming the transient setting */
static int
mcPeekCipherType(sqlite3* db)
{
  CodecParameter* codecParams = (db != NULL) ? sqlite3mcGetCodecParams(db) : globalCodecParameterTable;
  CipherParams* param = (codecParams != NULL) ? codecParams[0].m_params : commonParams;
  for (; param->m_name[0] != 0; ++param)
  {
    if (sqlite3_stricmp("cipher", param->m_name) == 0) return param->m_value;
  }
  return CODEC_TYPE_UNKNOWN;
}

static void
mcKeyIdPutInt(sha256_ctx* ctx, int value)
{
  unsigned char b[4];
  b[0] = (unsigned char) (value >> 24); b[1] = (unsigned char) (value >> 16);
  b[2] = (unsigned char) (value >> 8);  b[3] = (unsigned char) value;
  sha256_update(ctx, b, 4);
}

/*
** Identity of the key material a key operation would set up: cipher scheme, the
** (possibly transient) values of all its parameters, the explicit key salt and the key.
** hmac_check is not part of it: it does not change the derived key.
** The parameters are only read, not consumed. Returns 0 if no identity can be computed.
*/
SQLITE_PRIVATE int
sqlite3mcComputeKeyId(sqlite3* db, const void* zKey, int nKey, int hasKeySalt, const unsigned char* keySalt, unsigned char* keyId)
{
  sha256_ctx ctx;
  CipherParams* param;
  int cipherType = mcPeekCipherType(db);
  if (cipherType <= CODEC_TYPE_UNKNOWN || cipherType > globalCipherCount) return 0;
  param = sqlite3mcGetCipherParams(db, globalCodecDescriptorTable[cipherType - 1].m_name);
  if (param == NULL) return 0;
  sha256_init(&ctx);
  sha256_update(&ctx, (const unsigned char*) "sqlite3mc-keyid-1", 17);
  mcKeyIdPutInt(&ctx, cipherType);
  for (; param->m_name[0] != 0; ++param)
  {
    sha256_update(&ctx, (const unsigned char*) param->m_name, (unsigned int) strlen(param->m_name) + 1);
    mcKeyIdPutInt(&ctx, param->m_value);
  }
  mcKeyIdPutInt(&ctx, hasKeySalt);
  if (hasKeySalt) sha256_update(&ctx, keySalt, KEYSALT_LENGTH);
  mcKeyIdPutInt(&ctx, nKey);
  sha256_update(&ctx, (const unsigned char*) zKey, (unsigned int) nKey);
  sha256_final(&ctx, keyId);
  sqlite3mcSecureZeroMemory(&ctx, sizeof(ctx));
  return 1;
}

/*
** Consume the transient cipher configuration as a key setup would do
** (sqlite3mcGetCipherType and the cipher's parameters).
*/
SQLITE_PRIVATE void
sqlite3mcConsumeKeyConfig(sqlite3* db)
{
  int cipherType = sqlite3mcGetCipherType(db);
  if (cipherType > CODEC_TYPE_UNKNOWN && cipherType <= globalCipherCount)
  {
    CipherParams* param = sqlite3mcGetCipherParams(db, globalCodecDescriptorTable[cipherType - 1].m_name);
    for (; param != NULL && param->m_name[0] != 0; ++param)
    {
      param->m_value = param->m_default;
    }
  }
}

SQLITE_PRIVATE int
sqlite3mcCodecInit(Codec* codec)
{
  int rc = SQLITE_OK;
  if (codec != NULL)
  {
    codec->m_isEncrypted = 0;
    codec->m_hmacCheck = 1;

    codec->m_hasReadCipher = 0;
    codec->m_readCipherType = CODEC_TYPE_UNKNOWN;
    codec->m_readCipher = NULL;
    codec->m_readReserved = -1;

    codec->m_hasWriteCipher = 0;
    codec->m_writeCipherType = CODEC_TYPE_UNKNOWN;
    codec->m_writeCipher = NULL;
    codec->m_writeReserved = -1;

    codec->m_spareRead.m_cipher = NULL;
    codec->m_spareRead.m_cipherType = 0;
    codec->m_spareWrite.m_cipher = NULL;
    codec->m_spareWrite.m_cipherType = 0;
    codec->m_rekeyPending = 0;

    codec->m_db = NULL;
#if 0
    codec->m_bt = NULL;
#endif
    codec->m_btShared = NULL;
    memset(codec->m_page, 0, sizeof(codec->m_page));
    codec->m_pageSize = 0;
    codec->m_reserved = 0;
    codec->m_lastError = SQLITE_OK;
    codec->m_hasKeySalt = 0;
    memset(codec->m_keySalt, 0, sizeof(codec->m_keySalt));
    codec->m_hasKeyId = 0;
    memset(codec->m_keyId, 0, sizeof(codec->m_keyId));
    codec->m_hasParentKeyId = 0;
    memset(codec->m_parentKeyId, 0, sizeof(codec->m_parentKeyId));
  }
  else
  {
    rc = SQLITE_NOMEM;
  }
  return rc;
}

SQLITE_PRIVATE void
sqlite3mcCodecTerm(Codec* codec)
{
  if (codec->m_readCipher != NULL)
  {
    globalCodecDescriptorTable[codec->m_readCipherType - 1].m_freeCipher(codec->m_readCipher);
    codec->m_readCipher = NULL;
  }
  if (codec->m_writeCipher != NULL)
  {
    globalCodecDescriptorTable[codec->m_writeCipherType - 1].m_freeCipher(codec->m_writeCipher);
    codec->m_writeCipher = NULL;
  }
  if (codec->m_spareRead.m_cipher != NULL)
  {
    globalCodecDescriptorTable[codec->m_spareRead.m_cipherType - 1].m_freeCipher(codec->m_spareRead.m_cipher);
    codec->m_spareRead.m_cipher = NULL;
  }
  if (codec->m_spareWrite.m_cipher != NULL)
  {
    globalCodecDescriptorTable[codec->m_spareWrite.m_cipherType - 1].m_freeCipher(codec->m_spareWrite.m_cipher);
    codec->m_spareWrite.m_cipher = NULL;
  }
  sqlite3mcSecureZeroMemory(codec, sizeof(Codec));
}

SQLITE_PRIVATE void
sqlite3mcClearKeySalt(Codec* codec)
{
  codec->m_hasKeySalt = 0;
  memset(codec->m_keySalt, 0, sizeof(codec->m_keySalt));
}

SQLITE_PRIVATE int
sqlite3mcCodecSetup(Codec* codec, int cipherType, char* userPassword, int passwordLength)
{
  int rc = SQLITE_OK;
  CipherParams* globalParams = sqlite3mcGetCipherParams(codec->m_db, CIPHER_NAME_GLOBAL);
  if (cipherType <= CODEC_TYPE_UNKNOWN)
  {
    return SQLITE_ERROR;
  }
  codec->m_isEncrypted = 1;
  codec->m_hmacCheck = sqlite3mcGetCipherParameter(globalParams, "hmac_check");
  codec->m_hasReadCipher = 1;
  codec->m_hasWriteCipher = 1;
  codec->m_readCipherType = cipherType;
  codec->m_readCipher = globalCodecDescriptorTable[codec->m_readCipherType-1].m_allocateCipher(codec->m_db);
  if (codec->m_readCipher != NULL)
  {
    unsigned char* keySalt = (codec->m_hasKeySalt != 0) ? codec->m_keySalt : NULL;
    rc = sqlite3mcGenerateReadKey(codec, userPassword, passwordLength, keySalt);
    if (rc == SQLITE_OK)
    {
      rc = sqlite3mcCopyCipher(codec, 1);
    }
  }
  else
  {
    rc = SQLITE_NOMEM;
  }
  return rc;
}

SQLITE_PRIVATE int
sqlite3mcSetupWriteCipher(Codec* codec, int cipherType, char* userPassword, int passwordLength, int usesWal)
{
  int rc = SQLITE_OK;
  CipherParams* globalParams = sqlite3mcGetCipherParams(codec->m_db, CIPHER_NAME_GLOBAL);
  if (cipherType <= CODEC_TYPE_UNKNOWN)
  {
    return SQLITE_ERROR;
  }
  if (codec->m_writeCipher != NULL)
  {
    globalCodecDescriptorTable[codec->m_writeCipherType-1].m_freeCipher(codec->m_writeCipher);
  }
  codec->m_isEncrypted = 1;
  codec->m_hmacCheck = sqlite3mcGetCipherParameter(globalParams, "hmac_check");
  codec->m_hasWriteCipher = 1;
  codec->m_writeCipherType = cipherType;
  codec->m_writeCipher = globalCodecDescriptorTable[codec->m_writeCipherType-1].m_allocateCipher(codec->m_db);
  if (codec->m_writeCipher != NULL)
  {
    /*
    ** The spare write cipher was allocated as a copy of the read cipher using the current cipher
    ** parameters (which were potentially transient only). If the new write cipher is of the same
    ** type, transient parameters were replaced by the default parameter values already. Thus, the
    ** wrong set of parameter values would be used for the new write cipher.
    ** Therefore the parameter values of the spare write cipher will be copied to the new write cipher,
    ** so that the correct parameter values will be used, independent of whether the cipher configuration
    ** was transient or default.
    ** This is only necessary, if the database is actually encrypted.
    */
    if (codec->m_spareWrite.m_cipher != NULL && codec->m_writeCipherType == codec->m_spareWrite.m_cipherType)
    {
      globalCodecDescriptorTable[codec->m_writeCipherType - 1].m_cloneCipher(codec->m_writeCipher, codec->m_spareWrite.m_cipher);
    }

    /*
    ** Check for salt
    ** 1. rekey salt (via pragma)
    ** 2. cipher_salt (via pragma or URI parameter)
    */
    unsigned char rekeySalt[16];
    unsigned char* rekeySaltHex = sqlite3_get_clientdata(codec->m_db, "sqlite3mc_rekey_salt");
    if (rekeySaltHex != NULL)
    {
      sqlite3mcConvertHex2Bin(rekeySaltHex, 32, rekeySalt);
    }
    unsigned char* keySalt = (rekeySaltHex != NULL) ? rekeySalt :
                             (codec->m_hasKeySalt != 0) ? codec->m_keySalt : NULL;
    rc = sqlite3mcGenerateWriteKey(codec, userPassword, passwordLength, keySalt, usesWal);
  }
  else
  {
    rc = SQLITE_NOMEM;
  }
  return rc;
}

SQLITE_PRIVATE void
sqlite3mcSetIsEncrypted(Codec* codec, int isEncrypted)
{
  codec->m_isEncrypted = isEncrypted;
}

SQLITE_PRIVATE void
sqlite3mcSetReadCipherType(Codec* codec, int cipherType)
{
  codec->m_readCipherType = cipherType;
}

SQLITE_PRIVATE void
sqlite3mcSetWriteCipherType(Codec* codec, int cipherType)
{
  codec->m_writeCipherType = cipherType;
}

SQLITE_PRIVATE void
sqlite3mcSetHasReadCipher(Codec* codec, int hasReadCipher)
{
  codec->m_hasReadCipher = hasReadCipher;
}

SQLITE_PRIVATE void
sqlite3mcSetHasWriteCipher(Codec* codec, int hasWriteCipher)
{
  codec->m_hasWriteCipher = hasWriteCipher;
}

SQLITE_PRIVATE void
sqlite3mcSetDb(Codec* codec, sqlite3* db)
{
  codec->m_db = db;
}

SQLITE_PRIVATE void
sqlite3mcSetBtree(Codec* codec, Btree* bt)
{
#if 0
  codec->m_bt = bt;
#endif
  codec->m_btShared = bt->pBt;
}

SQLITE_PRIVATE void
sqlite3mcSetReadReserved(Codec* codec, int reserved)
{
  codec->m_readReserved = reserved;
}

SQLITE_PRIVATE void
sqlite3mcSetWriteReserved(Codec* codec, int reserved)
{
  codec->m_writeReserved = reserved;
}

SQLITE_PRIVATE int
sqlite3mcIsEncrypted(Codec* codec)
{
  return codec->m_isEncrypted;
}

SQLITE_PRIVATE int
sqlite3mcHasReadCipher(Codec* codec)
{
  return codec->m_hasReadCipher;
}

SQLITE_PRIVATE int
sqlite3mcHasWriteCipher(Codec* codec)
{
  return codec->m_hasWriteCipher;
}

SQLITE_PRIVATE BtShared*
sqlite3mcGetBtShared(Codec* codec)
{
  return codec->m_btShared;
}

SQLITE_PRIVATE int
sqlite3mcGetPageSize(Codec* codec)
{
  /*
  ** Use the pager's page size: during hot journal playback the pager takes the page size
  ** from the journal header before page 1 (and thus BtShared->pageSize) is known.
  */
  return (codec->m_btShared->pPager != NULL) ? codec->m_btShared->pPager->pageSize : codec->m_btShared->pageSize;
}

SQLITE_PRIVATE int
sqlite3mcGetReadReserved(Codec* codec)
{
  return codec->m_readReserved;
}

SQLITE_PRIVATE int
sqlite3mcGetWriteReserved(Codec* codec)
{
  return codec->m_writeReserved;
}

SQLITE_PRIVATE unsigned char*
sqlite3mcGetPageBuffer(Codec* codec)
{
  return &codec->m_page[4];
}

SQLITE_PRIVATE int
sqlite3mcGetLegacyReadCipher(Codec* codec)
{
  int legacy = (codec->m_hasReadCipher  && codec->m_readCipher != NULL) ? globalCodecDescriptorTable[codec->m_readCipherType - 1].m_getLegacy(codec->m_readCipher) : 0;
  return legacy;
}

SQLITE_PRIVATE int
sqlite3mcGetLegacyWriteCipher(Codec* codec)
{
  int legacy = (codec->m_hasWriteCipher && codec->m_writeCipher != NULL) ? globalCodecDescriptorTable[codec->m_writeCipherType - 1].m_getLegacy(codec->m_writeCipher) : -1;
  return legacy;
}

SQLITE_PRIVATE int
sqlite3mcGetPageSizeReadCipher(Codec* codec)
{
  int pageSize = (codec->m_hasReadCipher  && codec->m_readCipher != NULL) ? globalCodecDescriptorTable[codec->m_readCipherType - 1].m_getPageSize(codec->m_readCipher) : -1;
  if (pageSize <= 0 && codec->m_btShared != NULL)
  {
    pageSize = codec->m_btShared->pageSize;
  }
  return pageSize;
}

SQLITE_PRIVATE int
sqlite3mcGetPageSizeWriteCipher(Codec* codec)
{
  int pageSize = (codec->m_hasWriteCipher && codec->m_writeCipher != NULL) ? globalCodecDescriptorTable[codec->m_writeCipherType - 1].m_getPageSize(codec->m_writeCipher) : -1;
  if (pageSize <= 0 && codec->m_btShared != NULL)
  {
    pageSize = codec->m_btShared->pageSize;
  }
  return pageSize;
}

SQLITE_PRIVATE int
sqlite3mcGetReservedReadCipher(Codec* codec)
{
  int reserved = (codec->m_hasReadCipher  && codec->m_readCipher != NULL) ? globalCodecDescriptorTable[codec->m_readCipherType-1].m_getReserved(codec->m_readCipher) : -1;
  return reserved;
}

SQLITE_PRIVATE int
sqlite3mcGetReservedWriteCipher(Codec* codec)
{
  int reserved = (codec->m_hasWriteCipher && codec->m_writeCipher != NULL) ? globalCodecDescriptorTable[codec->m_writeCipherType-1].m_getReserved(codec->m_writeCipher) : -1;
  return reserved;
}

/*
** Returns 1 if a page encrypted with the write cipher can be read with the
** read cipher, that is, if ciphertext may be copied unchanged from the WAL
** journal to the database file: both ciphers are present, no rekey is in
** progress (read and write cipher then differ in key, scheme or reserved
** bytes), the cipher schemes and the numbers of reserved bytes are equal.
*/
SQLITE_PRIVATE int
sqlite3mcCanCopyCiphertext(Codec* codec)
{
  int readReserved, writeReserved;
  if (codec == NULL || !codec->m_isEncrypted || codec->m_rekeyPending ||
      !codec->m_hasReadCipher || !codec->m_hasWriteCipher ||
      codec->m_readCipher == NULL || codec->m_writeCipher == NULL ||
      codec->m_readCipherType != codec->m_writeCipherType)
  {
    return 0;
  }
  /* Same rule as in sqlite3mcEncrypt / sqlite3mcDecrypt */
  readReserved  = (codec->m_readReserved >= 0)  ? codec->m_readReserved  : codec->m_reserved;
  writeReserved = (codec->m_writeReserved >= 0) ? codec->m_writeReserved : codec->m_reserved;
  return readReserved == writeReserved;
}

SQLITE_PRIVATE int
sqlite3mcReservedEqual(Codec* codec)
{
  int readReserved  = (codec->m_hasReadCipher  && codec->m_readCipher  != NULL) ? globalCodecDescriptorTable[codec->m_readCipherType-1].m_getReserved(codec->m_readCipher)   : -1;
  int writeReserved = (codec->m_hasWriteCipher && codec->m_writeCipher != NULL) ? globalCodecDescriptorTable[codec->m_writeCipherType-1].m_getReserved(codec->m_writeCipher) : -1;
  return (readReserved == writeReserved);
}

SQLITE_PRIVATE void
sqlite3mcSetCodecLastError(Codec* codec, int error)
{
  if (codec)
  {
    codec->m_lastError = error;
  }
}

SQLITE_PRIVATE int
sqlite3mcGetCodecLastError(Codec* codec)
{
  return codec ? codec->m_lastError : SQLITE_OK;
}

SQLITE_PRIVATE unsigned char*
sqlite3mcGetSaltReadCipher(Codec* codec)
{
  unsigned char* salt = (codec->m_hasReadCipher && codec->m_readCipher != NULL) ? globalCodecDescriptorTable[codec->m_readCipherType - 1].m_getSalt(codec->m_readCipher) : NULL;
  return salt;
}

SQLITE_PRIVATE unsigned char*
sqlite3mcGetSaltWriteCipher(Codec* codec)
{
  unsigned char* salt = (codec->m_hasWriteCipher && codec->m_writeCipher != NULL) ? globalCodecDescriptorTable[codec->m_writeCipherType - 1].m_getSalt(codec->m_writeCipher) : NULL;
  return salt;
}

SQLITE_PRIVATE int
sqlite3mcCodecCopy(Codec* codec, Codec* other)
{
  int rc = SQLITE_OK;
  codec->m_isEncrypted = other->m_isEncrypted;
  codec->m_hmacCheck = other->m_hmacCheck;
  codec->m_hasReadCipher = other->m_hasReadCipher;
  codec->m_hasWriteCipher = other->m_hasWriteCipher;
  codec->m_readCipherType = other->m_readCipherType;
  codec->m_writeCipherType = other->m_writeCipherType;
  codec->m_readCipher = NULL;
  codec->m_writeCipher = NULL;
  codec->m_readReserved = other->m_readReserved;
  codec->m_writeReserved = other->m_writeReserved;

  if (codec->m_hasReadCipher)
  {
    codec->m_readCipher = globalCodecDescriptorTable[codec->m_readCipherType - 1].m_allocateCipher(codec->m_db);
    if (codec->m_readCipher != NULL)
    {
      globalCodecDescriptorTable[codec->m_readCipherType - 1].m_cloneCipher(codec->m_readCipher, other->m_readCipher);
    }
    else
    {
      rc = SQLITE_NOMEM;
    }
  }

  if (codec->m_hasWriteCipher)
  {
    codec->m_writeCipher = globalCodecDescriptorTable[codec->m_writeCipherType - 1].m_allocateCipher(codec->m_db);
    if (codec->m_writeCipher != NULL)
    {
      globalCodecDescriptorTable[codec->m_writeCipherType - 1].m_cloneCipher(codec->m_writeCipher, other->m_writeCipher);
    }
    else
    {
      rc = SQLITE_NOMEM;
    }
  }
  codec->m_db = other->m_db;
#if 0
  codec->m_bt = other->m_bt;
#endif
  codec->m_btShared = other->m_btShared;

  codec->m_lastError = SQLITE_OK;

  /* The copy is used for another database file: remember which key material it came from */
  codec->m_hasKeyId = 0;
  if (other->m_hasKeyId)
  {
    codec->m_hasParentKeyId = 1;
    memcpy(codec->m_parentKeyId, other->m_keyId, sizeof(codec->m_parentKeyId));
  }
  else
  {
    codec->m_hasParentKeyId = other->m_hasParentKeyId;
    memcpy(codec->m_parentKeyId, other->m_parentKeyId, sizeof(codec->m_parentKeyId));
  }

  return rc;
}

SQLITE_PRIVATE int
sqlite3mcCopyCipher(Codec* codec, int read2write)
{
  int rc = SQLITE_OK;
  if (read2write)
  {
    if (codec->m_writeCipher != NULL && codec->m_writeCipherType != codec->m_readCipherType)
    {
      globalCodecDescriptorTable[codec->m_writeCipherType-1].m_freeCipher(codec->m_writeCipher);
      codec->m_writeCipher = NULL;
    }
    if (codec->m_writeCipher == NULL)
    {
      codec->m_writeCipherType = codec->m_readCipherType;
      codec->m_writeCipher = globalCodecDescriptorTable[codec->m_writeCipherType-1].m_allocateCipher(codec->m_db);
    }
    if (codec->m_writeCipher != NULL)
    {
      globalCodecDescriptorTable[codec->m_writeCipherType-1].m_cloneCipher(codec->m_writeCipher, codec->m_readCipher);
    }
    else
    {
      rc = SQLITE_NOMEM;
    }
  }
  else
  {
    if (codec->m_readCipher != NULL && codec->m_readCipherType != codec->m_writeCipherType)
    {
      globalCodecDescriptorTable[codec->m_readCipherType-1].m_freeCipher(codec->m_readCipher);
      codec->m_readCipher = NULL;
    }
    if (codec->m_readCipher == NULL)
    {
      codec->m_readCipherType = codec->m_writeCipherType;
      codec->m_readCipher = globalCodecDescriptorTable[codec->m_readCipherType-1].m_allocateCipher(codec->m_db);
    }
    if (codec->m_readCipher != NULL)
    {
      globalCodecDescriptorTable[codec->m_readCipherType-1].m_cloneCipher(codec->m_readCipher, codec->m_writeCipher);
    }
    else
    {
      rc = SQLITE_NOMEM;
    }
  }
  return rc;
}

/* Like sqlite3mcCopyCipher, but with pre-allocated spareCipher: can't fail */
SQLITE_PRIVATE int
sqlite3mcCopyCipherEx(Codec* codec, int read2write, void* spareCipher)
{
  if (spareCipher == NULL)
  {
    return sqlite3mcCopyCipher(codec, read2write);
  }
  if (read2write)
  {
    if (codec->m_writeCipher != NULL)
    {
      globalCodecDescriptorTable[codec->m_writeCipherType - 1].m_freeCipher(codec->m_writeCipher);
    }
    codec->m_writeCipherType = codec->m_readCipherType;
    codec->m_writeCipher = spareCipher;
    globalCodecDescriptorTable[codec->m_writeCipherType - 1].m_cloneCipher(codec->m_writeCipher, codec->m_readCipher);
  }
  else
  {
    if (codec->m_readCipher != NULL)
    {
      globalCodecDescriptorTable[codec->m_readCipherType - 1].m_freeCipher(codec->m_readCipher);
    }
    codec->m_readCipherType = codec->m_writeCipherType;
    codec->m_readCipher = spareCipher;
    globalCodecDescriptorTable[codec->m_readCipherType - 1].m_cloneCipher(codec->m_readCipher, codec->m_writeCipher);
  }
  return SQLITE_OK;
}

SQLITE_PRIVATE void
sqlite3mcPadPassword(char* password, int pswdlen, unsigned char pswd[32])
{
  int j;
  int p = 0;
  int m = pswdlen;
  if (m > 32) m = 32;

  for (j = 0; j < m; j++)
  {
    pswd[p++] = (unsigned char) password[j];
  }
  for (j = 0; p < 32 && j < 32; j++)
  {
    pswd[p++] = padding[j];
  }
}

SQLITE_PRIVATE unsigned char* mcReadDatabaseHeader(Codec* codec, unsigned char* dbHeader, int* rc)
{
  Pager* pPager = codec->m_btShared->pPager;
  unsigned char* hdr = NULL;
  sqlite3_file* fd = (isOpen(pPager->fd)) ? pPager->fd : NULL;
  *rc = SQLITE_OK;
  if (fd != NULL)
  {
    *rc = sqlite3OsRead(fd, dbHeader, KEYSALT_LENGTH, 0);
    if (*rc == SQLITE_IOERR_SHORT_READ)
    {
      sqlite3_int64 fileSize = 0;
      int ret = sqlite3OsFileSize(fd, &fileSize);
      if (ret != SQLITE_OK)
      {
        /* The size is unknown: do not take the file for empty and generate a new salt */
        *rc = ret;
        return NULL;
      }
      if (fileSize == 0)
      {
        /* Empty file: there is no salt yet, a random salt will be generated */
        *rc = SQLITE_OK;
        return NULL;
      }
    }
    if (*rc == SQLITE_OK)
      hdr = dbHeader;
  }
  return hdr;
}

SQLITE_PRIVATE int
sqlite3mcGenerateReadKey(Codec* codec, char* userPassword, int passwordLength, unsigned char* cipherSalt)
{
  int rc = SQLITE_OK;
  unsigned char dbHeader[KEYSALT_LENGTH];
  unsigned char* pDbHeader = (cipherSalt == NULL) ? mcReadDatabaseHeader(codec, dbHeader, &rc) : cipherSalt;
  if (rc == SQLITE_OK)
  {
    rc = globalCodecDescriptorTable[codec->m_readCipherType - 1].m_generateKey(codec->m_readCipher, userPassword, passwordLength, 0, pDbHeader);
  }
  return rc;
}

SQLITE_PRIVATE int
sqlite3mcGenerateWriteKey(Codec* codec, char* userPassword, int passwordLength, unsigned char* cipherSalt, int usesWal)
{
  unsigned char* pDbHeader = cipherSalt;
  if (cipherSalt == NULL && codec->m_hasReadCipher)
  {
    pDbHeader = sqlite3mcGetSaltReadCipher(codec);
  }
  return globalCodecDescriptorTable[codec->m_writeCipherType-1].m_generateKey(codec->m_writeCipher, userPassword, passwordLength, (usesWal) ? 2 : 1, pDbHeader);
}

SQLITE_PRIVATE int
sqlite3mcEncrypt(Codec* codec, int page, unsigned char* data, int len, int useWriteKey)
{
  int cipherType = (useWriteKey) ? codec->m_writeCipherType : codec->m_readCipherType;
  void* cipher = (useWriteKey) ? codec->m_writeCipher : codec->m_readCipher;
  int reserved = (useWriteKey) ? (codec->m_writeReserved >= 0) ? codec->m_writeReserved : codec->m_reserved
                               : (codec->m_readReserved >= 0) ? codec->m_readReserved : codec->m_reserved;
  return globalCodecDescriptorTable[cipherType-1].m_encryptPage(cipher, page, data, len, reserved);
}

SQLITE_PRIVATE int
sqlite3mcDecrypt(Codec* codec, int page, unsigned char* data, int len)
{
  int cipherType = codec->m_readCipherType;
  void* cipher = codec->m_readCipher;
  int reserved = (codec->m_readReserved >= 0) ? codec->m_readReserved : codec->m_reserved;
  return globalCodecDescriptorTable[cipherType-1].m_decryptPage(cipher, page, data, len, reserved, codec->m_hmacCheck);
}

#if HAVE_CIPHER_SQLCIPHER

SQLITE_PRIVATE void
sqlite3mcConfigureSQLCipherVersion(sqlite3* db, int configDefault, int legacyVersion)
{
  static const char* names[] = { "legacy_page_size", "kdf_iter", "hmac_use", "kdf_algorithm", "hmac_algorithm", NULL };
  static int versionParams[SQLCIPHER_VERSION_MAX][5] =
  {
    { 1024,   4000, 0, SQLCIPHER_ALGORITHM_SHA1,   SQLCIPHER_ALGORITHM_SHA1   },
    { 1024,   4000, 1, SQLCIPHER_ALGORITHM_SHA1,   SQLCIPHER_ALGORITHM_SHA1   },
    { 1024,  64000, 1, SQLCIPHER_ALGORITHM_SHA1,   SQLCIPHER_ALGORITHM_SHA1   },
    { 4096, 256000, 1, SQLCIPHER_ALGORITHM_SHA512, SQLCIPHER_ALGORITHM_SHA512 }
#if SQLITE3MC_ENABLE_SQLCIPHER5 != 0
    , { 8192, 256000, 0, SQLCIPHER_ALGORITHM_SHA512, SQLCIPHER_ALGORITHM_SHA512 }
#endif
  };
  if (legacyVersion > 0 && legacyVersion <= SQLCIPHER_VERSION_MAX)
  {
    CipherParamValueSlot eSlot = (configDefault != 0) ? CIPHER_PARAM_SLOT_DEFAULT : CIPHER_PARAM_SLOT_VALUE;
    int* values = &versionParams[legacyVersion - 1][0];
    int j;
    for (j = 0; names[j] != NULL; ++j)
    {
      /* Called from the parameter hook of 'legacy': the connection mutex is already held */
      sqlite3mcConfigSetIntLocked(db, "sqlcipher", names[j], eSlot, values[j]);
    }
  }
}

#endif
