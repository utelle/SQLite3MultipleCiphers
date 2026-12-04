/*
** Name:        codecext.c
** Purpose:     Implementation of SQLite codec API
** Author:      Ulrich Telle
** Created:     2006-12-06
** Copyright:   (c) 2006-2026 Ulrich Telle
** License:     MIT
*/

/*
** "Special" version of function sqlite3BtreeSetPageSize
** This version allows to reduce the number of reserved bytes per page,
** while the original version allows only to increase it.
** Needed to reclaim reserved space on decrypting a database.
*/
SQLITE_PRIVATE int
sqlite3mcBtreeSetPageSize(Btree* p, int pageSize, int nReserve, int iFix)
{
  int rc = SQLITE_OK;
  int x;
  BtShared* pBt = p->pBt;
  assert(nReserve >= 0 && nReserve <= 255);
  sqlite3BtreeEnter(p);
  pBt->nReserveWanted = nReserve;
  x = pBt->pageSize - pBt->usableSize;
  if (nReserve < 0) nReserve = x;
  if (pBt->btsFlags & BTS_PAGESIZE_FIXED)
  {
    sqlite3BtreeLeave(p);
    return SQLITE_READONLY;
  }
  assert(nReserve >= 0 && nReserve <= 255);
  if (pageSize >= 512 && pageSize <= SQLITE_MAX_PAGE_SIZE &&
    ((pageSize - 1) & pageSize) == 0)
  {
    assert((pageSize & 7) == 0);
    assert(!pBt->pCursor);
    if( nReserve>32 && pageSize==512 ) pageSize = 1024;
    pBt->pageSize = (u32)pageSize;
    freeTempSpace(pBt);
  }
  rc = sqlite3PagerSetPagesize(pBt->pPager, &pBt->pageSize, nReserve);
  pBt->usableSize = pBt->pageSize - (u16)nReserve;
  if (iFix) pBt->btsFlags |= BTS_PAGESIZE_FIXED;
  sqlite3BtreeLeave(p);
  return rc;
}

/*
** Include a "special" version of the VACUUM command
*/
#include "btreecopyfile.c"
#include "rekeyvacuum.c"

#include "cipher_common.h"

SQLITE_API void
sqlite3_activate_see(const char *info)
{
}

/*
** Free the encryption data structure associated with a pager instance.
** (called from the modified code in pager.c)
*/
SQLITE_PRIVATE void
sqlite3mcCodecFree(void *pCodecArg)
{
  if (pCodecArg)
  {
    sqlite3mcCodecTerm(pCodecArg);
    sqlite3_free(pCodecArg);
    pCodecArg = NULL;
  }
}

SQLITE_PRIVATE void
sqlite3mcCodecSizeChange(void *pArg, int pageSize, int reservedSize)
{
  Codec* pCodec = (Codec*) pArg;
  pCodec->m_pageSize = pageSize;
  pCodec->m_reserved = reservedSize;
}

static void
mcReportCodecError(BtShared* pBt, int error)
{
  pBt->db->errCode = error;
  pBt->pPager->errCode = error;
  if (error != SQLITE_OK)
  {
    pBt->pPager->eState = PAGER_ERROR;
  }
  if (error == SQLITE_OK)
  {
    /* Clear cache to force reread of database after a new passphrase has been set */
    sqlite3PagerClearCache(pBt->pPager);
    /* unlock required?
    pager_unlock(pBt->pPager);
    */
  }
  setGetterMethod(pBt->pPager);
}

/*
// Encrypt/Decrypt functionality, called by pager.c
*/
SQLITE_PRIVATE void*
sqlite3mcCodec(void* pCodecArg, void* data, Pgno nPageNum, int nMode)
{
  int rc = SQLITE_OK;
  Codec* codec = NULL;
  int pageSize;
  if (pCodecArg == NULL)
  {
    return data;
  }
  codec = (Codec*) pCodecArg;
  if (!sqlite3mcIsEncrypted(codec))
  {
    sqlite3mcSetCodecLastError(codec, rc);
    return data;
  }

  pageSize = sqlite3mcGetPageSize(codec);

  switch(nMode)
  {
    case 0: /* Undo a "case 7" journal file encryption */
    case 2: /* Reload a page */
    case 3: /* Load a page */
      if (sqlite3mcHasReadCipher(codec))
      {
        rc = sqlite3mcDecrypt(codec, nPageNum, (unsigned char*) data, pageSize);
        if (rc != SQLITE_OK)
        {
          mcReportCodecError(sqlite3mcGetBtShared(codec), rc);
          memset(data, 0, pageSize);
        }
      }
      break;

    case 6: /* Encrypt a page for the main database file */
      if (sqlite3mcHasWriteCipher(codec))
      {
        unsigned char* pageBuffer = sqlite3mcGetPageBuffer(codec);
        memcpy(pageBuffer, data, pageSize);
        data = pageBuffer;
        rc = sqlite3mcEncrypt(codec, nPageNum, (unsigned char*) data, pageSize, 1);
        if (rc != SQLITE_OK) mcReportCodecError(sqlite3mcGetBtShared(codec), rc);
      }
      break;

    case 7: /* Encrypt a page for the journal file */
      /* Under normal circumstances, the readkey is the same as the writekey.  However,
         when the database is being rekeyed, the readkey is not the same as the writekey.
         The rollback journal must be written using the original key for the
         database file because it is, by nature, a rollback journal.
         Therefore, for case 7, when the rollback is being written, always encrypt using
         the database's readkey, which is guaranteed to be the same key that was used to
         read the original data.
      */
      if (sqlite3mcHasReadCipher(codec))
      {
        unsigned char* pageBuffer = sqlite3mcGetPageBuffer(codec);
        memcpy(pageBuffer, data, pageSize);
        data = pageBuffer;
        rc = sqlite3mcEncrypt(codec, nPageNum, (unsigned char*) data, pageSize, 0);
        if (rc != SQLITE_OK) mcReportCodecError(sqlite3mcGetBtShared(codec), rc);
      }
      break;
  }
  sqlite3mcSetCodecLastError(codec, rc);
  return data;
}

SQLITE_PRIVATE Codec*
sqlite3mcGetMainCodec(sqlite3* db);

SQLITE_PRIVATE void
sqlite3mcSetCodec(sqlite3* db, const char* zDbName, const char* zFileName, Codec* codec);

SQLITE_PRIVATE int
sqlite3mcIsEncryptionSupported(sqlite3* db, const char* zDbName);

static int
mcAdjustBtree(Btree* pBt, int nPageSize, int nReserved, int isLegacy)
{
  int rc = SQLITE_OK;
  Pager* pager = sqlite3BtreePager(pBt);
  int pagesize = sqlite3BtreeGetPageSize(pBt);
  sqlite3BtreeSecureDelete(pBt, 1);
  if (nPageSize > 0)
  {
    pagesize = nPageSize;
  }

  /* Adjust the page size and the reserved area */
  if (pager->pageSize != pagesize || pager->nReserve != nReserved)
  {
    int reserved = (nReserved >= 0) ? nReserved : 0;
    int isFixed = pBt->pBt->btsFlags & BTS_PAGESIZE_FIXED;
    if (isFixed)
    {
      pBt->pBt->btsFlags &= ~BTS_PAGESIZE_FIXED;
    }
    rc = sqlite3mcBtreeSetPageSize(pBt, pagesize, reserved, isFixed);
  }
  return rc;
}

static int
mcRestoreBtree(Btree* pBt, int nPageSize, int nReserved, u16 btsFixed, int secureDelete)
{
  int rc = SQLITE_OK;
  Pager* pager = sqlite3BtreePager(pBt);
  int pagesize = (nPageSize > 0) ? nPageSize : sqlite3BtreeGetPageSize(pBt);
  if (pager->pageSize != pagesize || pager->nReserve != nReserved)
  {
    pBt->pBt->btsFlags &= ~BTS_PAGESIZE_FIXED;
    rc = sqlite3mcBtreeSetPageSize(pBt, pagesize, nReserved, 0);
  }
  pBt->pBt->btsFlags |= btsFixed;            /* Flag wie vorher */
  sqlite3BtreeSecureDelete(pBt, secureDelete);
  return rc;
}

/*
** Explicit key salt (PRAGMA cipher_salt or URI parameter cipher_salt), as used by sqlite3mcCodecAttach.
*/
static int
mcGetExplicitKeySalt(sqlite3* db, const char* dbFileName, unsigned char* keySalt)
{
  if (dbFileName != NULL)
  {
    const unsigned char* cipherSalt = (const unsigned char*) sqlite3_get_clientdata(db, "sqlite3mc_cipher_salt");
    if (cipherSalt == NULL)
    {
      cipherSalt = (const unsigned char*) sqlite3_uri_parameter(dbFileName, "cipher_salt");
    }
    if ((cipherSalt != NULL) && (strlen((const char*)cipherSalt) >= 2 * KEYSALT_LENGTH) && sqlite3mcIsHexKey(cipherSalt, 2 * KEYSALT_LENGTH))
    {
      sqlite3mcConvertHex2Bin(cipherSalt, 2 * KEYSALT_LENGTH, keySalt);
      return 1;
    }
  }
  return 0;
}

/*
** The codec belongs to the database file (like the pager and the page cache): with shared
** cache, all connections using the file share it. A key operation (ATTACH ... KEY, sqlite3_key,
** key in the URI) of another connection on a file that already has an encrypted codec must not
** replace it: the other connection's transaction would fail (the page cache is discarded), and
** with a different key all its later reads would fail (SQLITE_NOTADB).
**
** - No key given (the key of the main database would be inherited), or the same key material
**   as the codec in use: keep the codec (*pKeep = 1).
** - A different key, or a codec whose key is not known: refused (SQLITE_BUSY while a
**   transaction is open on the shared b-tree, otherwise SQLITE_ERROR). The key of a database
**   in use by another connection can only be changed with rekey.
** - The file is not in use by another connection (this includes retrying a key on one's own
**   connection), or has no encrypted codec yet: *pKeep = 0, the caller sets up the codec.
*/
static int
sqlite3mcAttachShared(sqlite3* db, int nDb, const void* zKey, int nKey, int* pKeep)
{
  int rc = SQLITE_OK;
  *pKeep = 0;
#ifndef SQLITE_OMIT_SHARED_CACHE
  if (nKey > 0 && nDb >= 0 && nDb != 1)
  {
    Btree* pBt;
    const char* zDbName;
    Codec* current;
    sqlite3_mutex_enter(db->mutex);
    sqlite3BtreeEnterAll(db);
    pBt = db->aDb[nDb].pBt;
    zDbName = db->aDb[nDb].zDbSName;
    if (pBt != NULL && pBt->pBt != NULL && sqlite3BtreeSharable(pBt))
    {
      /* BtShared.nRef is changed by sqlite3BtreeOpen/Close of other connections under this mutex */
      sqlite3_mutex* mutexShared = sqlite3MutexAlloc(SQLITE_MUTEX_STATIC_MAIN);
      int nRef;
      sqlite3_mutex_enter(mutexShared);
      nRef = pBt->pBt->nRef;
      sqlite3_mutex_leave(mutexShared);
      current = (nRef >= 2) ? sqlite3mcGetCodec(db, zDbName) : NULL;
    }
    else
    {
      current = NULL;
    }
    if (current != NULL && sqlite3mcIsEncrypted(current))
    {
      int sameKey = 0;
      if (zKey == NULL)
      {
        /* No key given: use the codec of the shared b-tree */
        sameKey = 1;
      }
      else if (current->m_hasKeyId || current->m_hasParentKeyId)
      {
        unsigned char keyId[32];
        unsigned char keySalt[KEYSALT_LENGTH];
        const char* dbFileName = sqlite3_db_filename(db, zDbName);
        /* Apply the URI configuration of an attached database first, as sqlite3mcCodecAttach does */
        if (nDb == 0 || sqlite3mcConfigureFromUri(db, dbFileName, 0) == SQLITE_OK)
        {
          int hasKeySalt = mcGetExplicitKeySalt(db, dbFileName, keySalt);
          if (sqlite3mcComputeKeyId(db, zKey, nKey, hasKeySalt, keySalt, keyId))
          {
            sameKey = (current->m_hasKeyId && memcmp(keyId, current->m_keyId, sizeof(keyId)) == 0) ||
                      (current->m_hasParentKeyId && memcmp(keyId, current->m_parentKeyId, sizeof(keyId)) == 0);
          }
        }
        sqlite3mcSecureZeroMemory(keyId, sizeof(keyId));
        sqlite3mcSecureZeroMemory(keySalt, sizeof(keySalt));
      }
      sqlite3mcConsumeKeyConfig(db);
      if (sameKey)
      {
        *pKeep = 1;
      }
      else if (pBt->pBt->inTransaction != TRANS_NONE)
      {
        rc = SQLITE_BUSY;
        sqlite3ErrorWithMsg(db, rc, "Setting key failed for '%s': the database is shared with another connection that has a transaction active.", zDbName);
      }
      else
      {
        rc = SQLITE_ERROR;
        sqlite3ErrorWithMsg(db, rc, "Setting key failed for '%s': the database is already in use by another connection with a different key.", zDbName);
      }
    }
    sqlite3BtreeLeaveAll(db);
    sqlite3_mutex_leave(db->mutex);
  }
#else
  (void) db; (void) nDb; (void) zKey; (void) nKey;
#endif /* SQLITE_OMIT_SHARED_CACHE */
  return rc;
}

static int
mcCodecAttachLocked(sqlite3* db, int nDb, const char* zPath, const void* zKey, int nKey);

/*
** The codec belongs to the (possibly shared) database file. Checking for an existing codec in
** sqlite3mcAttachShared and installing a new one must not be interleaved with another connection
** doing the same for the same file: all b-tree mutexes are held for the whole operation.
*/
SQLITE_PRIVATE int
sqlite3mcCodecAttach(sqlite3* db, int nDb, const char* zPath, const void* zKey, int nKey)
{
  int rc;
  sqlite3_mutex_enter(db->mutex);
  sqlite3BtreeEnterAll(db);
  rc = mcCodecAttachLocked(db, nDb, zPath, zKey, nKey);
  sqlite3BtreeLeaveAll(db);
  sqlite3_mutex_leave(db->mutex);
  return rc;
}

static int
mcCodecAttachLocked(sqlite3* db, int nDb, const char* zPath, const void* zKey, int nKey)
{
  /* Attach a key to a database. */
  const char* zDbName = db->aDb[nDb].zDbSName;
  const char* dbFileName = sqlite3_db_filename(db, zDbName);
  int keep = 0;
  Codec* codec;
  int rc = sqlite3mcAttachShared(db, nDb, zKey, nKey, &keep);
  if (rc != SQLITE_OK || keep)
  {
    /* The file is in use by another connection: keep its codec (or refuse the key) */
    return rc;
  }
  codec = (Codec*) sqlite3_malloc(sizeof(Codec));
  rc = (codec != NULL) ? sqlite3mcCodecInit(codec) : SQLITE_NOMEM;
  if (rc != SQLITE_OK)
  {
    /* Unable to allocate memory for the codec base structure */
    return rc;
  }

  sqlite3_mutex_enter(db->mutex);
  sqlite3mcSetDb(codec, db);

  /* No key specified, could mean either use the main db's encryption or no encryption */
  if (zKey == NULL || nKey <= 0)
  {
    /* No key specified */
    if (nDb != 0 && nKey > 0)
    {
      /* Main database possibly encrypted, no key explicitly given for attached database */
      /*
      ** Hold the mutex of the (possibly shared) main b-tree while the main codec is
      ** copied: another connection sharing it may replace and free the codec
      ** (sqlite3_key_v2 holds all its b-tree mutexes while it does so).
      */
      Btree* pBtMain = db->aDb[0].pBt;
      Codec* mainCodec;
      if (pBtMain != NULL) sqlite3BtreeEnter(pBtMain);
      mainCodec = sqlite3mcGetMainCodec(db);
      /* Attached database, therefore use the key of main database, if main database is encrypted */
      if (mainCodec != NULL && sqlite3mcIsEncrypted(mainCodec))
      {
        rc = sqlite3mcCodecCopy(codec, mainCodec);
        if (rc == SQLITE_OK)
        {
          int pageSize = sqlite3mcGetPageSizeWriteCipher(codec);
          int reserved = sqlite3mcGetReservedWriteCipher(codec);
          sqlite3mcSetBtree(codec, db->aDb[nDb].pBt);
          rc = mcAdjustBtree(db->aDb[nDb].pBt, pageSize, reserved, sqlite3mcGetLegacyWriteCipher(codec));
          if (rc == SQLITE_OK)
          {
            sqlite3mcCodecSizeChange(codec, pageSize, reserved);
            sqlite3mcSetCodec(db, zDbName, dbFileName, codec);
          }
        }
        if (rc != SQLITE_OK)
        {
          /* Replicating main codec failed, do not attach incomplete codec */
          sqlite3mcCodecFree(codec);
        }
      }
      else
      {
        /* Main database not encrypted */
        sqlite3mcCodecFree(codec);
      }
      if (pBtMain != NULL) sqlite3BtreeLeave(pBtMain);
    }
    else
    {
      /* Main database not encrypted, no key given for attached database */
      sqlite3mcCodecFree(codec);
      /* Remove codec for main database */
      if (nDb == 0 && nKey == 0)
      {
        sqlite3mcSetCodec(db, zDbName, dbFileName, NULL);
      }
    }
  }
  else
  {
    if (dbFileName != NULL)
    {
      /* Check whether key salt is provided via pragma or via URI */
      const unsigned char* cipherSalt = (const unsigned char*) sqlite3_get_clientdata(db, "sqlite3mc_cipher_salt");
      if (cipherSalt == NULL)
      {
        cipherSalt = (const unsigned char*) sqlite3_uri_parameter(dbFileName, "cipher_salt");
      }
      if ((cipherSalt != NULL) && (strlen((const char*)cipherSalt) >= 2 * KEYSALT_LENGTH) && sqlite3mcIsHexKey(cipherSalt, 2 * KEYSALT_LENGTH))
      {
        codec->m_hasKeySalt = 1;
        sqlite3mcConvertHex2Bin(cipherSalt, 2 * KEYSALT_LENGTH, codec->m_keySalt);
      }
    }

    /* Configure cipher from URI in case of attached database */
    if (nDb > 0)
    {
      rc = sqlite3mcConfigureFromUri(db, dbFileName, 0);
    }
    if (rc == SQLITE_OK)
    {
      /* Remember the identity of the key material (see sqlite3mcAttachShared) */
      codec->m_hasKeyId = sqlite3mcComputeKeyId(db, zKey, nKey, codec->m_hasKeySalt, codec->m_keySalt, codec->m_keyId);
      /* Key specified, setup encryption key for database */
      sqlite3mcSetBtree(codec, db->aDb[nDb].pBt);
      rc = sqlite3mcCodecSetup(codec, sqlite3mcGetCipherType(db), (char*) zKey, nKey);
      sqlite3mcClearKeySalt(codec);
    }
    if (rc == SQLITE_OK)
    {
      int pageSize = sqlite3mcGetPageSizeWriteCipher(codec);
      int reserved = sqlite3mcGetReservedWriteCipher(codec);
      rc = mcAdjustBtree(db->aDb[nDb].pBt, pageSize, reserved, sqlite3mcGetLegacyWriteCipher(codec));
      if (rc == SQLITE_OK)
      {
        sqlite3mcCodecSizeChange(codec, pageSize, reserved);
        sqlite3mcSetCodec(db, zDbName, dbFileName, codec);
      }
    }
    if (rc != SQLITE_OK)
    {
      /* Setting up codec failed, do not attach incomplete codec */
      sqlite3mcCodecFree(codec);
    }
  }

  sqlite3_mutex_leave(db->mutex);

  return rc;
}

SQLITE_PRIVATE void
sqlite3mcCodecGetKey(sqlite3* db, int nDb, void** zKey, int* nKey)
{
  /*
  ** The unencrypted password is not stored for security reasons
  ** therefore always return NULL
  ** If the main database is encrypted a key length of 1 is returned.
  ** In that case an attached database will get the same encryption key
  ** as the main database if no key was explicitly given for the attached database.
  */
  Codec* codec = sqlite3mcGetCodec(db, db->aDb[nDb].zDbSName);
  int keylen = (codec != NULL && sqlite3mcIsEncrypted(codec)) ? 1 : 0;
  *zKey = NULL;
  *nKey = keylen;
}

SQLITE_API int
sqlite3_key(sqlite3 *db, const void *zKey, int nKey)
{
  /* The key is only set for the main database, not the temp database  */
  return sqlite3_key_v2(db, "main", zKey, nKey);
}

SQLITE_API int
sqlite3_key_v2(sqlite3* db, const char* zDbName, const void* zKey, int nKey)
{
  int rc = SQLITE_ERROR;
  if (db == NULL)
  {
    return SQLITE_MISUSE;
  }
  sqlite3_mutex_enter(db->mutex);
  sqlite3BtreeEnterAll(db);
  if (!sqlite3mcIsEncryptionSupported(db, zDbName))
  {
    sqlite3ErrorWithMsg(db, rc, "Setting key failed. Encryption is not supported by the VFS.");
    goto leave_key;
  }
  if (zKey != NULL && nKey < 0)
  {
    /* Key is zero-terminated string */
    nKey = sqlite3Strlen30((const char*) zKey);
  }
  /* Database handle db and key must be given, but key length 0 is allowed */
  if ((db != NULL) && (zKey != NULL) && (nKey >= 0))
  {
    int dbIndex;
    const char* dbFileName = sqlite3_db_filename(db, zDbName);
    if (dbFileName == NULL || dbFileName[0] == 0)
    {
      sqlite3ErrorWithMsg(db, rc, "Setting key not supported for in-memory or temporary databases.");
      goto leave_key;
    }
    /* Configure cipher from URI parameters if requested */
    void* codecParamTable = sqlite3mcGetCodecParams(db);
    if (codecParamTable == NULL)
    {
      /*
      ** Encryption extension of database connection not yet initialized;
      ** that is, sqlite3_key_v2 was called from the internal open function.
      ** Therefore the URI should be checked for encryption configuration parameters.
      */
      rc = sqlite3mcConfigureFromUri(db, dbFileName, 0);
      goto leave_key;
    }

    /* The key is only set for the main database, not the temp database  */
    dbIndex = (zDbName) ? sqlite3FindDbName(db, zDbName) : 0;
    if (dbIndex >= 0 && dbIndex != 1)
    {
      /*
      ** Changing the key replaces the codec and clears the page cache. This
      ** would silently discard the dirty pages of a write transaction and
      ** invalidate the pages held by a read transaction, and could leave the
      ** database file in an unreadable state. Therefore the key must be set
      ** before the database is used. This does not affect ATTACH ... KEY,
      ** which does not go through this function, nor the repetition of a
      ** key after a wrong one, as no transaction could be started then.
      ** The existing codec is left untouched, so the connection is neither
      ** unencrypted nor invalidated.
      */
      Btree* pBtKey = db->aDb[dbIndex].pBt;
      /*
      ** In shared cache mode the pager (and its codec) is shared by all connections
      ** using the same database, therefore the state of the shared b-tree is checked,
      ** not only the state of the b-tree handle of this connection.
      */
      if (pBtKey != NULL && pBtKey->pBt != NULL && pBtKey->pBt->inTransaction != TRANS_NONE)
      {
        rc = SQLITE_ERROR;
        sqlite3ErrorWithMsg(db, rc, "Setting key failed for '%s'. The key can not be set while a transaction is active.", (zDbName) ? zDbName : "main");
        goto leave_key;
      }
      sqlite3Error(db, SQLITE_OK);
      rc = sqlite3mcCodecAttach(db, dbIndex, dbFileName, zKey, nKey);
      if (rc != SQLITE_OK)
      {
        /* Keep a more specific message, for example if the key was refused because the database is shared */
        if (sqlite3_errcode(db) == SQLITE_OK)
        {
          sqlite3ErrorWithMsg(db, rc, "Setting key failed for '%s'.", (zDbName) ? zDbName : "main");
        }
        if (dbIndex == 0)
        {
          if (sqlite3_errcode(db) == SQLITE_OK)
          {
            sqlite3Error(db, rc);
          }
          db->eOpenState = SQLITE_STATE_SICK;
        }
      }
    }
    else
    {
      rc = SQLITE_ERROR;
      if (dbIndex < 0)
        sqlite3ErrorWithMsg(db, rc, "Setting key failed. Database '%s' not found.", zDbName);
      else
        sqlite3ErrorWithMsg(db, rc, "Setting key for temporary databases not supported.");
    }
  }
leave_key:
  sqlite3BtreeLeaveAll(db);
  sqlite3_mutex_leave(db->mutex);
  return rc;
}

static void
sqlite3mcRekeyFreeSpares(Codec* codec)
{
  if (codec->m_spareRead.m_cipher != NULL)
  {
    globalCodecDescriptorTable[codec->m_spareRead.m_cipherType - 1].m_freeCipher(codec->m_spareRead.m_cipher);
  }
  if (codec->m_spareWrite.m_cipher != NULL)
  {
    globalCodecDescriptorTable[codec->m_spareWrite.m_cipherType - 1].m_freeCipher(codec->m_spareWrite.m_cipher);
  }
  codec->m_spareRead.m_cipher = NULL;
  codec->m_spareRead.m_cipherType = 0;
  codec->m_spareWrite.m_cipher = NULL;
  codec->m_spareWrite.m_cipherType = 0;
  codec->m_rekeyPending = 0;
}

/* Before sqlite3mcSetupWriteCipher: Replacement for "Write := Read" in case of error */
static int
sqlite3mcRekeyPrepareSpareWrite(Codec* codec)
{
  sqlite3mcRekeyFreeSpares(codec);
  if (sqlite3mcHasReadCipher(codec))
  {
    int cipherType = codec->m_readCipherType;
    codec->m_spareWrite.m_cipher = globalCodecDescriptorTable[cipherType - 1].m_allocateCipher(codec->m_db);
    if (codec->m_spareWrite.m_cipher == NULL)
      return SQLITE_NOMEM;
    codec->m_spareWrite.m_cipherType = cipherType;
  }
  return SQLITE_OK;
}

/* After sqlite3mcSetupWriteCipher: Replacement for "Read := Write" in case of success */
static int
sqlite3mcRekeyPrepareSpareRead(Codec* codec)
{
  if (sqlite3mcHasWriteCipher(codec))
  {
    int cipherType = codec->m_writeCipherType;
    codec->m_spareRead.m_cipher = globalCodecDescriptorTable[cipherType - 1].m_allocateCipher(codec->m_db);
    if (codec->m_spareRead.m_cipher == NULL)
      return SQLITE_NOMEM;
    codec->m_spareRead.m_cipherType = cipherType;
  }
  return SQLITE_OK;
}
static int
sqlite3mcRekeySetFinalCipher(int rc, Codec* codec)
{
  int ret = SQLITE_OK;
  if (rc == SQLITE_OK || rc == SQLITE_DONE)
  {
    /* The database was rewritten with the new key: it is no longer the key set by sqlite3_key */
    codec->m_hasKeyId = 0;
    codec->m_hasParentKeyId = 0;
    /* Set read key equal to write key if necessary */
    if (sqlite3mcHasWriteCipher(codec))
    {
      /* Set Read cipher equal to Write cipher */
      ret = sqlite3mcCopyCipherEx(codec, 0, codec->m_spareRead.m_cipher);
      codec->m_spareRead.m_cipher = NULL;
      sqlite3mcSetReadReserved(codec, sqlite3mcGetReservedWriteCipher(codec));
      sqlite3mcSetHasReadCipher(codec, 1);
    }
    else
    {
      sqlite3mcSetIsEncrypted(codec, 0);
    }
  }
  else
  {
    /* Restore write key if necessary */
    if (sqlite3mcHasReadCipher(codec))
    {
      ret = sqlite3mcCopyCipherEx(codec, 1, codec->m_spareWrite.m_cipher);
      codec->m_spareWrite.m_cipher = NULL;
      if (ret == SQLITE_OK)
      {
        sqlite3mcSetWriteReserved(codec, sqlite3mcGetReservedReadCipher(codec));
        sqlite3mcSetHasWriteCipher(codec, 1);
      }
    }
    else
    {
      sqlite3mcSetIsEncrypted(codec, 0);
    }
  }
  /* Free not used spare ciphers */
  sqlite3mcRekeyFreeSpares(codec);
  if (ret != SQLITE_OK) rc = ret;
  return rc;
}

SQLITE_API int
sqlite3_rekey_v2(sqlite3* db, const char* zDbName, const void* zKey, int nKey)
{
  /* Changes the encryption key for an existing database. */
  const char* dbFileName;
  int dbIndex;
  Btree* pBt;
  int nPagesize;
  int nReserved;
  Pager* pPager;
  Codec* codec;
  int usesWal = 0;
  int codecAllocated = 0;
  int rc = SQLITE_ERROR;
  const char* err = NULL;   /* static error message (string literal) */
  char* errVacuum = NULL;   /* error message allocated by the VACUUM (sqlite3DbMalloc) */
  int btreeAdjusted = 0;
  int oldSecure = 0;
  u16 oldFixed = 0;

  if (db == NULL)
  {
    return SQLITE_MISUSE;
  }

  /*
  ** The connection mutex is held from the first look at the schema until
  ** the end: schema index, file name, b-tree and codec that are determined
  ** below must not be invalidated by another thread that detaches the
  ** database from this connection in the meantime.
  */
  sqlite3_mutex_enter(db->mutex);

  if (!sqlite3mcIsEncryptionSupported(db, zDbName))
  {
    sqlite3ErrorWithMsg(db, rc, "Rekeying failed. Encryption is not supported by the VFS.");
    sqlite3_mutex_leave(db->mutex);
    return rc;
  }
  if (zKey != NULL && nKey < 0)
  {
    /* Key is zero-terminated string */
    nKey = sqlite3Strlen30((const char*) zKey);
  }
  dbFileName = sqlite3_db_filename(db, zDbName);
  dbIndex = (zDbName) ? sqlite3FindDbName(db, zDbName) : 0;
  if (dbIndex < 0)
  {
    sqlite3ErrorWithMsg(db, rc, "Rekeying failed. Database '%s' not found.", zDbName);
    sqlite3_mutex_leave(db->mutex);
    return rc;
  }
  if (dbFileName == NULL || dbFileName[0] == 0)
  {
    sqlite3ErrorWithMsg(db, rc, "Rekeying not supported for in-memory or temporary databases.");
    sqlite3_mutex_leave(db->mutex);
    return rc;
  }
  pBt = db->aDb[dbIndex].pBt;
  nPagesize = sqlite3BtreeGetPageSize(pBt);

  sqlite3BtreeEnter(pBt);
  nReserved = sqlite3BtreeGetReserveNoMutex(pBt);
  sqlite3BtreeLeave(pBt);

  pPager = sqlite3BtreePager(pBt);
  codec = sqlite3mcGetCodec(db, zDbName);
  usesWal = pagerUseWal(pPager);
#if 0
  if (usesWal && (zKey != NULL) && (nKey > 0) && (codec == NULL || !sqlite3mcIsEncrypted(codec)))
  {
    sqlite3ErrorWithMsg(db, rc, "Rekeying an unencrypted database is not supported in WAL journal mode.");
    return rc;
  }
#endif

  if ((zKey == NULL || nKey == 0) && (codec == NULL || !sqlite3mcIsEncrypted(codec)))
  {
    /* Database not encrypted and key not specified, therefore do nothing */
    sqlite3_mutex_leave(db->mutex);
    return SQLITE_OK;
  }

  if (!db->autoCommit || sqlite3BtreeTxnState(pBt) != SQLITE_TXN_NONE)
  {
    rc = SQLITE_ERROR;
    sqlite3ErrorWithMsg(db, rc, "Rekeying failed. Cannot rekey while a transaction is open.");
    sqlite3_mutex_leave(db->mutex);
    return rc;
  }

  if (*sqlite3PagerBackupPtr(pPager) != NULL)
  {
    /*
    ** A backup reads this database: sqlite3mcIsBackupSupported checked page size and
    ** reserved bytes in sqlite3_backup_init only. A rekey that changes the reserved
    ** bytes would make the backup copy pages in a layout that the target cipher
    ** overwrites, and the backup would still report success.
    */
    rc = SQLITE_BUSY;
    sqlite3ErrorWithMsg(db, rc, "Rekeying failed. The database is the source of a backup in progress.");
    sqlite3_mutex_leave(db->mutex);
    return rc;
  }

  /*
  ** Run a read transaction before the write cipher changes. If a writer crashed and
  ** left a hot journal, it is played back now, while the read and the write cipher
  ** are both the current cipher. Otherwise sqlite3BtreeBeginTrans below would play it
  ** back reading the journal with the old key and writing the database with the NEW
  ** key. (Another process can still crash in the short window until the write
  ** transaction starts; closing that would need the write transaction first.)
  */
  rc = sqlite3BtreeBeginTrans(pBt, 0, 0);
  if (rc == SQLITE_OK)
  {
    rc = sqlite3BtreeCommit(pBt);
  }
  if (rc != SQLITE_OK)
  {
    sqlite3ErrorWithMsg(db, rc, "Rekeying failed. The database could not be read.");
    sqlite3_mutex_leave(db->mutex);
    return rc;
  }

  if (codec == NULL || !sqlite3mcIsEncrypted(codec))
  {
    /* Database not encrypted, but key specified, therefore encrypt database */
    rc = SQLITE_OK;
    if (codec == NULL)
    {
      codecAllocated = 1;
      codec = (Codec*) sqlite3_malloc(sizeof(Codec));
      rc = (codec != NULL) ? sqlite3mcCodecInit(codec) : SQLITE_NOMEM;
    }
    if (rc == SQLITE_OK)
    {
      sqlite3mcSetDb(codec, db);
      sqlite3mcSetBtree(codec, pBt);
      rc = sqlite3mcSetupWriteCipher(codec, sqlite3mcGetCipherType(db), (char*) zKey, nKey, usesWal);
    }
    if (rc == SQLITE_OK)
    {
      rc = sqlite3mcRekeyPrepareSpareRead(codec);
    }
    if (rc == SQLITE_OK)
    {
      int nPagesizeWriteCipher = sqlite3mcGetPageSizeWriteCipher(codec);
      if (nPagesizeWriteCipher <= 0 || nPagesize == nPagesizeWriteCipher)
      {
        int nReservedWriteCipher = sqlite3mcGetReservedWriteCipher(codec);
        codec->m_rekeyPending = 1;
        sqlite3mcSetHasReadCipher(codec, 0); /* Original database is not encrypted */
        if (nReserved == nReservedWriteCipher)
        {
          int rcAdjust;
          oldSecure = sqlite3BtreeSecureDelete(pBt, -1);          /* -1 = nur abfragen */
          oldFixed = pBt->pBt->btsFlags & BTS_PAGESIZE_FIXED;
          btreeAdjusted = 1;

          /*
          ** The page size is never changed by a rekey (checked above), so
          ** sqlite3PagerSetPagesize only stores the reserved bytes and cannot fail.
          */
          rcAdjust = mcAdjustBtree(pBt, nPagesizeWriteCipher, nReservedWriteCipher, sqlite3mcGetLegacyWriteCipher(codec));
          assert(rcAdjust == SQLITE_OK);
        }
        sqlite3mcSetCodec(db, zDbName, dbFileName, codec);
        sqlite3mcCodecSizeChange(codec, nPagesize, nReservedWriteCipher);
        if (nReserved != nReservedWriteCipher)
        {
          /* Use VACUUM to change the number of reserved bytes */
          sqlite3mcSetReadReserved(codec, nReserved);
          sqlite3mcSetWriteReserved(codec, nReservedWriteCipher);
          rc = sqlite3mcRunVacuumForRekey(codec, &errVacuum, db, dbIndex, NULL, nReservedWriteCipher);
          goto leave_rekey;
        }
      }
      else
      {
        /* Pagesize cannot be changed for an encrypted database */
        rc = SQLITE_ERROR;
        err = "Rekeying failed. Pagesize cannot be changed for an encrypted database.";
        sqlite3ErrorWithMsg(db, rc, "%s", err);
        sqlite3_mutex_leave(db->mutex);
        if (codecAllocated)
        {
          sqlite3mcCodecFree(codec);
        }
        else
        {
          sqlite3mcRekeyFreeSpares(codec);
        }
        return rc;
      }
    }
    else
    {
      sqlite3_mutex_leave(db->mutex);
      if (codecAllocated)
      {
        sqlite3mcCodecFree(codec);
      }
      else
      {
        sqlite3mcRekeyFreeSpares(codec);
      }
      return rc;
    }
  }
  else if (zKey == NULL || nKey == 0)
  {
    /* Database encrypted, but key not specified, therefore decrypt database */
    /* Keep read key, drop write key */
    rc = sqlite3mcRekeyPrepareSpareWrite(codec);
    if (rc != SQLITE_OK)
    {
      err = "Rekeying failed. Out of memory.";
      goto leave_rekey;
    }
    codec->m_rekeyPending = 1;

    sqlite3mcSetHasWriteCipher(codec, 0);
    if (nReserved > 0)
    {
      /* Use VACUUM to change the number of reserved bytes */
      err = NULL;
      sqlite3mcSetReadReserved(codec, nReserved);
      sqlite3mcSetWriteReserved(codec, 0);
      rc = sqlite3mcRunVacuumForRekey(codec, &errVacuum, db, dbIndex, NULL, 0);
      goto leave_rekey;
    }
  }
  else
  {
    /* Database encrypted and key specified, therefore re-encrypt database with new key */
    /* Keep read key, change write key to new key */
    rc = sqlite3mcRekeyPrepareSpareWrite(codec);
    if (rc != SQLITE_OK)
    {
      /* No cipher changed: Write cipher is still correkt, no restore necessary */
      err = "Rekeying failed. Out of memory.";
      goto leave_rekey;
    }
    codec->m_rekeyPending = 1;          /* from now on finalizing is necessary */
    rc = sqlite3mcSetupWriteCipher(codec, sqlite3mcGetCipherType(db), (char*)zKey, nKey, usesWal);
    if (rc == SQLITE_OK)
    {
      rc = sqlite3mcRekeyPrepareSpareRead(codec);
    }
    if (rc == SQLITE_OK)
    {
      int nPagesizeWriteCipher = sqlite3mcGetPageSizeWriteCipher(codec);
      if (nPagesizeWriteCipher <= 0 || nPagesize == nPagesizeWriteCipher)
      {
        int nReservedWriteCipher = sqlite3mcGetReservedWriteCipher(codec);
        if (nReserved != nReservedWriteCipher)
        {
          /* Use VACUUM to change the number of reserved bytes */
          err = NULL;
          sqlite3mcSetReadReserved(codec, nReserved);
          sqlite3mcSetWriteReserved(codec, nReservedWriteCipher);
          rc = sqlite3mcRunVacuumForRekey(codec, &errVacuum, db, dbIndex, NULL, nReservedWriteCipher);
          goto leave_rekey;
        }
      }
      else
      {
        /* Pagesize cannot be changed for an encrypted database */
        rc = SQLITE_ERROR;
        err = "Rekeying failed. Pagesize cannot be changed for an encrypted database.";
        /* Reset Write cipher */
        sqlite3mcRekeySetFinalCipher(rc, codec);
        goto leave_rekey;
      }
    }
    else
    {
      /* Setup of write cipher failed */
      err = "Rekeying failed. Setup of write cipher failed.";
      /* Reset Write cipher */
      sqlite3mcRekeySetFinalCipher(rc, codec);
      goto leave_rekey;
    }
  }

  /* Start transaction */
  rc = sqlite3BtreeBeginTrans(pBt, 1, 0);
  if (!rc)
  {
    int pageSize = sqlite3BtreeGetPageSize(pBt);
    Pgno nSkip = WX_PAGER_MJ_PGNO(pageSize);
    DbPage *pPage;
    Pgno n;
    /* Rewrite all pages using the new encryption key (if specified) */
    Pgno nPage;
    int nPageCount = -1;
    sqlite3PagerPagecount(pPager, &nPageCount);
    nPage = nPageCount;

    for (n = 1; rc == SQLITE_OK && n <= nPage; n++)
    {
      if (n == nSkip) continue;
      rc = sqlite3PagerGet(pPager, n, &pPage, 0);
      if (!rc)
      {
        rc = sqlite3PagerWrite(pPage);
        sqlite3PagerUnref(pPage);
      }
    }
  }

  if (rc == SQLITE_OK)
  {
    /* Commit transaction if all pages could be rewritten */
    rc = sqlite3BtreeCommit(pBt);
  }
  if (rc == SQLITE_OK)
  {
    rc = sqlite3mcRekeySetFinalCipher(rc, codec);   /* Read := Write */
  }
  else
  {
    /* Rollback in case of error */
    sqlite3mcRekeySetFinalCipher(rc, codec);        /* Write := Read */
    sqlite3BtreeRollback(pBt, SQLITE_OK, 0);
  }

leave_rekey:
  if (codec && codec->m_rekeyPending)
  {
    rc = sqlite3mcRekeySetFinalCipher(rc, codec);
  }

/*leave_final:*/
  if (rc == SQLITE_OK)
  {
    if (sqlite3mcHasWriteCipher(codec))
    {
      /* Enforce page size and number of reserved bytes per page */
      int pageSize = sqlite3mcGetPageSizeWriteCipher(codec);
      int reserved = sqlite3mcGetReservedWriteCipher(codec);
      mcAdjustBtree(pBt, pageSize, reserved, sqlite3mcGetLegacyWriteCipher(codec));
      sqlite3mcCodecSizeChange(codec, pageSize, reserved);
    }
    else
    {
      sqlite3mcSetIsEncrypted(codec, 0);
    }
  }
  else
  {
    if (btreeAdjusted)
    {
      mcRestoreBtree(pBt, nPagesize, nReserved, oldFixed, oldSecure);
    }
    if (!sqlite3mcHasReadCipher(codec))
    {
      sqlite3mcSetIsEncrypted(codec, 0);
    }
  }
  /* Reset reserved for read and write key */
  sqlite3mcSetReadReserved(codec, -1);
  sqlite3mcSetWriteReserved(codec, -1);

  if (!sqlite3mcIsEncrypted(codec))
  {
    /* Remove codec for unencrypted database */
    sqlite3mcSetCodec(db, zDbName, dbFileName, NULL);
  }
  if (rc != SQLITE_OK && sqlite3BtreeTxnState(pBt) == SQLITE_TXN_NONE)
  {
    /*
    ** A failed commit can leave a hot journal behind. Play it back now, while the
    ** original key and key salt are still held in memory. After the connection is
    ** closed the salt would be read from page 1, which may already be overwritten.
    ** The result is ignored: the error of the rekey is reported.
    */
    if (sqlite3BtreeBeginTrans(pBt, 0, 0) == SQLITE_OK)
    {
      sqlite3BtreeCommit(pBt);
    }
  }
  if (rc != SQLITE_OK)
  {
    if (err == NULL)
    {
      err = (errVacuum != NULL) ? errVacuum
                                : "Rekeying failed. Operation could not be completed; original key restored.";
    }
    sqlite3ErrorWithMsg(db, rc, "%s", err);
  }
  /* The VACUUM error message was allocated with sqlite3DbMalloc (possibly
  ** in a lookaside slot) and must be freed while db->mutex is held. */
  sqlite3DbFree(db, errVacuum);

  /* An OOM inside the VACUUM (e.g. in sqlite3VMPrintf of execSqlF) leaves
  ** db->mallocFailed set: every SQLite API clears it on exit via
  ** sqlite3ApiExit, otherwise the next statement fails with SQLITE_NOMEM
  ** and lookaside stays disabled. */
  if (db->mallocFailed)
  {
    if (rc != SQLITE_OK)
      rc = sqlite3ApiExit(db, rc);
    else
      sqlite3OomClear(db);
  }

  sqlite3_mutex_leave(db->mutex);
  return rc;
}

SQLITE_API int
sqlite3_rekey(sqlite3 *db, const void *zKey, int nKey)
{
  return sqlite3_rekey_v2(db, "main", zKey, nKey);
}
