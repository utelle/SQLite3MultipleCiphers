/*
** ckptcopytest.c - Checkpoint without decryption and re-encryption
**
** In WAL mode a checkpoint copies the encrypted WAL frames unchanged into the
** database file, as long as no rekey is in progress (see mcCkptCopyStart in
** sqlite3mc_vfs.c). The tests:
**
**   copy      Every page written by the checkpoint is the unchanged frame
**             from the WAL file (byte for byte; not checked if compiled with
**             SQLITE3MC_OMIT_CHECKPOINT_COPY); the database is intact and
**             has the expected content after reopening.
**   shim      A VFS above Multiple Ciphers writes from a buffer of its own:
**             the data are decrypted and encrypted again (safe way), the
**             result is the same.
**   rekey     Rekey in WAL mode (in place, same cipher scheme), with and
**             without automatic checkpoints during the rekey: the database
**             opens with the new key only and has the expected content.
**   tamper    A changed byte in a WAL frame (ciphers with authentication) is
**             detected: by the checkpoint or by the next read, never are
**             wrong data returned.
**   damage    A damaged WAL frame (ciphers with authentication) makes the
**             checkpoint fail; it does not replace the good page in the
**             database file, and the connection does not accept further
**             transactions (they would get lost in the WAL recovery).
**   plain     Unencrypted database in WAL mode: not affected.
**
** Usage: ckptcopytest [cipher]
*/

/* Built standalone, or as part of the combined test program testsuite.c,
** which includes sqlite3mc.c only once for all tests */
#ifndef SQLITE3MC_TESTSUITE
#include "sqlite3mc.c"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int ckFailures = 0;
static int ckChecks = 0;

#define CHECK(cond, ...) \
  do { ++ckChecks; if (!(cond)) { ++ckFailures; printf("    [FAIL] "); printf(__VA_ARGS__); printf("\n"); } } while (0)

#define CK_KEY1 "raw:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
#define CK_KEY2 "raw:ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"

typedef struct CkCipher
{
  const char* name;      /* cipher scheme */
  const char* config;    /* further pragmas */
  int raw;               /* raw keys possible (32-byte key) */
  int authenticated;     /* MAC: damaged pages are detected */
  int pageSizeFixed;     /* legacy formats: page size fixed by the format */
} CkCipher;

static const CkCipher ckCiphers[] =
{
  { "chacha20",  "",                                 1, 1, 0 },
  { "chacha20",  "PRAGMA legacy=1;",                 1, 1, 1 },
  { "aegis",     "",                                 1, 1, 0 },
  { "ascon128",  "",                                 1, 1, 0 },
  { "aes256gcm", "",                                 1, 1, 0 },
  { "aes256gcm", "PRAGMA algorithm='xaes-256-gcm';", 1, 1, 0 },
  { "sqlcipher", "",                                 1, 1, 0 },
  { "sqlcipher", "PRAGMA legacy=1;",                 1, 0, 1 },
  { "aes128cbc", "",                                 0, 0, 0 },
  { "aes256cbc", "",                                 0, 0, 0 },
  { "rc4",       "",                                 0, 0, 0 },
};
#define CK_NCIPHERS ((int) (sizeof(ckCiphers) / sizeof(ckCiphers[0])))

static const int ckPageSizes[] = { 512, 4096, 65536 };

/*
** VFS above Multiple Ciphers: writes to the main database from a copy
*/
typedef struct CkShimFile
{
  sqlite3_file base;
  int isMainDb;
  sqlite3_file* real;
} CkShimFile;

static sqlite3_vfs ckShimVfs;
static sqlite3_vfs* ckShimBelow;
static int ckShimCopies = 0;    /* number of writes from a copy */

#define CK_REAL(f) (((CkShimFile*) (f))->real)

static int ckShimClose(sqlite3_file* f) { return (CK_REAL(f)->pMethods != NULL) ? CK_REAL(f)->pMethods->xClose(CK_REAL(f)) : SQLITE_OK; }
static int ckShimRead(sqlite3_file* f, void* b, int n, sqlite3_int64 o) { return CK_REAL(f)->pMethods->xRead(CK_REAL(f), b, n, o); }
static int ckShimWrite(sqlite3_file* f, const void* b, int n, sqlite3_int64 o)
{
  if (((CkShimFile*) f)->isMainDb)
  {
    int rc;
    void* copy = sqlite3_malloc(n);
    if (copy == NULL) return SQLITE_NOMEM;
    memcpy(copy, b, n);
    ++ckShimCopies;
    rc = CK_REAL(f)->pMethods->xWrite(CK_REAL(f), copy, n, o);
    sqlite3_free(copy);
    return rc;
  }
  return CK_REAL(f)->pMethods->xWrite(CK_REAL(f), b, n, o);
}
static int ckShimTruncate(sqlite3_file* f, sqlite3_int64 s) { return CK_REAL(f)->pMethods->xTruncate(CK_REAL(f), s); }
static int ckShimSync(sqlite3_file* f, int fl) { return CK_REAL(f)->pMethods->xSync(CK_REAL(f), fl); }
static int ckShimFileSize(sqlite3_file* f, sqlite3_int64* s) { return CK_REAL(f)->pMethods->xFileSize(CK_REAL(f), s); }
static int ckShimLock(sqlite3_file* f, int l) { return CK_REAL(f)->pMethods->xLock(CK_REAL(f), l); }
static int ckShimUnlock(sqlite3_file* f, int l) { return CK_REAL(f)->pMethods->xUnlock(CK_REAL(f), l); }
static int ckShimCheckReserved(sqlite3_file* f, int* r) { return CK_REAL(f)->pMethods->xCheckReservedLock(CK_REAL(f), r); }
static int ckShimFileControl(sqlite3_file* f, int op, void* a) { return CK_REAL(f)->pMethods->xFileControl(CK_REAL(f), op, a); }
static int ckShimSectorSize(sqlite3_file* f) { return CK_REAL(f)->pMethods->xSectorSize(CK_REAL(f)); }
static int ckShimDevChar(sqlite3_file* f) { return CK_REAL(f)->pMethods->xDeviceCharacteristics(CK_REAL(f)); }
static int ckShimShmMap(sqlite3_file* f, int i, int sz, int ext, void volatile** pp) { return CK_REAL(f)->pMethods->xShmMap(CK_REAL(f), i, sz, ext, pp); }
static int ckShimShmLock(sqlite3_file* f, int o, int n, int fl) { return CK_REAL(f)->pMethods->xShmLock(CK_REAL(f), o, n, fl); }
static void ckShimShmBarrier(sqlite3_file* f) { CK_REAL(f)->pMethods->xShmBarrier(CK_REAL(f)); }
static int ckShimShmUnmap(sqlite3_file* f, int d) { return CK_REAL(f)->pMethods->xShmUnmap(CK_REAL(f), d); }

static const sqlite3_io_methods ckShimMethods =
{
  2, ckShimClose, ckShimRead, ckShimWrite, ckShimTruncate, ckShimSync, ckShimFileSize,
  ckShimLock, ckShimUnlock, ckShimCheckReserved, ckShimFileControl, ckShimSectorSize, ckShimDevChar,
  ckShimShmMap, ckShimShmLock, ckShimShmBarrier, ckShimShmUnmap
};

static int ckShimOpen(sqlite3_vfs* v, const char* zName, sqlite3_file* f, int flags, int* outFlags)
{
  CkShimFile* p = (CkShimFile*) f;
  int rc;
  p->real = (sqlite3_file*) &p[1];
  p->base.pMethods = NULL;
  p->isMainDb = (flags & SQLITE_OPEN_MAIN_DB) != 0;
  rc = ckShimBelow->xOpen(ckShimBelow, zName, p->real, flags, outFlags);
  if (p->real->pMethods != NULL) p->base.pMethods = &ckShimMethods;
  return rc;
}
static int ckShimDelete(sqlite3_vfs* v, const char* z, int s) { return ckShimBelow->xDelete(ckShimBelow, z, s); }
static int ckShimAccess(sqlite3_vfs* v, const char* z, int fl, int* r) { return ckShimBelow->xAccess(ckShimBelow, z, fl, r); }
static int ckShimFullPathname(sqlite3_vfs* v, const char* z, int n, char* o) { return ckShimBelow->xFullPathname(ckShimBelow, z, n, o); }
static int ckShimRandomness(sqlite3_vfs* v, int n, char* z) { return ckShimBelow->xRandomness(ckShimBelow, n, z); }
static int ckShimSleep(sqlite3_vfs* v, int us) { return ckShimBelow->xSleep(ckShimBelow, us); }
static int ckShimCurrentTime(sqlite3_vfs* v, double* t) { return ckShimBelow->xCurrentTime(ckShimBelow, t); }
static int ckShimGetLastError(sqlite3_vfs* v, int n, char* z) { return ckShimBelow->xGetLastError(ckShimBelow, n, z); }

static int ckShimRegister(void)
{
  ckShimBelow = sqlite3_vfs_find(NULL);   /* the Multiple Ciphers VFS */
  if (ckShimBelow == NULL) return SQLITE_ERROR;
  memset(&ckShimVfs, 0, sizeof(ckShimVfs));
  ckShimVfs.iVersion = 1;
  ckShimVfs.szOsFile = (int) sizeof(CkShimFile) + ckShimBelow->szOsFile;
  ckShimVfs.mxPathname = ckShimBelow->mxPathname;
  ckShimVfs.zName = "ckcopyshim";
  ckShimVfs.xOpen = ckShimOpen;
  ckShimVfs.xDelete = ckShimDelete;
  ckShimVfs.xAccess = ckShimAccess;
  ckShimVfs.xFullPathname = ckShimFullPathname;
  ckShimVfs.xRandomness = ckShimRandomness;
  ckShimVfs.xSleep = ckShimSleep;
  ckShimVfs.xCurrentTime = ckShimCurrentTime;
  ckShimVfs.xGetLastError = ckShimGetLastError;
  return sqlite3_vfs_register(&ckShimVfs, 0);
}

/*
** Helpers
*/
static void ckRemove(const char* zName)
{
  static const char* suffixes[] = { "", "-journal", "-wal", "-shm" };
  char path[256];
  size_t i;
  for (i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++)
  {
    sqlite3_snprintf(sizeof(path), path, "%s%s", zName, suffixes[i]);
    remove(path);
  }
}

static int ckExec(sqlite3* db, const char* sql)
{
  char* err = NULL;
  int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
  sqlite3_free(err);
  return rc;
}

static int ckOpen(sqlite3** pDb, const char* zName, const char* zVfs, const CkCipher* c, int keyNo, int pageSize)
{
  char sql[512];
  int rc = sqlite3_open_v2(zName, pDb, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, zVfs);
  if (rc != SQLITE_OK) return rc;
  if (c != NULL)
  {
    sqlite3_snprintf(sizeof(sql), sql, "PRAGMA cipher='%s'; %s PRAGMA key='%s';",
                     c->name, c->config, (c->raw) ? ((keyNo == 1) ? CK_KEY1 : CK_KEY2) : ((keyNo == 1) ? "pass1" : "pass2"));
    rc = ckExec(*pDb, sql);
  }
  if (rc == SQLITE_OK && pageSize > 0)
  {
    sqlite3_snprintf(sizeof(sql), sql, "PRAGMA page_size=%d;", pageSize);
    rc = ckExec(*pDb, sql);
  }
  if (rc == SQLITE_OK)
  {
    rc = ckExec(*pDb, "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA cache_size=20;");
  }
  return rc;
}

/* Deterministic content: n rows, about a quarter with overflow pages */
static int ckFill(sqlite3* db, int n, int seed)
{
  char sql[256];
  int rc = ckExec(db, "CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY, a INTEGER, b BLOB); CREATE INDEX IF NOT EXISTS ta ON t(a);");
  if (rc != SQLITE_OK) return rc;
  sqlite3_snprintf(sizeof(sql), sql,
    "WITH RECURSIVE r(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM r WHERE i<%d) "
    "INSERT OR REPLACE INTO t SELECT i, (i*7919+%d)%%100003, "
    "zeroblob(CASE WHEN i%%4=0 THEN 3000 ELSE 150 END) FROM r;", n, seed);
  rc = ckExec(db, sql);
  if (rc == SQLITE_OK)
  {
    sqlite3_snprintf(sizeof(sql), sql, "UPDATE t SET b=CAST(printf('%%0*d', length(b), a+%d) AS BLOB) WHERE id%%3<>0; DELETE FROM t WHERE id%%11=0;", seed);
    rc = ckExec(db, sql);
  }
  return rc;
}

/* Checksum over the content; returns 0 on error */
static sqlite3_uint64 ckDigest(sqlite3* db)
{
  sqlite3_stmt* st;
  sqlite3_uint64 h = 1469598103934665603ULL;
  int rc = sqlite3_prepare_v2(db, "SELECT id, a, b FROM t ORDER BY id", -1, &st, NULL);
  if (rc != SQLITE_OK) return 0;
  while ((rc = sqlite3_step(st)) == SQLITE_ROW)
  {
    const unsigned char* b = (const unsigned char*) sqlite3_column_blob(st, 2);
    int nb = sqlite3_column_bytes(st, 2), k;
    h = (h ^ (sqlite3_uint64) sqlite3_column_int64(st, 0)) * 1099511628211ULL;
    h = (h ^ (sqlite3_uint64) sqlite3_column_int64(st, 1)) * 1099511628211ULL;
    for (k = 0; k < nb; k++) h = (h ^ b[k]) * 1099511628211ULL;
  }
  sqlite3_finalize(st);
  return (rc == SQLITE_DONE) ? (h | 1) : 0;
}

static int ckIntegrityOk(sqlite3* db)
{
  sqlite3_stmt* st;
  int ok = 0;
  if (sqlite3_prepare_v2(db, "PRAGMA integrity_check", -1, &st, NULL) != SQLITE_OK) return 0;
  if (sqlite3_step(st) == SQLITE_ROW)
  {
    const char* z = (const char*) sqlite3_column_text(st, 0);
    ok = (z != NULL && strcmp(z, "ok") == 0);
    if (ok && sqlite3_step(st) != SQLITE_DONE) ok = 0;
  }
  sqlite3_finalize(st);
  return ok;
}

static unsigned char* ckReadFile(const char* zName, long* pSize)
{
  FILE* f = fopen(zName, "rb");
  unsigned char* buf = NULL;
  long n;
  *pSize = 0;
  if (f == NULL) return NULL;
  fseek(f, 0, SEEK_END);
  n = ftell(f);
  fseek(f, 0, SEEK_SET);
  buf = (unsigned char*) malloc(n > 0 ? n : 1);
  if (buf != NULL && fread(buf, 1, n, f) != (size_t) n) { free(buf); buf = NULL; }
  fclose(f);
  if (buf != NULL) *pSize = n;
  return buf;
}

static unsigned int ckGet4(const unsigned char* p)
{
  return ((unsigned int) p[0] << 24) | ((unsigned int) p[1] << 16) | ((unsigned int) p[2] << 8) | p[3];
}

/*
** Compares the latest frame of every page in the WAL with the page in the
** database file. Returns the number of pages, *pEqual the number of equal ones.
*/
static int ckCompareFrames(const char* zDb, int* pEqual)
{
  char zWal[256];
  long nWal, nDb, off;
  unsigned char* wal;
  unsigned char* dbf;
  int pageSize, nPages = 0, nEqual = 0;
  long* last;
  unsigned int maxPgno = 0, pg;
  *pEqual = 0;
  sqlite3_snprintf(sizeof(zWal), zWal, "%s-wal", zDb);
  wal = ckReadFile(zWal, &nWal);
  dbf = ckReadFile(zDb, &nDb);
  if (wal == NULL || dbf == NULL || nWal < 32)
  {
    free(wal); free(dbf);
    return -1;
  }
  pageSize = (int) ckGet4(wal + 8);
  if (pageSize == 1) pageSize = 65536;
  for (off = 32; off + 24 + pageSize <= nWal; off += 24 + pageSize)
  {
    if (ckGet4(wal + off) > maxPgno) maxPgno = ckGet4(wal + off);
  }
  last = (long*) calloc(maxPgno + 1, sizeof(long));
  for (off = 32; last != NULL && off + 24 + pageSize <= nWal; off += 24 + pageSize)
  {
    last[ckGet4(wal + off)] = off + 24;
  }
  for (pg = 1; last != NULL && pg <= maxPgno; pg++)
  {
    if (last[pg] == 0) continue;
    ++nPages;
    if ((long) pg * pageSize <= nDb && memcmp(wal + last[pg], dbf + (long) (pg - 1) * pageSize, pageSize) == 0)
    {
      ++nEqual;
    }
  }
  free(last); free(wal); free(dbf);
  *pEqual = nEqual;
  return nPages;
}

/*
** Tests
*/

/* copy / shim: content and (without shim) unchanged frames */
static void ckTestCopy(const CkCipher* c, int pageSize, int useShim)
{
  const char* zName = "ckptcopytest.db";
  const char* zVfs = useShim ? ckShimVfs.zName : NULL;
  sqlite3* db = NULL;
  sqlite3_uint64 digest;
  int nPages, nEqual, rc, copies = ckShimCopies;

  ckRemove(zName);
  rc = ckOpen(&db, zName, zVfs, c, 1, c->pageSizeFixed ? 0 : pageSize);
  if (rc == SQLITE_OK) rc = ckFill(db, 600, 1);
  if (rc == SQLITE_OK) rc = ckExec(db, "PRAGMA wal_checkpoint(TRUNCATE);");
  if (rc == SQLITE_OK) rc = ckFill(db, 900, 2);     /* second round: pages changed again in the WAL */
  digest = ckDigest(db);
  CHECK(rc == SQLITE_OK && digest != 0, "%s%s/%d%s: setup failed (%d: %s)", c->name, c->config, pageSize, useShim ? " shim" : "", rc, sqlite3_errmsg(db));
  rc = ckExec(db, "PRAGMA wal_checkpoint(PASSIVE);");
  CHECK(rc == SQLITE_OK, "%s%s/%d%s: checkpoint failed (%d)", c->name, c->config, pageSize, useShim ? " shim" : "", rc);

  nPages = ckCompareFrames(zName, &nEqual);
#ifndef SQLITE3MC_OMIT_CHECKPOINT_COPY
  if (!useShim)
  {
    /* Copied unchanged: every page equal to its latest frame */
    CHECK(nPages > 10 && nEqual == nPages, "%s%s/%d: %d of %d pages equal to their WAL frame",
          c->name, c->config, pageSize, nEqual, nPages);
  }
#endif
  if (useShim)
  {
    CHECK(ckShimCopies > copies, "%s%s/%d shim: no write through the shim", c->name, c->config, pageSize);
    CHECK(nPages > 10, "%s%s/%d shim: no frames (%d)", c->name, c->config, pageSize, nPages);
  }
  rc = ckExec(db, "PRAGMA wal_checkpoint(TRUNCATE);");
  CHECK(rc == SQLITE_OK, "%s%s/%d%s: checkpoint truncate failed (%d)", c->name, c->config, pageSize, useShim ? " shim" : "", rc);
  sqlite3_close(db);

  /* New connection: everything read from the database file */
  db = NULL;
  rc = ckOpen(&db, zName, zVfs, c, 1, 0);
  CHECK(rc == SQLITE_OK && ckIntegrityOk(db) && ckDigest(db) == digest,
        "%s%s/%d%s: content after reopening differs (%d)", c->name, c->config, pageSize, useShim ? " shim" : "", rc);
  sqlite3_close(db);
  ckRemove(zName);
}

/* rekey in WAL mode; autoCkpt: automatic checkpoints during the rekey */
static void ckTestRekey(const CkCipher* c, int autoCkpt)
{
  const char* zName = "ckptcopytest.db";
  sqlite3* db = NULL;
  sqlite3_uint64 digest;
  const char* key2 = (c->raw) ? CK_KEY2 : "pass2";
  int rc;

  ckRemove(zName);
  rc = ckOpen(&db, zName, NULL, c, 1, 0);
  if (rc == SQLITE_OK) rc = ckFill(db, 500, 3);
  if (rc == SQLITE_OK && autoCkpt) rc = ckExec(db, "PRAGMA wal_autocheckpoint=5;");
  digest = ckDigest(db);
  if (rc == SQLITE_OK) rc = sqlite3_rekey(db, key2, (int) strlen(key2));
  CHECK(rc == SQLITE_OK, "%s%s rekey%s: rekey failed (%d: %s)", c->name, c->config, autoCkpt ? " auto" : "", rc, sqlite3_errmsg(db));
  if (rc == SQLITE_OK) rc = ckFill(db, 520, 4);   /* write with the new key */
  digest = ckDigest(db);
  if (rc == SQLITE_OK) rc = ckExec(db, "PRAGMA wal_checkpoint(TRUNCATE);");
  CHECK(rc == SQLITE_OK && digest != 0, "%s%s rekey%s: writing after rekey failed (%d)", c->name, c->config, autoCkpt ? " auto" : "", rc);
  sqlite3_close(db);

  db = NULL;
  rc = ckOpen(&db, zName, NULL, c, 2, 0);
  CHECK(rc == SQLITE_OK && ckIntegrityOk(db) && ckDigest(db) == digest,
        "%s%s rekey%s: new key: content differs (%d)", c->name, c->config, autoCkpt ? " auto" : "", rc);
  sqlite3_close(db);
  db = NULL;
  rc = ckOpen(&db, zName, NULL, c, 1, 0);
  CHECK(rc != SQLITE_OK || ckDigest(db) == 0, "%s%s rekey%s: old key still opens the database", c->name, c->config, autoCkpt ? " auto" : "");
  sqlite3_close(db);
  ckRemove(zName);
}

/* tamper: one byte of a WAL frame changed after the frame was written */
static void ckTestTamper(const CkCipher* c, int useShim)
{
  const char* zName = "ckptcopytest.db";
  const char* zVfs = useShim ? ckShimVfs.zName : NULL;
  char zWal[256];
  sqlite3* db = NULL;
  sqlite3_uint64 digest;
  int rc, rcCkpt, pageSize, detected = 0;
  long nWal, off, target = 0;
  unsigned char* wal;

  ckRemove(zName);
  rc = ckOpen(&db, zName, zVfs, c, 1, c->pageSizeFixed ? 0 : 4096);
  if (rc == SQLITE_OK) rc = ckFill(db, 600, 5);
  digest = ckDigest(db);
  CHECK(rc == SQLITE_OK && digest != 0, "%s%s tamper: setup failed (%d)", c->name, c->config, rc);

  /* Change a byte in the middle of the latest frame of a page other than page 1 */
  sqlite3_snprintf(sizeof(zWal), zWal, "%s-wal", zName);
  wal = ckReadFile(zWal, &nWal);
  if (wal != NULL && nWal > 32)
  {
    pageSize = (int) ckGet4(wal + 8);
    if (pageSize == 1) pageSize = 65536;
    for (off = 32; off + 24 + pageSize <= nWal; off += 24 + pageSize)
    {
      if (ckGet4(wal + off) == 2) target = off + 24 + pageSize / 2;
    }
  }
  free(wal);
  CHECK(target > 0, "%s%s tamper: no frame of page 2", c->name, c->config);
  if (target > 0)
  {
    FILE* f = fopen(zWal, "r+b");
    int ch;
    fseek(f, target, SEEK_SET);
    ch = fgetc(f);
    fseek(f, target, SEEK_SET);
    fputc(ch ^ 0x01, f);
    fclose(f);
  }

  /* The connection keeps its WAL index: the frame checksums are not checked again */
  rcCkpt = ckExec(db, "PRAGMA wal_checkpoint(TRUNCATE);");
  if (rcCkpt != SQLITE_OK) detected = 1;
  sqlite3_close(db);

  db = NULL;
  rc = ckOpen(&db, zName, zVfs, c, 1, 0);
  if (rc != SQLITE_OK || !ckIntegrityOk(db) || ckDigest(db) == 0) detected = 1;
  else if (c->authenticated && rcCkpt == SQLITE_OK)
  {
    /* (After a failed checkpoint the WAL recovery drops the frame with the wrong
    ** checksum and all following ones: an earlier state is correct then.) */
    CHECK(ckDigest(db) == digest, "%s%s tamper%s: wrong data returned", c->name, c->config, useShim ? " shim" : "");
  }
  if (c->authenticated)
  {
    CHECK(detected, "%s%s tamper%s: changed frame not detected (checkpoint rc=%d)", c->name, c->config, useShim ? " shim" : "", rcCkpt);
  }
  sqlite3_close(db);
  ckRemove(zName);
}

/* damage: a damaged frame must not replace the good page in the database file */
static void ckTestDamage(const CkCipher* c, int pageSize, int useShim)
{
  const char* zName = "ckptcopytest.db";
  const char* zVfs = useShim ? ckShimVfs.zName : NULL;
  const char* zShim = useShim ? " shim" : "";
  sqlite3* db = NULL;
  sqlite3_uint64 digest = 0;
  unsigned char* before;
  unsigned char* after;
  long nBefore, nAfter;
  FILE* f;
  int rc;

  if (!c->authenticated) return;
  ckRemove(zName);
  rc = ckOpen(&db, zName, zVfs, c, 1, c->pageSizeFixed ? 0 : pageSize);
  if (rc == SQLITE_OK) rc = ckFill(db, 600, 7);
  if (rc == SQLITE_OK) rc = ckExec(db, "PRAGMA wal_checkpoint(TRUNCATE);");
  if (rc == SQLITE_OK) digest = ckDigest(db);
  before = ckReadFile(zName, &nBefore);
  /* One frame in the WAL: the new version of one page */
  if (rc == SQLITE_OK) rc = ckExec(db, "UPDATE t SET b=zeroblob(length(b)) WHERE id=1;");
  CHECK(rc == SQLITE_OK && digest != 0 && before != NULL, "%s%s/%d damage%s: setup failed (%d)", c->name, c->config, pageSize, zShim, rc);

  f = fopen("ckptcopytest.db-wal", "r+b");
  CHECK(f != NULL, "%s%s/%d damage%s: no WAL file", c->name, c->config, pageSize, zShim);
  if (f != NULL)
  {
    int ch;
    fseek(f, 32 + 24 + 200, SEEK_SET);
    ch = fgetc(f);
    fseek(f, 32 + 24 + 200, SEEK_SET);
    fputc(ch ^ 0x01, f);
    fclose(f);
  }

  rc = ckExec(db, "PRAGMA wal_checkpoint(TRUNCATE);");
  CHECK(rc != SQLITE_OK, "%s%s/%d damage%s: checkpoint does not fail", c->name, c->config, pageSize, zShim);
  after = ckReadFile(zName, &nAfter);
  CHECK(before != NULL && after != NULL && nBefore == nAfter && memcmp(before, after, nBefore) == 0,
        "%s%s/%d damage%s: database file changed", c->name, c->config, pageSize, zShim);
  free(before); free(after);
  rc = ckExec(db, "INSERT INTO t VALUES(100000, 1, 'x');");
  CHECK(rc != SQLITE_OK, "%s%s/%d damage%s: transaction accepted after the failed checkpoint", c->name, c->config, pageSize, zShim);
  sqlite3_close(db);

  /* The WAL recovery ignores the damaged frame: last good version */
  db = NULL;
  rc = ckOpen(&db, zName, zVfs, c, 1, 0);
  CHECK(rc == SQLITE_OK && ckIntegrityOk(db) && ckDigest(db) == digest,
        "%s%s/%d damage%s: last good version lost (%d)", c->name, c->config, pageSize, zShim, rc);
  sqlite3_close(db);
  ckRemove(zName);
}

/* plain: unencrypted database in WAL mode */
static void ckTestPlain(void)
{
  const char* zName = "ckptcopytest.db";
  sqlite3* db = NULL;
  sqlite3_uint64 digest;
  int rc;
  ckRemove(zName);
  rc = ckOpen(&db, zName, NULL, NULL, 0, 4096);
  if (rc == SQLITE_OK) rc = ckFill(db, 600, 6);
  digest = ckDigest(db);
  if (rc == SQLITE_OK) rc = ckExec(db, "PRAGMA wal_checkpoint(TRUNCATE);");
  sqlite3_close(db);
  db = NULL;
  if (rc == SQLITE_OK) rc = ckOpen(&db, zName, NULL, NULL, 0, 0);
  CHECK(rc == SQLITE_OK && ckIntegrityOk(db) && ckDigest(db) == digest, "plain: content differs (%d)", rc);
  sqlite3_close(db);
  ckRemove(zName);
}

int main(int argc, char** argv)
{
  const char* only = (argc > 1) ? argv[1] : NULL;
  int i, k;

  sqlite3_initialize();
  if (ckShimRegister() != SQLITE_OK)
  {
    printf("FAILED: shim VFS not registered\n");
    return 1;
  }
  for (i = 0; i < CK_NCIPHERS; i++)
  {
    const CkCipher* c = &ckCiphers[i];
    if (only != NULL && strcmp(only, c->name) != 0) continue;
    printf("  %-10s %-34s", c->name, c->config);
    fflush(stdout);
    for (k = 0; k < (int) (sizeof(ckPageSizes) / sizeof(ckPageSizes[0])); k++)
    {
      if (c->pageSizeFixed && k > 0) break;
      ckTestCopy(c, ckPageSizes[k], 0);
      ckTestCopy(c, ckPageSizes[k], 1);
      ckTestDamage(c, ckPageSizes[k], 0);
      ckTestDamage(c, ckPageSizes[k], 1);
    }
    ckTestRekey(c, 0);
    ckTestRekey(c, 1);
    ckTestTamper(c, 0);
    ckTestTamper(c, 1);
    printf(" done\n");
  }
  ckTestPlain();
  printf("%d checks, %d failures\n", ckChecks, ckFailures);
  printf("%s: %d failure(s)\n", ckFailures ? "FAILED" : "OK", ckFailures);
  sqlite3_shutdown();
  return ckFailures ? 1 : 0;
}

/* Macros of this test, removed for the next test in testsuite.c */
#undef CHECK
#undef CK_KEY1
#undef CK_KEY2
#undef CK_NCIPHERS
#undef CK_REAL
