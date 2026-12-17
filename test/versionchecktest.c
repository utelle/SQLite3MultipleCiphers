/*
** Tests for the version check of page 1.
**
** In rollback journal mode SQLite reads the 16 bytes at offset 24 of page 1 at
** the start of every read transaction to find out whether another connection
** changed the database. For ciphers with a random nonce (or IV) in the reserved
** bytes of every page the VFS remembers the reserved bytes of page 1 together
** with the decrypted bytes 24..39 and, as long as the reserved bytes are
** unchanged, answers the check without authenticating and decrypting page 1
** again (see mcReadVersionCheck in sqlite3mc_vfs.c).
**
**   change    changes made by another connection (commit, rollback, a series
**             of updates) and by the connection itself are seen; the values
**             are remembered for the ciphers concerned, and only for them.
**   content   page 1 modified behind the reserved bytes: the connection keeps
**             its cache (same result as for an older copy of the file), but a
**             new connection and a reread of page 1 report the modification.
**   trailer   modified reserved bytes of page 1 are detected at once.
**   replay    an older copy of the database file written over the file is
**             seen like a change by another connection.
**   rekey     after a rekey (same and different cipher) the connection reads
**             correctly, and a connection with the old key fails.
**
** Usage: versionchecktest [cipher]
**   cipher  only the configurations of this cipher (default: all)
*/

/* Built standalone, or as part of the combined test program testsuite.c,
** which includes sqlite3mc.c only once for all tests */
#ifndef SQLITE3MC_TESTSUITE
#include "sqlite3mc.c"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int vcFailures = 0;
static int vcChecks = 0;

#define CHECK(cond, ...) \
  do { ++vcChecks; if (!(cond)) { ++vcFailures; printf("    [FAIL] "); printf(__VA_ARGS__); printf("\n"); } } while (0)

typedef struct VcConfig
{
  const char* name;      /* name of the configuration */
  const char* cipher;    /* name of the cipher */
  const char* pragmas;   /* additional cipher pragmas, executed before the key */
  int remembered;        /* the VFS remembers the version check values */
  int hasMac;            /* modifications of the page content are detected */
} VcConfig;

static const VcConfig vcConfigs[] =
{
  { "chacha20",         "chacha20",  "",                                1, 1 },
  { "chacha20-legacy",  "chacha20",  "PRAGMA legacy=1;",                1, 1 },
  { "aegis",            "aegis",     "",                                1, 1 },
  { "ascon128",         "ascon128",  "",                                1, 1 },
  { "aes256gcm",        "aes256gcm", "PRAGMA kdf_iter=1000;",           1, 1 },
  { "aes256gcm-xaes",   "aes256gcm", "PRAGMA algorithm=2;PRAGMA kdf_iter=1000;", 1, 1 },
  { "sqlcipher",        "sqlcipher", "PRAGMA kdf_iter=1000;",           1, 1 },
  { "sqlcipher-v1",     "sqlcipher", "PRAGMA legacy=1;PRAGMA kdf_iter=1000;", 1, 0 },
  { "aes256cbc",        "aes256cbc", "",                                0, 0 },
};
#define VC_CONFIG_COUNT ((int) (sizeof(vcConfigs) / sizeof(vcConfigs[0])))

static const char* vcDbName = "versionchecktest.db3";
static int vcPageSize = 0;  /* page size requested for the database of the current test */

static int vcExec(sqlite3* db, const char* sql)
{
  return sqlite3_exec(db, sql, NULL, NULL, NULL);
}

static void vcRemoveDb(void)
{
  char name[64];
  remove(vcDbName);
  sqlite3_snprintf(sizeof(name), name, "%s-journal", vcDbName); remove(name);
  sqlite3_snprintf(sizeof(name), name, "%s-wal", vcDbName); remove(name);
  sqlite3_snprintf(sizeof(name), name, "%s-shm", vcDbName); remove(name);
}

static sqlite3* vcOpen(const VcConfig* cfg, const char* key)
{
  sqlite3* db = NULL;
  char sql[200];
  if (sqlite3_open(vcDbName, &db) != SQLITE_OK)
  {
    sqlite3_close(db);
    return NULL;
  }
  sqlite3_snprintf(sizeof(sql), sql, "PRAGMA cipher='%s';%s", cfg->cipher, cfg->pragmas);
  vcExec(db, sql);
  if (strstr(cfg->pragmas, "legacy=1") != NULL && strcmp(cfg->cipher, "chacha20") == 0 && vcPageSize > 0)
  {
    /* chacha20 in legacy mode (sqleet) can't read the page size from page 1 */
    sqlite3_snprintf(sizeof(sql), sql, "PRAGMA legacy_page_size=%d", vcPageSize);
    vcExec(db, sql);
  }
  sqlite3_snprintf(sizeof(sql), sql, "PRAGMA key='%q'", key);
  vcExec(db, sql);
  return db;
}

/* Value of row 1; on error the negative SQLite result code */
static int vcValue(sqlite3* db)
{
  sqlite3_stmt* stmt = NULL;
  int rc = sqlite3_prepare_v2(db, "SELECT x FROM t WHERE id=1", -1, &stmt, NULL);
  int value;
  if (rc != SQLITE_OK)
  {
    return -(rc & 0xff);
  }
  rc = sqlite3_step(stmt);
  value = (rc == SQLITE_ROW) ? sqlite3_column_int(stmt, 0) : -(rc & 0xff);
  rc = sqlite3_finalize(stmt);
  return (value >= 0 && rc != SQLITE_OK) ? -(rc & 0xff) : value;
}

static int vcSetValue(sqlite3* db, int value)
{
  char sql[64];
  sqlite3_snprintf(sizeof(sql), sql, "UPDATE t SET x=%d WHERE id=1", value);
  return vcExec(db, sql);
}

/* Remembered reserved bytes of the main database file of the connection */
static int vcRemembered(sqlite3* db)
{
  sqlite3_file* pFile = NULL;
  if (sqlite3_file_control(db, "main", SQLITE_FCNTL_FILE_POINTER, &pFile) != SQLITE_OK || pFile == NULL)
  {
    return -1;
  }
  return ((sqlite3mc_file*) pFile)->verTrailerLen;
}

/* Number of reserved bytes per page of the database */
static int vcReserved(sqlite3* db)
{
  sqlite3_file* pFile = NULL;
  Codec* codec;
  if (sqlite3_file_control(db, "main", SQLITE_FCNTL_FILE_POINTER, &pFile) != SQLITE_OK || pFile == NULL)
  {
    return -1;
  }
  codec = ((sqlite3mc_file*) pFile)->codec;
  return (codec != NULL) ? sqlite3mcGetReservedReadCipher(codec) : 0;
}

/* Read or write raw bytes of the database file */
static int vcRaw(int write, long offset, unsigned char* data, int len)
{
  FILE* f = fopen(vcDbName, write ? "r+b" : "rb");
  int ok = 0;
  if (f != NULL)
  {
    if (fseek(f, offset, SEEK_SET) == 0)
    {
      ok = write ? (fwrite(data, 1, len, f) == (size_t) len) : (fread(data, 1, len, f) == (size_t) len);
    }
    fclose(f);
  }
  return ok;
}

static unsigned char* vcReadFile(long* pSize)
{
  FILE* f = fopen(vcDbName, "rb");
  unsigned char* data = NULL;
  long size;
  *pSize = 0;
  if (f == NULL) return NULL;
  fseek(f, 0, SEEK_END);
  size = ftell(f);
  fseek(f, 0, SEEK_SET);
  data = (unsigned char*) malloc(size > 0 ? size : 1);
  if (data != NULL && fread(data, 1, size, f) != (size_t) size)
  {
    free(data);
    data = NULL;
  }
  fclose(f);
  if (data != NULL) *pSize = size;
  return data;
}

static int vcWriteFile(const unsigned char* data, long size)
{
  FILE* f = fopen(vcDbName, "r+b");
  int ok = 0;
  if (f != NULL)
  {
    ok = (fwrite(data, 1, size, f) == (size_t) size);
    fclose(f);
  }
  return ok;
}

static int vcGetPageSize(sqlite3* db)
{
  sqlite3_stmt* stmt = NULL;
  int pageSize = 0;
  if (sqlite3_prepare_v2(db, "PRAGMA page_size", -1, &stmt, NULL) == SQLITE_OK && sqlite3_step(stmt) == SQLITE_ROW)
  {
    pageSize = sqlite3_column_int(stmt, 0);
  }
  sqlite3_finalize(stmt);
  return pageSize;
}

/* Create the database and open the connections a and b on it */
static int vcSetup(const VcConfig* cfg, int pageSize, sqlite3** pa, sqlite3** pb)
{
  char sql[64];
  sqlite3* a;
  vcRemoveDb();
  *pa = *pb = NULL;
  vcPageSize = pageSize;
  a = vcOpen(cfg, "versionchecktest");
  if (a == NULL) return 0;
  /* chacha20 in legacy mode (sqleet) can't read the page size from page 1 */
  sqlite3_snprintf(sizeof(sql), sql, "PRAGMA page_size=%d", pageSize);
  vcExec(a, sql);
  if (vcExec(a, "PRAGMA journal_mode=DELETE;"
                "CREATE TABLE t(id INTEGER PRIMARY KEY, x INTEGER, y BLOB);"
                "INSERT INTO t VALUES(1, 0, randomblob(100));"
                "WITH r(i) AS (VALUES(2) UNION ALL SELECT i+1 FROM r WHERE i<50) "
                "INSERT INTO t SELECT i, i, randomblob(300) FROM r;") != SQLITE_OK)
  {
    sqlite3_close(a);
    return 0;
  }
  *pa = a;
  *pb = vcOpen(cfg, "versionchecktest");
  /* The page size is not changed, if the usable size would be too small */
  vcPageSize = vcGetPageSize(a);
  return *pb != NULL;
}

static void testChange(const VcConfig* cfg, int pageSize)
{
  sqlite3 *a, *b;
  int i, ok = 1;
  printf("  change    %-16s %5d\n", cfg->name, pageSize);
  if (!vcSetup(cfg, pageSize, &a, &b))
  {
    CHECK(0, "setup failed");
    sqlite3_close(a); sqlite3_close(b);
    return;
  }
  CHECK(vcValue(a) == 0 && vcValue(a) == 0, "initial value");
  if (cfg->remembered)
  {
    CHECK(vcRemembered(a) == vcReserved(a) && vcRemembered(a) >= 16, "values remembered (%d of %d bytes)", vcRemembered(a), vcReserved(a));
  }
  else
  {
    CHECK(vcRemembered(a) == 0, "values not remembered for this cipher (%d)", vcRemembered(a));
  }

  for (i = 1; i <= 100 && ok; ++i)
  {
    int va, vb;
    /* Change by the other connection */
    ok &= (vcSetValue(b, i) == SQLITE_OK);
    va = vcValue(a);
    ok &= (va == i);
    /* A rolled back change is not seen */
    vcExec(b, "BEGIN");
    vcSetValue(b, -i);
    vcExec(b, "ROLLBACK");
    ok &= (vcValue(a) == i);
    /* Change by the connection itself, seen by the other one */
    if (i % 3 == 0)
    {
      ok &= (vcSetValue(a, 1000 + i) == SQLITE_OK);
      ok &= (vcValue(a) == 1000 + i);
      vb = vcValue(b);
      ok &= (vb == 1000 + i);
      ok &= (vcSetValue(a, i) == SQLITE_OK);
    }
    /* Unchanged database: several read transactions in a row */
    ok &= (vcValue(a) == i && vcValue(a) == i && vcValue(b) == i);
    if (!ok)
    {
      CHECK(0, "iteration %d: a=%d b=%d", i, vcValue(a), vcValue(b));
    }
  }
  CHECK(ok, "changes seen by both connections");
  if (cfg->remembered)
  {
    CHECK(vcRemembered(a) > 0 && vcRemembered(b) > 0, "values remembered after the changes");
  }
  vcExec(a, "PRAGMA journal_mode=WAL");
  ok = 1;
  for (i = 1; i <= 20 && ok; ++i)
  {
    ok &= (vcSetValue(b, 500 + i) == SQLITE_OK && vcValue(a) == 500 + i);
  }
  CHECK(ok, "changes seen in WAL mode");
  vcExec(a, "PRAGMA journal_mode=DELETE");
  ok = (vcSetValue(b, 7) == SQLITE_OK && vcValue(a) == 7 && vcValue(a) == 7);
  CHECK(ok, "changes seen after the return to rollback journal mode");
  sqlite3_close(a);
  sqlite3_close(b);
}

static void testContent(const VcConfig* cfg, int pageSize)
{
  sqlite3 *a, *b, *c;
  unsigned char orig[64], mod[64];
  int rc;
  printf("  content   %-16s %5d\n", cfg->name, pageSize);
  if (!vcSetup(cfg, pageSize, &a, &b))
  {
    CHECK(0, "setup failed");
    sqlite3_close(a); sqlite3_close(b);
    return;
  }
  sqlite3_close(b);
  vcSetValue(a, 42);
  CHECK(vcValue(a) == 42 && vcValue(a) == 42, "initial value");

  /* Modify bytes 40..63 of page 1 (encrypted, before the reserved bytes) */
  CHECK(vcRaw(0, 40, orig, 24), "read page 1");
  memcpy(mod, orig, 24);
  mod[0] ^= 0x01; mod[23] ^= 0x80;
  CHECK(vcRaw(1, 40, mod, 24), "modify page 1");

  rc = vcValue(a);
  if (cfg->remembered)
  {
    /* Reserved bytes unchanged: the cache stays valid */
    CHECK(rc == 42, "connection keeps its cache (%d)", rc);
  }
  else if (cfg->hasMac)
  {
    CHECK(rc < 0, "modification detected at once (%d)", rc);
  }

  if (cfg->hasMac)
  {
    /* A new connection reads page 1 and detects the modification */
    c = vcOpen(cfg, "versionchecktest");
    rc = vcValue(c);
    CHECK(rc == -SQLITE_NOTADB || rc == -SQLITE_CORRUPT, "new connection detects the modification (%d)", rc);
    sqlite3_close(c);

    /* Page 1 read again by the connection: modification detected */
    sqlite3_db_release_memory(a);
    rc = vcValue(a);
    CHECK(rc == -SQLITE_NOTADB || rc == -SQLITE_CORRUPT, "reread of page 1 detects the modification (%d)", rc);
  }

  /* Restore page 1: everything is fine again */
  CHECK(vcRaw(1, 40, orig, 24), "restore page 1");
  rc = vcValue(a);
  CHECK(rc == 42, "value after the restore (%d)", rc);
  c = vcOpen(cfg, "versionchecktest");
  rc = vcValue(c);
  CHECK(rc == 42, "new connection after the restore (%d)", rc);
  sqlite3_close(c);
  sqlite3_close(a);
}

static void testTrailer(const VcConfig* cfg, int pageSize)
{
  sqlite3 *a, *b;
  unsigned char orig, mod;
  int rc, reserved, k;
  printf("  trailer   %-16s %5d\n", cfg->name, pageSize);
  if (!vcSetup(cfg, pageSize, &a, &b))
  {
    CHECK(0, "setup failed");
    sqlite3_close(a); sqlite3_close(b);
    return;
  }
  sqlite3_close(b);
  vcSetValue(a, 43);
  CHECK(vcValue(a) == 43 && vcValue(a) == 43, "initial value");
  reserved = vcReserved(a);
  CHECK(reserved >= 16, "reserved bytes (%d)", reserved);
  if (reserved < 16) { sqlite3_close(a); return; }

  /* First, middle and last byte of the reserved bytes of page 1 */
  for (k = 0; k < 3; ++k)
  {
    long offset = vcPageSize - reserved + ((k == 0) ? 0 : (k == 1) ? reserved / 2 : reserved - 1);
    CHECK(vcValue(a) == 43, "value before modification %d", k);
    CHECK(vcRaw(0, offset, &orig, 1), "read reserved byte");
    mod = orig ^ 0x04;
    CHECK(vcRaw(1, offset, &mod, 1), "modify reserved byte");
    rc = vcValue(a);
    CHECK(rc == -SQLITE_NOTADB || rc == -SQLITE_CORRUPT, "modified reserved byte at offset %ld detected (%d)", offset, rc);
    CHECK(vcRaw(1, offset, &orig, 1), "restore reserved byte");
    rc = vcValue(a);
    CHECK(rc == 43, "value after the restore (%d)", rc);
  }
  sqlite3_close(a);
}

static void testReplay(const VcConfig* cfg, int pageSize)
{
  sqlite3 *a, *b;
  unsigned char* old;
  long size;
  int rc;
  printf("  replay    %-16s %5d\n", cfg->name, pageSize);
  if (!vcSetup(cfg, pageSize, &a, &b))
  {
    CHECK(0, "setup failed");
    sqlite3_close(a); sqlite3_close(b);
    return;
  }
  vcSetValue(b, 1);
  CHECK(vcValue(a) == 1 && vcValue(a) == 1, "initial value");
  old = vcReadFile(&size);
  CHECK(old != NULL, "copy of the database file");
  vcSetValue(b, 2);
  CHECK(vcValue(a) == 2 && vcValue(a) == 2, "changed value");
  if (old != NULL)
  {
    CHECK(vcWriteFile(old, size), "write the old copy over the database file");
    rc = vcValue(a);
    CHECK(rc == 1, "old copy seen like a change (%d)", rc);
    rc = vcValue(b);
    CHECK(rc == 1, "old copy seen by the other connection (%d)", rc);
    free(old);
  }
  sqlite3_close(a);
  sqlite3_close(b);
}

static void testRekey(const VcConfig* cfg, int pageSize)
{
  sqlite3 *a, *b, *c;
  int rc;
  printf("  rekey     %-16s %5d\n", cfg->name, pageSize);
  if (!vcSetup(cfg, pageSize, &a, &b))
  {
    CHECK(0, "setup failed");
    sqlite3_close(a); sqlite3_close(b);
    return;
  }
  vcSetValue(a, 5);
  CHECK(vcValue(a) == 5 && vcValue(b) == 5 && vcValue(b) == 5, "initial value");

  /* Same cipher, new key */
  rc = sqlite3_rekey(a, "new-key", 7);
  CHECK(rc == SQLITE_OK, "rekey (%d)", rc);
  CHECK(vcValue(a) == 5 && vcValue(a) == 5, "value after the rekey");
  vcSetValue(a, 6);
  CHECK(vcValue(a) == 6, "value after a write");
  rc = vcValue(b);
  CHECK(rc == -SQLITE_NOTADB || rc == -SQLITE_CORRUPT, "connection with the old key fails (%d)", rc);
  sqlite3_close(b);
  c = vcOpen(cfg, "new-key");
  rc = vcValue(c);
  CHECK(rc == 6, "connection with the new key (%d)", rc);

  /* Other cipher with 32 reserved bytes, which fit into pages of 512 bytes */
  vcExec(a, (strcmp(cfg->cipher, "chacha20") == 0) ? "PRAGMA cipher='ascon128'" : "PRAGMA cipher='chacha20'");
  rc = sqlite3_rekey(a, "other-cipher", 12);
  CHECK(rc == SQLITE_OK, "rekey with another cipher (%d: %s)", rc, sqlite3_errmsg(a));
  CHECK(vcValue(a) == 6 && vcValue(a) == 6, "value after the change of the cipher");
  vcSetValue(a, 8);
  CHECK(vcValue(a) == 8 && vcValue(a) == 8, "value after a write");
  rc = vcValue(c);
  CHECK(rc < 0, "connection with the old cipher fails (%d)", rc);
  sqlite3_close(c);

  /* Remove the encryption */
  rc = sqlite3_rekey(a, NULL, 0);
  CHECK(rc == SQLITE_OK, "remove the encryption (%d: %s)", rc, sqlite3_errmsg(a));
  CHECK(vcValue(a) == 8 && vcValue(a) == 8, "value after the removal of the encryption");
  CHECK(vcRemembered(a) == 0, "nothing remembered without encryption");
  sqlite3_close(a);
}

int main(int argc, char** argv)
{
  static const int pageSizes[] = { 512, 4096, 65536 };
  const char* only = (argc > 1) ? argv[1] : NULL;
  int i, k;

  printf("Version check of page 1\n");
  for (i = 0; i < VC_CONFIG_COUNT; ++i)
  {
    const VcConfig* cfg = &vcConfigs[i];
    if (only != NULL && strcmp(only, cfg->cipher) != 0 && strcmp(only, cfg->name) != 0) continue;
    for (k = 0; k < (int) (sizeof(pageSizes) / sizeof(pageSizes[0])); ++k)
    {
      /* SQLCipher version 1 uses a fixed page size */
      int ps = (strcmp(cfg->name, "sqlcipher-v1") == 0) ? 1024 : pageSizes[k];
      sqlite3 *a, *b;
      if (ps == 1024 && k > 0) break;
      /* Skip page sizes too small for the reserved bytes of the cipher */
      if (vcSetup(cfg, ps, &a, &b) && vcPageSize != ps)
      {
        printf("  (page size %d not possible with %s)\n", ps, cfg->name);
        sqlite3_close(a); sqlite3_close(b);
        continue;
      }
      sqlite3_close(a); sqlite3_close(b);
      testChange(cfg, ps);
      if (cfg->hasMac || cfg->remembered)
      {
        testContent(cfg, ps);
      }
      if (cfg->remembered && cfg->hasMac)
      {
        testTrailer(cfg, ps);
      }
      testReplay(cfg, ps);
      testRekey(cfg, ps);
    }
  }
  vcRemoveDb();
  printf("%s: %d checks, %d failure(s)\n", vcFailures ? "FAILED" : "OK", vcChecks, vcFailures);
  sqlite3_shutdown();
  return vcFailures ? 1 : 0;
}

/* Macros of this test, removed for the next test in testsuite.c */
#undef CHECK
#undef VC_CONFIG_COUNT
