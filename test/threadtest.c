/*
** Tests for the use from several threads:
**
** 1. A large ORDER BY or CREATE INDEX lets the sorter hand parts of its work
**    to worker threads (PRAGMA threads). The worker threads open temporary
**    files of their own while the thread running the statement holds the
**    connection mutex. Opening them must not wait for that mutex, and for an
**    encrypted database the files must be encrypted. The table needs enough
**    rows, otherwise the sorter keeps everything in memory.
** 2. sqlite3_backup_init must release both connection mutexes in every case,
**    also if it refuses the backup because the source and destination
**    databases do not match.
** 3. ATTACH without a key copies the codec of the main database. In shared
**    cache mode another connection can replace the shared codec at the same
**    time (sqlite3_key). Reading the codec must be protected by the mutex of
**    the main b-tree, otherwise the copy reads freed memory.
**
** A VFS below the SQLite3 Multiple Ciphers VFS sees every write that reaches
** the disk. It counts the sorter's temporary files, the ones opened by a
** worker thread, and the writes that contain a marker text from the rows.
** A statement that does not finish within a minute counts as a deadlock.
**
** Usage: threadtest [rows]
*/

/* Built standalone, or as part of the combined test program testsuite.c,
** which includes sqlite3mc.c only once for all tests */
#ifndef SQLITE3MC_TESTSUITE
#include "sqlite3mc.c"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <pthread.h>
#endif

#define DBFILE "threadtest.db"
#define SRCFILE "threadtest-src.db"
#define DESTFILE "threadtest-dest.db"
#define MARKER "PLAINTEXTMARKER"
#define TIMEOUT_SECONDS 60

static int threadFailures;

#define CHECK(cond, msg) do { \
  if (cond) printf("  [ok]   %s\n", msg); \
  else { printf("  [FAIL] %s\n", msg); threadFailures++; } \
} while (0)

#if SQLITE_MAX_WORKER_THREADS > 0

#ifdef _WIN32
typedef DWORD ThreadId;
static ThreadId currentThread(void) { return GetCurrentThreadId(); }
static int sameThread(ThreadId a, ThreadId b) { return a == b; }
#else
typedef pthread_t ThreadId;
static ThreadId currentThread(void) { return pthread_self(); }
static int sameThread(ThreadId a, ThreadId b) { return pthread_equal(a, b); }
#endif

static ThreadId mainThread;

/*
** The VFS below the one under test
*/
static sqlite3_vfs* threadRealVfs;
static sqlite3_vfs threadSpyVfs;
static sqlite3_mutex* threadSpyMutex;
static int nTempOpen, nTempOpenWorker, nTempWrite, nTempMarker;

typedef struct threadSpyFile { sqlite3_file base; int flags; sqlite3_file* real; } threadSpyFile;
#define REAL(f) (((threadSpyFile*) (f))->real)

static int hasMarker(const void* b, int n)
{
  const char* p = (const char*) b;
  int m = (int) strlen(MARKER), i;
  for (i = 0; i + m <= n; i++) if (p[i] == MARKER[0] && memcmp(p + i, MARKER, m) == 0) return 1;
  return 0;
}

static int threadSpyClose(sqlite3_file* f) { return REAL(f)->pMethods ? REAL(f)->pMethods->xClose(REAL(f)) : SQLITE_OK; }
static int threadSpyRead(sqlite3_file* f, void* b, int n, sqlite3_int64 o) { return REAL(f)->pMethods->xRead(REAL(f), b, n, o); }
static int threadSpyWrite(sqlite3_file* f, const void* b, int n, sqlite3_int64 o)
{
  if (((threadSpyFile*) f)->flags & SQLITE_OPEN_TEMP_JOURNAL)
  {
    int marker = hasMarker(b, n);
    sqlite3_mutex_enter(threadSpyMutex);
    nTempWrite++;
    if (marker) nTempMarker++;
    sqlite3_mutex_leave(threadSpyMutex);
  }
  return REAL(f)->pMethods->xWrite(REAL(f), b, n, o);
}
static int threadSpyTruncate(sqlite3_file* f, sqlite3_int64 s) { return REAL(f)->pMethods->xTruncate(REAL(f), s); }
static int threadSpySync(sqlite3_file* f, int fl) { return REAL(f)->pMethods->xSync(REAL(f), fl); }
static int threadSpyFileSize(sqlite3_file* f, sqlite3_int64* s) { return REAL(f)->pMethods->xFileSize(REAL(f), s); }
static int threadSpyLock(sqlite3_file* f, int l) { return REAL(f)->pMethods->xLock(REAL(f), l); }
static int threadSpyUnlock(sqlite3_file* f, int l) { return REAL(f)->pMethods->xUnlock(REAL(f), l); }
static int threadSpyCheckReserved(sqlite3_file* f, int* r) { return REAL(f)->pMethods->xCheckReservedLock(REAL(f), r); }
static int threadSpyFileControl(sqlite3_file* f, int op, void* a) { return REAL(f)->pMethods->xFileControl(REAL(f), op, a); }
static int threadSpySectorSize(sqlite3_file* f) { return REAL(f)->pMethods->xSectorSize(REAL(f)); }
static int threadSpyDevChar(sqlite3_file* f) { return REAL(f)->pMethods->xDeviceCharacteristics(REAL(f)); }
static const sqlite3_io_methods threadSpyIo = {
  1, threadSpyClose, threadSpyRead, threadSpyWrite, threadSpyTruncate, threadSpySync, threadSpyFileSize, threadSpyLock, threadSpyUnlock,
  threadSpyCheckReserved, threadSpyFileControl, threadSpySectorSize, threadSpyDevChar
};
static int threadSpyOpen(sqlite3_vfs* v, sqlite3_filename name, sqlite3_file* f, int flags, int* outFlags)
{
  threadSpyFile* p = (threadSpyFile*) f;
  int rc;
  (void) v;
  p->real = (sqlite3_file*) &p[1];
  p->flags = flags;
  if (flags & SQLITE_OPEN_TEMP_JOURNAL)
  {
    int worker = !sameThread(currentThread(), mainThread);
    sqlite3_mutex_enter(threadSpyMutex);
    nTempOpen++;
    if (worker) nTempOpenWorker++;
    sqlite3_mutex_leave(threadSpyMutex);
  }
  rc = threadRealVfs->xOpen(threadRealVfs, name, p->real, flags, outFlags);
  p->base.pMethods = (rc == SQLITE_OK && p->real->pMethods) ? &threadSpyIo : NULL;
  return rc;
}
static int threadSpyDelete(sqlite3_vfs* v, const char* n, int s) { (void) v; return threadRealVfs->xDelete(threadRealVfs, n, s); }
static int threadSpyAccess(sqlite3_vfs* v, const char* n, int fl, int* r) { (void) v; return threadRealVfs->xAccess(threadRealVfs, n, fl, r); }
static int threadSpyFullPath(sqlite3_vfs* v, const char* n, int nOut, char* out) { (void) v; return threadRealVfs->xFullPathname(threadRealVfs, n, nOut, out); }
static int threadSpyRandomness(sqlite3_vfs* v, int n, char* out) { (void) v; return threadRealVfs->xRandomness(threadRealVfs, n, out); }
static int threadSpySleep(sqlite3_vfs* v, int us) { (void) v; return threadRealVfs->xSleep(threadRealVfs, us); }
static int threadSpyCurrentTime(sqlite3_vfs* v, double* t) { (void) v; return threadRealVfs->xCurrentTime(threadRealVfs, t); }
static int threadSpyLastError(sqlite3_vfs* v, int n, char* e) { (void) v; return threadRealVfs->xGetLastError(threadRealVfs, n, e); }

static int threadInstallSpy(void)
{
#ifdef _WIN32
  threadRealVfs = sqlite3_vfs_find("win32");
#else
  threadRealVfs = sqlite3_vfs_find("unix");
#endif
  threadSpyMutex = sqlite3_mutex_alloc(SQLITE_MUTEX_FAST);
  if (threadRealVfs == NULL || threadSpyMutex == NULL) return SQLITE_ERROR;
  memset(&threadSpyVfs, 0, sizeof(threadSpyVfs));
  threadSpyVfs.iVersion = 1; threadSpyVfs.szOsFile = (int) sizeof(threadSpyFile) + threadRealVfs->szOsFile; threadSpyVfs.mxPathname = threadRealVfs->mxPathname;
  threadSpyVfs.zName = "spy"; threadSpyVfs.xOpen = threadSpyOpen; threadSpyVfs.xDelete = threadSpyDelete; threadSpyVfs.xAccess = threadSpyAccess;
  threadSpyVfs.xFullPathname = threadSpyFullPath; threadSpyVfs.xRandomness = threadSpyRandomness; threadSpyVfs.xSleep = threadSpySleep;
  threadSpyVfs.xCurrentTime = threadSpyCurrentTime; threadSpyVfs.xGetLastError = threadSpyLastError;
  sqlite3_vfs_register(&threadSpyVfs, 0);
  return sqlite3mc_vfs_create("spy", 1);
}

static void resetSpy(void)
{
  sqlite3_mutex_enter(threadSpyMutex);
  nTempOpen = nTempOpenWorker = nTempWrite = nTempMarker = 0;
  sqlite3_mutex_leave(threadSpyMutex);
}

/*
** A statement that does not finish in time ends the test
*/
static SQLiteThread* watchdogThread;
static const char* watchdogLabel;
static int watchdogStop;

static void* watchdog(void* arg)
{
  int ticks = 0, stop = 0;
  (void) arg;
  while (!stop)
  {
    sqlite3_mutex_enter(threadSpyMutex);
    stop = watchdogStop;
    sqlite3_mutex_leave(threadSpyMutex);
    if (!stop && ++ticks > TIMEOUT_SECONDS * 10)
    {
      printf("  [FAIL] %s did not finish within %d seconds (deadlock?)\nFAILED\n", watchdogLabel, TIMEOUT_SECONDS);
      fflush(stdout);
      exit(1);
    }
    sqlite3_sleep(100);
  }
  return NULL;
}

static void startWatchdog(const char* label)
{
  watchdogLabel = label;
  watchdogStop = 0;
  if (sqlite3ThreadCreate(&watchdogThread, watchdog, NULL) != SQLITE_OK) watchdogThread = NULL;
}

static void stopWatchdog(void)
{
  void* out;
  sqlite3_mutex_enter(threadSpyMutex);
  watchdogStop = 1;
  sqlite3_mutex_leave(threadSpyMutex);
  if (watchdogThread) sqlite3ThreadJoin(watchdogThread, &out);
  watchdogThread = NULL;
}

static void threadRemoveFiles(const char* name)
{
  char buf[100];
  remove(name);
  snprintf(buf, sizeof(buf), "%s-journal", name);
  remove(buf);
}

static int threadExec(sqlite3* db, const char* sql)
{
  char* err = NULL;
  int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
  if (rc != SQLITE_OK) printf("  error %d (%s) in: %.70s\n", rc, err ? err : "", sql);
  sqlite3_free(err);
  return rc;
}

static void checkTempFiles(int encrypted)
{
  char msg[100];
  snprintf(msg, sizeof(msg), "worker threads opened temporary files (%d of %d)", nTempOpenWorker, nTempOpen);
  CHECK(nTempOpenWorker > 0, msg);
  if (encrypted)
  {
#if SQLITE3MC_ENCRYPT_TEMP_FILES
    snprintf(msg, sizeof(msg), "no plaintext in the temporary files (%d writes)", nTempWrite);
    CHECK(nTempWrite > 0 && nTempMarker == 0, msg);
#endif
  }
  else
  {
    snprintf(msg, sizeof(msg), "rows of a plaintext database are visible in the temporary files (%d of %d writes)", nTempMarker, nTempWrite);
    CHECK(nTempMarker > 0, msg);
  }
}

/*
** Sort the rows of a table with worker threads, and build an index on them
*/
static void sorterTest(int encrypted, int rows)
{
  sqlite3* db = NULL;
  sqlite3_stmt* stmt = NULL;
  char sql[300], prev[200] = "";
  int rc, n = 0, sorted = 1, threads = 0;

  printf("\n== sorter with worker threads, %s database, %d rows ==\n", encrypted ? "encrypted" : "plaintext", rows);
  threadRemoveFiles(DBFILE);
  rc = sqlite3_open(DBFILE, &db);
  if (rc == SQLITE_OK && encrypted) rc = sqlite3_key(db, "threadtest", 10);
  if (rc == SQLITE_OK)
  {
    snprintf(sql, sizeof(sql), "CREATE TABLE t(a, b);"
             "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < %d) "
             "INSERT INTO t SELECT random(), '" MARKER "' || hex(randomblob(50)) FROM c;", rows);
    rc = threadExec(db, sql);
  }
  if (rc == SQLITE_OK) rc = threadExec(db, "PRAGMA temp_store = FILE; PRAGMA cache_size = 10; PRAGMA threads = 4;");
  if (rc == SQLITE_OK && sqlite3_prepare_v2(db, "PRAGMA threads", -1, &stmt, NULL) == SQLITE_OK && sqlite3_step(stmt) == SQLITE_ROW)
    threads = sqlite3_column_int(stmt, 0);
  sqlite3_finalize(stmt);
  stmt = NULL;
  CHECK(rc == SQLITE_OK && threads > 0, "database filled, worker threads allowed");
  if (rc != SQLITE_OK || threads == 0) { sqlite3_close(db); return; }

  resetSpy();
  startWatchdog("ORDER BY");
  rc = sqlite3_prepare_v2(db, "SELECT b FROM t ORDER BY b", -1, &stmt, NULL);
  if (rc == SQLITE_OK)
  {
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW)
    {
      const char* b = (const char*) sqlite3_column_text(stmt, 0);
      if (b == NULL || strlen(b) >= sizeof(prev) || strcmp(prev, b) > 0) sorted = 0;
      else strcpy(prev, b);
      n++;
    }
  }
  sqlite3_finalize(stmt);
  stopWatchdog();
  CHECK(rc == SQLITE_DONE && n == rows && sorted, "ORDER BY returns all rows in order");
  checkTempFiles(encrypted);

  resetSpy();
  startWatchdog("CREATE INDEX");
  rc = threadExec(db, "CREATE INDEX tb ON t(b)");
  stopWatchdog();
  CHECK(rc == SQLITE_OK, "CREATE INDEX succeeds");
  checkTempFiles(encrypted);
  stmt = NULL;
  rc = sqlite3_prepare_v2(db, "PRAGMA integrity_check", -1, &stmt, NULL);
  if (rc == SQLITE_OK) rc = sqlite3_step(stmt);
  CHECK(rc == SQLITE_ROW && sqlite3_column_text(stmt, 0) != NULL &&
        strcmp((const char*) sqlite3_column_text(stmt, 0), "ok") == 0, "integrity check of the new index");
  sqlite3_finalize(stmt);
  sqlite3_close(db);
  threadRemoveFiles(DBFILE);
}

/*
** Can another thread take the mutexes of both connections?
*/
static sqlite3* lockDb[2];
static int lockFree[2];
static ThreadId lockThread;

static void* tryLocks(void* arg)
{
  int i;
  (void) arg;
  lockThread = currentThread();
  for (i = 0; i < 2; i++)
  {
    sqlite3_mutex* mutex = sqlite3_db_mutex(lockDb[i]);
    lockFree[i] = mutex == NULL || sqlite3_mutex_try(mutex) == SQLITE_OK;
    if (mutex != NULL && lockFree[i]) sqlite3_mutex_leave(mutex);
  }
  return NULL;
}

static void checkLocksFree(sqlite3* src, sqlite3* dest)
{
  SQLiteThread* thread;
  void* out;
  lockDb[0] = src;
  lockDb[1] = dest;
  lockFree[0] = lockFree[1] = 0;
  lockThread = mainThread;
  if (sqlite3ThreadCreate(&thread, tryLocks, NULL) != SQLITE_OK) { CHECK(0, "second thread started"); return; }
  sqlite3ThreadJoin(thread, &out);
  if (sameThread(lockThread, mainThread))
  {
    printf("  no second thread available, mutexes not checked\n");
    return;
  }
  CHECK(lockFree[0], "another thread can use the source connection");
  CHECK(lockFree[1], "another thread can use the destination connection");
}

static void backupTest(const char* label, const char* srcKey, const char* destKey, int supported)
{
  sqlite3* src = NULL;
  sqlite3* dest = NULL;
  sqlite3_backup* backup;
  sqlite3_stmt* stmt;
  int rc;

  printf("\n== backup, %s ==\n", label);
  threadRemoveFiles(SRCFILE);
  threadRemoveFiles(DESTFILE);
  rc = sqlite3_open(SRCFILE, &src);
  if (rc == SQLITE_OK && srcKey) rc = sqlite3_key(src, srcKey, (int) strlen(srcKey));
  if (rc == SQLITE_OK) rc = threadExec(src, "CREATE TABLE t(a); INSERT INTO t VALUES (1), (2), (3);");
  if (rc == SQLITE_OK) rc = sqlite3_open(DESTFILE, &dest);
  if (rc == SQLITE_OK && destKey) rc = sqlite3_key(dest, destKey, (int) strlen(destKey));
  if (rc == SQLITE_OK) rc = threadExec(dest, "CREATE TABLE d(a);");
  CHECK(rc == SQLITE_OK, "databases created");
  if (rc != SQLITE_OK) { sqlite3_close(dest); sqlite3_close(src); return; }

  backup = sqlite3_backup_init(dest, "main", src, "main");
  if (supported)
  {
    CHECK(backup != NULL, "sqlite3_backup_init returns a handle");
    if (backup != NULL)
    {
      CHECK(sqlite3_backup_step(backup, -1) == SQLITE_DONE, "sqlite3_backup_step copies all pages");
      CHECK(sqlite3_backup_finish(backup) == SQLITE_OK, "sqlite3_backup_finish succeeds");
      stmt = NULL;
      rc = sqlite3_prepare_v2(dest, "SELECT count(*) FROM t", -1, &stmt, NULL);
      if (rc == SQLITE_OK) rc = sqlite3_step(stmt);
      CHECK(rc == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 3, "the destination holds the rows of the source");
      sqlite3_finalize(stmt);
    }
  }
  else
  {
    CHECK(backup == NULL && sqlite3_errcode(dest) == SQLITE_ERROR, "sqlite3_backup_init refuses the backup");
    if (backup != NULL) sqlite3_backup_finish(backup);
  }
  checkLocksFree(src, dest);
  sqlite3_close(dest);
  sqlite3_close(src);
  threadRemoveFiles(SRCFILE);
  threadRemoveFiles(DESTFILE);
}

/*
** ATTACH without a key (copy of the main codec) while other connections to the
** same shared cache set the key again and again
*/
#define SHAREDFILE "threadtest-shared.db"
#define SHAREDOTHER "threadtest-shared-other.db"
#define SHAREDKEY "x'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'"
#define SHARED_SECONDS 3

typedef struct SharedCtx
{
  int stop;
  int nKey, nAttach, nAttachRace, nError;
} SharedCtx;

static SharedCtx sharedCtx;
static int sharedPlain = 0;  /* diagnostic: run the same test without any key */

static sqlite3* openShared(void)
{
  sqlite3* db = NULL;
  int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_SHAREDCACHE;
  if (sqlite3_open_v2(SHAREDFILE, &db, flags, NULL) != SQLITE_OK) { sqlite3_close(db); return NULL; }
  return db;
}

static int sharedStopped(void)
{
  int stop;
  sqlite3_mutex_enter(threadSpyMutex);
  stop = sharedCtx.stop;
  sqlite3_mutex_leave(threadSpyMutex);
  return stop;
}

static void sharedCount(int* counter)
{
  sqlite3_mutex_enter(threadSpyMutex);
  ++(*counter);
  sqlite3_mutex_leave(threadSpyMutex);
}

static void* sharedKeyer(void* arg)
{
  sqlite3* db = openShared();
  (void) arg;
  while (db != NULL && !sharedStopped())
  {
    int rc = sharedPlain ? SQLITE_OK : sqlite3_key(db, SHAREDKEY, (int) strlen(SHAREDKEY));
    if (rc != SQLITE_OK) fprintf(stderr, "KEY rc=%d %s\n", rc, sqlite3_errmsg(db));
    sharedCount(rc == SQLITE_OK ? &sharedCtx.nKey : &sharedCtx.nError);
  }
  sqlite3_close(db);
  return NULL;
}

static void* sharedAttacher(void* arg)
{
  sqlite3* db = openShared();
  (void) arg;
  if (db != NULL && !sharedPlain) sqlite3_key(db, SHAREDKEY, (int) strlen(SHAREDKEY));
  while (db != NULL && !sharedStopped())
  {
    int rc = sqlite3_exec(db, "ATTACH '" SHAREDOTHER "' AS o", NULL, NULL, NULL);
    if (rc == SQLITE_OK)
    {
      sharedCount(&sharedCtx.nAttach);
      sqlite3_exec(db, "DETACH o", NULL, NULL, NULL);
    }
    else if (rc == SQLITE_ERROR && strncmp(sqlite3_errmsg(db), "unable to open database", 23) == 0)
    {
      /*
      ** Known behaviour of SQLite itself (also seen with the unmodified amalgamation): many
      ** connections attaching and detaching the same file in shared cache mode can see an
      ** incompletely initialised shared schema ("no such table: o.sqlite_master" while reading it).
      ** ATTACH then fails with SQLITE_ERROR. Only counted, not an error of the codec.
      */
      sharedCount(&sharedCtx.nAttachRace);
    }
    else if (rc != SQLITE_LOCKED && rc != SQLITE_BUSY)
    {
      fprintf(stderr, "ATTACH rc=%d %s\n", rc, sqlite3_errmsg(db));
      sharedCount(&sharedCtx.nError);
    }
  }
  sqlite3_close(db);
  return NULL;
}

static void sharedCacheAttachTest(void)
{
#ifndef SQLITE_OMIT_SHARED_CACHE
  enum { N_KEYER = 4, N_ATTACHER = 4 };
  SQLiteThread* threads[N_KEYER + N_ATTACHER];
  sqlite3* db;
  int i, started = 0, rc;
  void* out;

  printf("\n== ATTACH without key in shared cache mode (%s) ==\n", sharedPlain ? "PLAIN, no encryption" : "encrypted");
  threadRemoveFiles(SHAREDFILE);
  threadRemoveFiles(SHAREDOTHER);
  memset(&sharedCtx, 0, sizeof(sharedCtx));
  db = openShared();
  rc = (db != NULL) ? (sharedPlain ? SQLITE_OK : sqlite3_key(db, SHAREDKEY, (int) strlen(SHAREDKEY))) : SQLITE_ERROR;
  if (rc == SQLITE_OK) rc = threadExec(db, "CREATE TABLE t(a); INSERT INTO t VALUES (1);");
  CHECK(rc == SQLITE_OK, "shared database created");
  if (rc != SQLITE_OK) { sqlite3_close(db); return; }

  startWatchdog("shared cache test");
  for (i = 0; i < N_KEYER + N_ATTACHER; ++i)
  {
    if (sqlite3ThreadCreate(&threads[i], (i < N_KEYER) ? sharedKeyer : sharedAttacher, NULL) == SQLITE_OK) ++started;
    else threads[i] = NULL;
  }
  sqlite3_sleep(SHARED_SECONDS * 1000);
  sqlite3_mutex_enter(threadSpyMutex);
  sharedCtx.stop = 1;
  sqlite3_mutex_leave(threadSpyMutex);
  for (i = 0; i < N_KEYER + N_ATTACHER; ++i)
  {
    if (threads[i] != NULL) sqlite3ThreadJoin(threads[i], &out);
  }
  stopWatchdog();
  CHECK(started == N_KEYER + N_ATTACHER, "all threads started");
  CHECK(sharedCtx.nAttach > 0, "ATTACH without key succeeded");
  CHECK(sharedCtx.nError == 0, "no unexpected error");
  if (sharedCtx.nAttachRace > 0) printf("  note: %d ATTACH calls failed in the shared schema initialisation of SQLite (tolerated)\n", sharedCtx.nAttachRace);
  sqlite3_close(db);
  threadRemoveFiles(SHAREDFILE);
  threadRemoveFiles(SHAREDOTHER);
#else
  printf("\n== ATTACH without key in shared cache mode ==\n  built without shared cache, skipped\n");
#endif
}

static void diagLog(void* pArg, int rc, const char* zMsg)
{
  (void) pArg;
  if (rc != SQLITE_SCHEMA && rc != SQLITE_NOTICE_RECOVER_WAL && rc != SQLITE_NOTICE_RECOVER_ROLLBACK)
    fprintf(stderr, "LOG rc=%d %s\n", rc, zMsg);
}

int main(int argc, char** argv)
{
  int rows = argc > 1 ? atoi(argv[1]) : 100000;

  sqlite3_config(SQLITE_CONFIG_LOG, diagLog, NULL);
  sqlite3_initialize();
  if (!sqlite3_threadsafe())
  {
    printf("built without thread support, nothing to test\n");
    return 0;
  }
  mainThread = currentThread();
  if (threadInstallSpy() != SQLITE_OK) { printf("VFS setup failed\nFAILED\n"); return 1; }

  sorterTest(1, rows);
  sorterTest(0, rows);

  backupTest("both encrypted", "source key", "destination key", 1);
  backupTest("both plaintext", NULL, NULL, 1);
  backupTest("encrypted source, plaintext destination", "source key", NULL, 0);
  backupTest("plaintext source, encrypted destination", NULL, "destination key", 0);

  sharedPlain = 1; sharedCacheAttachTest(); sharedPlain = 0; sharedCacheAttachTest();

  printf(threadFailures ? "\nFAILED: %d failure(s)\n" : "\nOK: %d failure(s)\n", threadFailures);
  return threadFailures != 0;
}

#else

int main(int argc, char** argv)
{
  printf("built without worker threads, nothing to test\n");
  return 0;
}

#endif

/* Macros of this test, removed for the next test in testsuite.c */
#undef DBFILE
#undef SRCFILE
#undef DESTFILE
#undef MARKER
#undef TIMEOUT_SECONDS
#undef CHECK
#undef REAL
#undef SHAREDFILE
#undef SHAREDOTHER
#undef SHAREDKEY
#undef SHARED_SECONDS
