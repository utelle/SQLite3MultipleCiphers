#!/bin/sh
# Generate patched sqlite3.c from SQLite3 amalgamation and write it to stdout.
# Usage: ./script/patchsqlite3.sh sqlite3.c >sqlite3patched.c

INPUT="$([ "$#" -eq 1 ] && echo "$1" || echo "sqlite3.c")"
if ! [ -f "$INPUT" ]; then
  echo "Usage: $0 <SQLITE3_AMALGAMATION>" >&2
  echo " e.g.: $0 sqlite3.c" >&2
  exit 1
fi

die() {
    echo "[-]" "$@" >&2
    exit 2
}

# Patch stages are applied one after the other to a working copy of the input.
# Each stage must change exactly the expected number of places (diff hunks);
# otherwise the upstream source has changed and the patch needs to be reviewed.
WORKDIR="$(mktemp -d)" || die "cannot create temporary directory"
trap 'rm -rf "$WORKDIR"' EXIT
CUR="$WORKDIR/cur"
NEXT="$WORKDIR/next"
cp "$INPUT" "$CUR" || die "cannot read '$INPUT'"
NSTAGE=0
NFAIL=0

# stage NAME EXPECTED COMMAND [ARGS...]
#   Run COMMAND on the current text (stdin -> stdout) and check the number
#   of changed places. All failing stages are reported before exiting.
stage() {
  _name="$1"; _expect="$2"; shift 2
  NSTAGE=$((NSTAGE + 1))
  "$@" < "$CUR" > "$NEXT" || die "stage $NSTAGE ($_name): command failed"
  _hits=$(diff "$CUR" "$NEXT" | grep -c '^[0-9]')
  if [ "$_hits" -ne "$_expect" ]; then
    echo "[-] stage $NSTAGE ($_name): expected $_expect change(s), found $_hits" >&2
    NFAIL=$((NFAIL + 1))
  fi
  mv "$NEXT" "$CUR" || die "cannot update working copy"
}

# The stage count below is the number of changed places (diff hunks) expected for the
# current SQLite version. Stages btree-enter-mcdb (2) legitimately patch two
# alternative implementations of sqlite3BtreeEnter.

# 1) Intercept VFS pragma handling
# 2) Add handling of KEY parameter in ATTACH statements
stage pragma-intercept 1 sed 's/sqlite3_file_control\(.*SQLITE_FCNTL_PRAGMA\)/sqlite3mcFileControlPragma\1/'
stage prototypes 1 sed '/\#endif \/\* SQLITE3\_H \*\//a \ \n\/\* Function prototypes of SQLite3 Multiple Ciphers \*\/\nSQLITE_PRIVATE int sqlite3mcCheckVfs(const char*);\nSQLITE_PRIVATE int sqlite3mcFileControlPragma(sqlite3*, const char*, int, void*);\nSQLITE_PRIVATE int sqlite3mcHandleAttachKey(sqlite3*, const char*, const char*, sqlite3_value*, char**);\nSQLITE_PRIVATE int sqlite3mcHandleMainKey(sqlite3*, const char*);\ntypedef struct PgHdr PgHdrMC;\nSQLITE_PRIVATE void* sqlite3mcPagerCodec(PgHdrMC* pPg);\ntypedef struct Pager PagerMC;\nSQLITE_PRIVATE int sqlite3mcOpenTempFile(PagerMC* pPager, sqlite3_file* pFile);\nSQLITE_PRIVATE int sqlite3mcOpenTempJournal(sqlite3* pDb, sqlite3_file* pFile);\nSQLITE_PRIVATE void sqlite3mcDiscardTempFile(sqlite3_file* pFile, sqlite3_int64 size);\nSQLITE_PRIVATE int sqlite3mcPagerHasCodec(PagerMC* pPager);\nSQLITE_PRIVATE void sqlite3mcInitMemoryMethods();\nSQLITE_PRIVATE int sqlite3mcIsBackupSupported(sqlite3*, const char*, sqlite3*, const char*);\nSQLITE_PRIVATE void sqlite3mcCodecGetKey(sqlite3* db, int nDb, void** zKey, int* nKey);\nSQLITE_PRIVATE int sqlite3mc_builtin_extensions(sqlite3* db);'
# NOTE: one matching line, but diff reports the replacement as 2 changes (the original line is kept)
stage max-pathname 2 sed '/\#define MAX\_PATHNAME 512/c #if SQLITE3MC\_MAX\_PATHNAME \> 512\n#define MAX_PATHNAME SQLITE3MC\_MAX\_PATHNAME\n#else\n#define MAX_PATHNAME 512\n#endif'
stage pagedata-codec-1 1 sed '/pData = pPage->pData;/c \  if( (pData = sqlite3mcPagerCodec(pPage))==0 ) return SQLITE_NOMEM_BKPT;'
stage pagedata-codec-2 1 sed '/pData = p->pData;/c \        if( (pData = sqlite3mcPagerCodec(p))==0 ) return SQLITE_NOMEM;'
stage attach-key 1 sed '/sqlite3_free_filename( zPath );/i \\n  \/\* Handle KEY parameter. \*\/\n  if( rc==SQLITE_OK && !REOPEN_AS_MEMDB(db) ){\n    rc = sqlite3mcHandleAttachKey(db, zName, zPath, argv[2], &zErrDyn);\n  }'
stage check-vfs 1 sed '/\*ppVfs = sqlite3_vfs_find(zVfs);/i \  \/\* Check VFS. \*\/\n  rc = sqlite3mcCheckVfs(zVfs);\n  if( rc!=SQLITE_OK ){\n    *pzErrMsg = sqlite3_mprintf("could not create multipleciphers vfs");\n    goto parse_uri_out;\n  }\n'
stage main-key-uri 1 sed '/sqlite3_free_filename(zOpen);/i \\n  \/\* Handle encryption related URI parameters. \*\/\n  if( rc==SQLITE_OK ){\n    rc = sqlite3mcHandleMainKey(db, zOpen);\n  }'
stage pager-dirty-codec 1 sed '/^  if( sqlite3PCacheIsDirty(pPager->pPCache) ) return 0;/a \  if( sqlite3mcPagerHasCodec(pPager) != 0 ) return 0;'
stage pager-fetch-codec 1 sed '/^  }else if( USEFETCH(pPager) ){/c \  }else if( USEFETCH(pPager) && sqlite3mcPagerHasCodec(pPager) == 0 ){'
stage memory-methods 1 sed '/^  if( rc!=SQLITE_OK ) memset(&mem0, 0, sizeof(mem0));/a \\n  \/\* Initialize wrapper for memory management.\*\/\n  if( rc==SQLITE_OK ) {\n    sqlite3mcInitMemoryMethods();\n  }\n'
stage initialize-call 1 sed '/^          sqlite3GlobalConfig.szPage, sqlite3GlobalConfig.nPage);/a \      int sqlite3mc_initialize(const char*);\n      rc = sqlite3mc_initialize(0);'
stage initialize-rc-check 1 sed '/^      rc = sqlite3mc_initialize(0);/!{p;d;};n;a \      if( rc==SQLITE_OK )'
stage initialize-failure-shutdown 1 sed '/^        rc = SQLITE_EXTRA_INIT_MUTEXED(0);/a \        if( rc!=SQLITE_OK ){\n          void sqlite3mc_shutdown(void);\n          sqlite3mc_shutdown();\n        }'
stage shutdown-call 1 sed '/^    sqlite3_os_end();/i \    void sqlite3mc_shutdown(void);\n    sqlite3mc_shutdown();'
stage builtin-extensions 1 sed '/^  SQLITE_EXTRA_AUTOEXT,/!{p;d;};n;a \  sqlite3mc_builtin_extensions,'
stage db-mcconfig 1 sed '/^  sqlite3 \*pNextBlocked;        \/\* Next in list of all blocked connections \*\//!{p;d;};n;a \  void* mcConfig;'
stage pager-dbwal-mcdb 1 sed '/^  sqlite3 \*dbWal;/!{p;d;};n;a \  sqlite3* mcDb;'
stage pager-journal-mcdb 1 sed '/^  const char \*zJournal;/!{p;d;};a \  sqlite3* mcDb;'
stage pager-open-temp-file 1 sed '/^  rc = sqlite3OsOpen(pPager->pVfs, 0, pFile, vfsFlags, 0);/!{p;d;};n;a \  sqlite3mcOpenTempFile(pPager, pFile);'
stage pager-open-subjournal 1 sed '/rc = sqlite3JournalOpen(pPager->pVfs, 0, pPager->sjfd, flags, nStmtSpill);/a \    sqlite3mcOpenTempFile(pPager, pPager->sjfd);'
stage pager-open-journal 1 sed '/^          rc = sqlite3JournalOpen (/!{p;d;};n;n;a \          sqlite3mcOpenTempFile(pPager, pPager->jfd);'
stage savepoint-discard-subjournal 1 sed '/^        pPager->nSubRec = pRel->iSubRec;/i \        \/\* An encrypted sub-journal on disk must know which part is still in use. \*\/\n        sqlite3mcDiscardTempFile(pPager->sjfd, (pPager->pageSize+4)*(i64)pRel->iSubRec);'
stage openmalloc-temp-journal 1 sed '/^  rc = sqlite3OsOpenMalloc(db->pVfs, 0, ppFd,/!{p;d;};n;n;n;n;n;n;a \    sqlite3mcOpenTempJournal(db, *ppFd);'
stage spill-temp-journal 1 sed '/^  rc = sqlite3OsOpen(copy.pVfs, copy.zJournal, pReal, copy.flags, 0);/!{p;d;};n;a \    sqlite3mcOpenTempJournal(copy.mcDb, pReal);'
stage btree-enter-mcdb 2 sed '/^SQLITE_PRIVATE void sqlite3BtreeEnter(Btree \*p){/a \  if (!p->sharable \&\& p->pBt->pPager) p->pBt->pPager->mcDb = p->db;'
stage lock-btree-mutex-mcdb 1 sed '/^static void lockBtreeMutex(Btree \*p){/!{p;d;};n;n;n;n;n;n;a \  if (p->pBt->pPager) p->pBt->pPager->mcDb = p->db;'
stage btree-enterall-mcdb 1 sed '/^SQLITE_PRIVATE void sqlite3BtreeEnterAll(sqlite3 \*db){$/{n;/^[[:space:]]*int i;$/{n;n;n;n;s|$|\n      if (p->pBt->pPager) p->pBt->pPager->mcDb = p->db;|}}'
stage backup-compat-check 1 sed '/Lock the source database handle./!{p;d;};n;n;n;n;n;n;n;n;n;n;a \  \/\* Check whether databases are compatible with backup \*\/\n  if (!sqlite3mcIsBackupSupported(pSrcDb, zSrcDb, pDestDb, zDestDb)){\n    sqlite3ErrorWithMsg(pDestDb, SQLITE_ERROR, \"backup is not supported with incompatible source and target databases\");\n    sqlite3_mutex_leave(pDestDb->mutex);\n    sqlite3_mutex_leave(pSrcDb->mutex);\n    return NULL;\n  }\n'
stage vacuum-pagesize 1 sed '/nRes = sqlite3BtreeGetRequestedReserve(pMain)/a \\n  \/\* A VACUUM cannot change the pagesize of an encrypted database. \*\/\n  if( db->nextPagesize ){\n    extern void sqlite3mcCodecGetKey(sqlite3*, int, void**, int*);\n    int nKey;\n    char *zKey;\n    sqlite3mcCodecGetKey(db, iDb, (void**)&zKey, &nKey);\n    if( nKey ) db->nextPagesize = 0;\n  }'

if [ "$NFAIL" -ne 0 ]; then
  die "$NFAIL of $NSTAGE patch stage(s) did not apply as expected; no output written"
fi
# Remove trailing blanks (the SQLite sources contain a number of lines with trailing blanks)
sed 's/[[:blank:]]*$//' "$CUR"
