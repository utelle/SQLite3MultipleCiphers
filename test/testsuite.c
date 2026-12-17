/*
** testsuite.c - All test programs of SQLite3 Multiple Ciphers in one program
**
** The test programs use internal functions of the library and therefore
** include sqlite3mc.c, that is the complete source code of the library.
** Compiled one by one, every test program compiles the library again. This
** program includes sqlite3mc.c only once, followed by all test programs, so
** the library is compiled once for all tests.
**
** Usage:
**   testsuite                 list the available tests
**   testsuite <test> [args]   run one test in this process; the arguments
**                             are those of the standalone test program,
**                             for example: testsuite tempfile 20000 1 faults
**   testsuite all             run all tests with their default arguments,
**                             each test in a process of its own
**
** The tests change global state of SQLite (sqlite3_config, VFS registration,
** failing allocators), so each test needs a fresh process. "testsuite all"
** therefore starts a new process for every test.
**
** Every test can still be built as a standalone program from its own source
** file. Rules for the test sources, so that they can be combined here:
**   1. Include sqlite3mc.c only if SQLITE3MC_TESTSUITE is not defined.
**   2. The entry point is int main(int argc, char** argv).
**   3. Names at file scope (functions, variables, types) must differ from
**      those of the other tests; the compiler reports clashes when it
**      compiles this file.
**   4. #undef the macros of the test at the end of its source file.
**   5. Add the test to the list below (include and table entry).
*/

#define SQLITE3MC_TESTSUITE 1

#include "sqlite3mc.c"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
** The test programs; main of each one is renamed
*/

#define main sqlite3mcTestMain_aes
#include "aestest.c"
#undef main

#define main sqlite3mcTestMain_ckptcopy
#include "ckptcopytest.c"
#undef main

#define main sqlite3mcTestMain_crash
#include "crashtest.c"
#undef main

#define main sqlite3mcTestMain_crypto
#include "cryptotest.c"
#undef main

#define main sqlite3mcTestMain_oom
#include "oomtest.c"
#undef main

#define main sqlite3mcTestMain_rekey
#include "rekeytest.c"
#undef main

#define main sqlite3mcTestMain_tempfile
#include "tempfiletest.c"
#undef main

#define main sqlite3mcTestMain_thread
#include "threadtest.c"
#undef main

#define main sqlite3mcTestMain_versioncheck
#include "versionchecktest.c"
#undef main
#define main sqlite3mcTestMain_vfsstack
#include "vfsstacktest.c"
#undef main

#define main sqlite3mcTestMain_zeropage
#include "zeropagetest.c"
#undef main

/*
** Test table
*/

typedef struct TestSuiteEntry
{
  const char* name;
  int (*main)(int argc, char** argv);
  const char* description;
} TestSuiteEntry;

static const TestSuiteEntry testSuiteEntries[] =
{
  { "crypto",   sqlite3mcTestMain_crypto,   "cryptographic primitives and raw keys" },
  { "tempfile", sqlite3mcTestMain_tempfile, "encryption of temporary files" },
  { "oom",      sqlite3mcTestMain_oom,      "allocation failures" },
  { "rekey",    sqlite3mcTestMain_rekey,    "rekeying" },
  { "thread",   sqlite3mcTestMain_thread,   "threads" },
  { "aes",      sqlite3mcTestMain_aes,      "AES backends" },
  { "crash",    sqlite3mcTestMain_crash,    "crash recovery" },
  { "vfsstack", sqlite3mcTestMain_vfsstack, "VFS stacking" },
  { "zeropage", sqlite3mcTestMain_zeropage, "pages of zeros" },
  { "versioncheck", sqlite3mcTestMain_versioncheck, "version check of page 1" },
  { "ckptcopy", sqlite3mcTestMain_ckptcopy, "checkpoint without re-encryption" },
};

#define TESTSUITE_COUNT ((int) (sizeof(testSuiteEntries) / sizeof(testSuiteEntries[0])))

/* Accepts the short name ("crypto") and the name of the program ("cryptotest") */
static const TestSuiteEntry* testSuiteFind(const char* name)
{
  int i;
  for (i = 0; i < TESTSUITE_COUNT; i++)
  {
    size_t n = strlen(testSuiteEntries[i].name);
    if (strcmp(name, testSuiteEntries[i].name) == 0 ||
        (strncmp(name, testSuiteEntries[i].name, n) == 0 && strcmp(name + n, "test") == 0))
    {
      return &testSuiteEntries[i];
    }
  }
  return NULL;
}

static void testSuiteUsage(const char* program)
{
  int i;
  printf("Usage: %s <test> [args]   run one test\n", program);
  printf("       %s all             run all tests, each in a process of its own\n\n", program);
  printf("Tests:\n");
  for (i = 0; i < TESTSUITE_COUNT; i++)
  {
    printf("  %-12s %s\n", testSuiteEntries[i].name, testSuiteEntries[i].description);
  }
}

/*
** Run one test in a child process; returns its exit code, or -1 if the
** process could not be started or did not end normally
*/

#ifdef _WIN32

#include <windows.h>
#include <process.h>

static int testSuiteRunChild(const TestSuiteEntry* entry)
{
  char path[MAX_PATH];
  char quoted[MAX_PATH + 2];
  DWORD n = GetModuleFileNameA(NULL, path, MAX_PATH);
  intptr_t rc;
  if (n == 0 || n >= MAX_PATH) return -1;
  /* _spawnl joins the arguments to one command line, so quote the path */
  sqlite3_snprintf(sizeof(quoted), quoted, "\"%s\"", path);
  fflush(stdout);
  fflush(stderr);
  rc = _spawnl(_P_WAIT, path, quoted, entry->name, NULL);
  return (int) rc;
}

#else

#include <errno.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int testSuiteRunChild(const TestSuiteEntry* entry)
{
  pid_t pid;
  int status;
  fflush(stdout);
  fflush(stderr);
  pid = fork();
  if (pid < 0) return -1;
  if (pid == 0)
  {
    char* args[2];
    int rc;
    args[0] = (char*) entry->name;
    args[1] = NULL;
    rc = entry->main(1, args);
    fflush(NULL);
    _exit(rc & 0xff);
  }
  while (waitpid(pid, &status, 0) < 0)
  {
    if (errno != EINTR) return -1;
  }
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) printf("test %s ended by signal %d\n", entry->name, WTERMSIG(status));
  return -1;
}

#endif

static int testSuiteRunAll(void)
{
  int results[TESTSUITE_COUNT];
  int failed = 0;
  int i;
  for (i = 0; i < TESTSUITE_COUNT; i++)
  {
    printf("\n========== %s: %s ==========\n", testSuiteEntries[i].name, testSuiteEntries[i].description);
    results[i] = testSuiteRunChild(&testSuiteEntries[i]);
    if (results[i] != 0) failed++;
  }
  printf("\n========== Summary ==========\n");
  for (i = 0; i < TESTSUITE_COUNT; i++)
  {
    if (results[i] == 0)
      printf("  %-12s ok\n", testSuiteEntries[i].name);
    else
      printf("  %-12s FAILED (%d)\n", testSuiteEntries[i].name, results[i]);
  }
  printf("%d of %d tests failed\n", failed, TESTSUITE_COUNT);
  return failed != 0;
}

int main(int argc, char** argv)
{
  const TestSuiteEntry* entry;
  if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)
  {
    testSuiteUsage(argv[0]);
    return 0;
  }
  if (strcmp(argv[1], "all") == 0)
  {
    if (argc > 2)
    {
      printf("'all' takes no arguments\n");
      return 2;
    }
    return testSuiteRunAll();
  }
  entry = testSuiteFind(argv[1]);
  if (entry == NULL)
  {
    printf("Unknown test '%s'\n\n", argv[1]);
    testSuiteUsage(argv[0]);
    return 2;
  }
  /* argv[1] (the name of the test) becomes argv[0] of the test */
  return entry->main(argc - 1, argv + 1);
}
