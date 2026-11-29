#!/bin/sh
# Generate patched shell.c from SQLite3 amalgamation distribution and write it to stdout.
# Usage: ./script/patchshell.sh shell.c >shellpatched.c

INPUT="$([ "$#" -eq 1 ] && echo "$1" || echo "shell.c")"
if ! [ -f "$INPUT" ]; then
  echo "Usage: $0 <SQLITE3_SHELL_AMALGAMATION>" >&2
  echo " e.g.: $0 shell.c" >&2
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

stage miniz-include 1 sed '/#ifdef SQLITE_CUSTOM_INCLUDE/!{p;d;};n;n;n;a #if SQLITE3MC_USE_MINIZ != 0 && !defined(SQLITE_ENABLE_COMPRESS)\n#include "miniz.c"\n#ifdef SQLITE_HAVE_ZLIB\n#undef SQLITE_HAVE_ZLIB\n#endif\n#define SQLITE_HAVE_ZLIB 1\n#endif\n'
stage zlibwrap-include 2 sed '/#include <zlib.h>/c #include "zlibwrap.h"'
stage version-decl 1 sed '/^      cli_printf(stdout,$/c \      extern const char* sqlite3mc_version();\n      cli_printf(stdout,'
stage version-format 1 sed '/^            "SQLite version/c \            "SQLite version \%s \%.19s" \/\*extra-version-info\*\/\n            " (\%s)\\n" \/\*SQLite3-Multiple-Ciphers-version-info\*\/'
stage version-args 1 sed '/^            sqlite3_libversion(), sqlite3_sourceid());/c \            sqlite3_libversion(), sqlite3_sourceid(), sqlite3mc_version());'
stage version-print-decl 1 sed '/^          sqlite3_libversion(), sqlite3_sourceid());/a \    extern const char* sqlite3mc_version();\n    cli_printf(p->out, "\%s\\n", sqlite3mc_version());'
stage shutdown-before-leak-check 1 sed '/^  if( sqlite3_memory_used()>mem_main_enter ){/i \  sqlite3_shutdown();'
stage omit-shathree-begin 1 sed '/Begin ext\/misc\/shathree.c/i #ifndef SQLITE_OMIT_SHELL_SHATHREE'
stage omit-shathree-end 1 sed '/End ext\/misc\/shathree.c/a #endif'
stage omit-series-begin 1 sed '/Begin ext\/misc\/series.c/i #ifndef SQLITE_OMIT_SHELL_SERIES'
stage omit-series-end 1 sed '/End ext\/misc\/series.c/a #endif'
stage omit-regexp-begin 1 sed '/Begin ext\/misc\/regexp.c/i #ifndef SQLITE_OMIT_SHELL_REGEXP'
stage omit-regexp-end 1 sed '/End ext\/misc\/regexp.c/a #endif'
stage omit-shathree-init-begin 1 sed '/sqlite3_shathree_init(p->db, 0, 0);/i #ifndef SQLITE_OMIT_SHELL_SHATHREE'
stage omit-shathree-init-end 1 sed '/sqlite3_shathree_init(p->db, 0, 0);/a #endif'
stage omit-series-init-begin 1 sed '/sqlite3_series_init(p->db, 0, 0);/i #ifndef SQLITE_OMIT_SHELL_SERIES'
stage omit-series-init-end 1 sed '/sqlite3_series_init(p->db, 0, 0);/a #endif'
stage omit-regexp-init-begin 1 sed '/sqlite3_regexp_init(p->db, 0, 0);/i #ifndef SQLITE_OMIT_SHELL_REGEXP'
stage omit-regexp-init-end 1 sed '/sqlite3_regexp_init(p->db, 0, 0);/a #endif'

if [ "$NFAIL" -ne 0 ]; then
  die "$NFAIL of $NSTAGE patch stage(s) did not apply as expected; no output written"
fi
# Remove trailing blanks (the SQLite sources contain a number of lines with trailing blanks)
sed 's/[[:blank:]]*$//' "$CUR"
