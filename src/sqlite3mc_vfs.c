/*
** Name:        sqlite3mc_vfs.c
** Purpose:     Implementation of SQLite VFS for Multiple Ciphers
** Author:      Ulrich Telle
** Created:     2020-02-28
** Copyright:   (c) 2020-2023 Ulrich Telle
** License:     MIT
*/

#include "sqlite3mc_vfs.h"
#include "sqlite3.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "mystdint.h"

/*
** Type definitions
*/

typedef struct sqlite3mc_file sqlite3mc_file;
typedef struct sqlite3mc_vfs sqlite3mc_vfs;
typedef struct mcTempCipher mcTempCipher;

/*
** Maximum number of reserved bytes per page remembered for the version check
** of page 1 (see mcReadVersionCheck); SQLite allows at most 255 reserved bytes
*/
#define MC_VERSION_TRAILER_MAX 256

/*
** SQLite3 Multiple Ciphers file structure
*/

struct sqlite3mc_file
{
  sqlite3_file base;           /* sqlite3_file I/O methods */
  sqlite3_file* pFile;         /* Real underlying OS file */
  sqlite3mc_vfs* pVfsMC;       /* Pointer to the sqlite3mc_vfs object */
  const char* zFileName;       /* File name */
  int openFlags;               /* Open flags */
  sqlite3mc_file* pMainNext;   /* Next main db file */
  sqlite3mc_file* pMainDb;     /* Main database to which this one is attached */
  Codec* codec;                /* Codec if encrypted */
  unsigned int pageNo;         /* Page number (in case of journal files) */
  int pageSize;                /* Page size of temporary or transient database; WAL file: cached WAL page size */
  sqlite3_int64 pageNoOffset;  /* Offset of the last page number seen in the main journal */
  sqlite3_int64 checksumOffset;/* Offset of the last checksum seen in the main journal */
  int afterPage;               /* Last operation processed a page; a following */
                               /* 4-byte operation is the record checksum */
  mcTempCipher* tempCipher;    /* Cipher of a temporary file opened without a name */
  unsigned int nPagesTxnStart; /* Size of the database in pages at the start of the current */
                               /* write transaction (MC_PAGES_UNKNOWN if not known) */
  /* Main database file: remembered values of the version check of page 1 (see mcReadVersionCheck) */
  int verTrailerLen;           /* Length of the remembered reserved bytes, 0 = nothing remembered */
  Codec* verCodec;             /* Codec used for the remembered values */
  void* verCipher;             /* Read cipher used for the remembered values */
  unsigned char verTrailer[MC_VERSION_TRAILER_MAX]; /* Raw reserved bytes of page 1 */
  unsigned char verBytes[16];  /* Decrypted bytes 24..39 of page 1 */
  int ckptCopy;                /* Main db: 1 between SQLITE_FCNTL_CKPT_START and _DONE, */
                               /* if WAL frames are copied without decryption */
  const void* ckptCopyBuffer;  /* Main db: buffer of the last WAL frame read without */
                               /* decryption, not yet written (see mcCkptCopyStart) */
};

static void mcVersionCheckReset(sqlite3mc_file* mcFile);

/* Value of nPagesTxnStart if the database size at the start of the transaction is not known */
#define MC_PAGES_UNKNOWN 0xFFFFFFFFu

/*
** SQLite3 Multiple Ciphers VFS structure
*/

struct sqlite3mc_vfs
{
  sqlite3_vfs base;      /* Multiple Ciphers VFS shim methods */
  sqlite3_mutex* mutex;  /* Mutex to protect pMain */
  sqlite3mc_file* pMain; /* List of main database files */
};

#define REALVFS(p) ((sqlite3_vfs*)(((sqlite3mc_vfs*)(p))->base.pAppData))
#define REALFILE(p) (((sqlite3mc_file*)(p))->pFile)

/*
** Prototypes for VFS methods
*/

static int mcVfsOpen(sqlite3_vfs* pVfs, const char* zName, sqlite3_file* pFile, int flags, int* pOutFlags);
static int mcVfsDelete(sqlite3_vfs* pVfs, const char* zName, int syncDir);
static int mcVfsAccess(sqlite3_vfs* pVfs, const char* zName, int flags, int* pResOut);
static int mcVfsFullPathname(sqlite3_vfs* pVfs, const char* zName, int nOut, char* zOut);
static void* mcVfsDlOpen(sqlite3_vfs* pVfs, const char* zFilename);
static void mcVfsDlError(sqlite3_vfs* pVfs, int nByte, char* zErrMsg);
static void (*mcVfsDlSym(sqlite3_vfs* pVfs, void* p, const char* zSymbol))(void);
static void mcVfsDlClose(sqlite3_vfs* pVfs, void* p);
static int mcVfsRandomness(sqlite3_vfs* pVfs, int nByte, char* zOut);
static int mcVfsSleep(sqlite3_vfs* pVfs, int microseconds);
static int mcVfsCurrentTime(sqlite3_vfs* pVfs, double* pOut);
static int mcVfsGetLastError(sqlite3_vfs* pVfs, int nErr, char* zOut);
static int mcVfsCurrentTimeInt64(sqlite3_vfs* pVfs, sqlite3_int64* pOut);
static int mcVfsSetSystemCall(sqlite3_vfs* pVfs, const char* zName, sqlite3_syscall_ptr pNewFunc);
static sqlite3_syscall_ptr mcVfsGetSystemCall(sqlite3_vfs* pVfs, const char* zName);
static const char* mcVfsNextSystemCall(sqlite3_vfs* pVfs, const char* zName);

/*
** Prototypes for IO methods
*/

static int mcIoClose(sqlite3_file* pFile);
static int mcIoRead(sqlite3_file* pFile, void*, int iAmt, sqlite3_int64 iOfst);
static int mcIoWrite(sqlite3_file* pFile,const void*,int iAmt, sqlite3_int64 iOfst);
static int mcIoTruncate(sqlite3_file* pFile, sqlite3_int64 size);
static int mcIoSync(sqlite3_file* pFile, int flags);
static int mcIoFileSize(sqlite3_file* pFile, sqlite3_int64* pSize);
static int mcIoLock(sqlite3_file* pFile, int lock);
static int mcIoUnlock(sqlite3_file* pFile, int lock);
static int mcIoCheckReservedLock(sqlite3_file* pFile, int *pResOut);
static int mcIoFileControl(sqlite3_file* pFile, int op, void *pArg);
static int mcIoSectorSize(sqlite3_file* pFile);
static int mcIoDeviceCharacteristics(sqlite3_file* pFile);
static int mcIoShmMap(sqlite3_file* pFile, int iPg, int pgsz, int map, void volatile** p);
static int mcIoShmLock(sqlite3_file* pFile, int offset, int n, int flags);
static void mcIoShmBarrier(sqlite3_file* pFile);
static int mcIoShmUnmap(sqlite3_file* pFile, int deleteFlag);
static int mcIoFetch(sqlite3_file* pFile, sqlite3_int64 iOfst, int iAmt, void** pp);
static int mcIoUnfetch(sqlite3_file* pFile, sqlite3_int64 iOfst, void* p);

/*
** Encryption of temporary files
**
** SQLite opens temporary files without a name: temporary and transient
** databases, temporary journals, sorter files and statement journals. Such a
** file is private and deleted on close (see xOpen in sqlite3.h), and it can't
** be linked to the codec of a database. Therefore every file opened without a
** name is encrypted with its own random key, which exists only in memory and
** is wiped when the file is closed.
**
** A file is encrypted in blocks with ChaCha20. Each block is stored with the
** value of a counter in front of it, which the file increments for every block
** it writes, so the offsets within the file move by 8 bytes per block. The
** counter is the nonce of the block and is read back from the file, so no
** state per block has to be kept in memory. A write that appends to the last
** block continues its keystream, every other write re-encrypts the block with
** the next counter value. A keystream is therefore never used twice.
**
** Blocks below the last one are always complete, so the size of the file tells
** how many bytes of the last block are valid. A block that was never written
** holds the counter value 0 and reads as zeros.
**
** The encryption protects the confidentiality of temporary files, not their
** integrity.
*/

#ifndef SQLITE3MC_ENCRYPT_TEMP_FILES
#define SQLITE3MC_ENCRYPT_TEMP_FILES 1
#endif

#define MC_TEMP_BLOCK 4096         /* Block size unless the page size is known (databases) or smaller (sorter) */
#define MC_TEMP_MAX_BLOCK 65536    /* Largest database page size SQLite supports */
#define MC_TEMP_HEADER 8           /* Size of the counter in front of every block */
#define MC_TEMP_MAX_BROKEN 8       /* Blocks whose failed write is remembered individually */

struct mcTempCipher
{
  uint8_t key[32];             /* Random key */
  int blockSize;               /* Payload bytes per block */
  sqlite3_uint64 counter;      /* Last counter value used; 0 if nothing was written yet */
  sqlite3_int64 size;          /* Size of the file as SQLite sees it */
  sqlite3_int64 iTail;         /* Block whose keystream may be continued, or -1 */
  sqlite3_uint64 tailCounter;  /* Counter value of that block */
  int nTailUsed;               /* Bytes of its keystream that are already used */
  sqlite3_int64 aBroken[MC_TEMP_MAX_BROKEN];
                               /* Blocks left unreadable by a failed write */
  int nBroken;                 /* Entries used in aBroken */
  int allBroken;               /* More blocks were broken than aBroken can hold */
  int tailStale;               /* Data of a failed write or discarded data may still sit */
                               /* behind the end */
  uint8_t* buffer;             /* Work buffer for one block, allocated when the block size is
                               ** known; holds only ciphertext between calls, and SQLite uses a
                               ** file from one thread at a time */
};

/*
** Create the cipher of a temporary file with a fresh random key
*/
static mcTempCipher* mcTempCipherCreate(void)
{
  mcTempCipher* pTemp = (mcTempCipher*) sqlite3_malloc(sizeof(mcTempCipher));
  if (pTemp != NULL)
  {
    memset(pTemp, 0, sizeof(mcTempCipher));
    pTemp->blockSize = MC_TEMP_BLOCK;
    pTemp->iTail = -1;
    chacha20_rng(pTemp->key, sizeof(pTemp->key));
  }
  return pTemp;
}

/*
** Wipe and release the cipher of a temporary file
*/
static void mcTempCipherFree(mcTempCipher* pTemp)
{
  if (pTemp != NULL)
  {
    if (pTemp->buffer != NULL)
    {
      sqlite3mcSecureZeroMemory(pTemp->buffer, (size_t) (MC_TEMP_HEADER + pTemp->blockSize));
      sqlite3_free(pTemp->buffer);
    }
    sqlite3mcSecureZeroMemory(pTemp, sizeof(mcTempCipher));
    sqlite3_free(pTemp);
  }
}

/*
** The work buffer is allocated when the first write has settled the block size
*/
static int mcTempBufferAllocated(mcTempCipher* pTemp)
{
  if (pTemp->buffer == NULL)
  {
    pTemp->buffer = (uint8_t*) sqlite3_malloc(MC_TEMP_HEADER + pTemp->blockSize);
    if (pTemp->buffer == NULL) return SQLITE_NOMEM;
  }
  return SQLITE_OK;
}

/*
** Position of a block in the file
*/
static sqlite3_int64 mcTempSlot(mcTempCipher* pTemp, sqlite3_int64 iBlock)
{
  return iBlock * (MC_TEMP_HEADER + pTemp->blockSize);
}

/*
** Payload bytes of a block that belong to the file
*/
static int mcTempBlockValid(mcTempCipher* pTemp, sqlite3_int64 iBlock)
{
  sqlite3_int64 start = iBlock * pTemp->blockSize;
  if (pTemp->size <= start) return 0;
  return (pTemp->size - start < pTemp->blockSize) ? (int) (pTemp->size - start) : pTemp->blockSize;
}

/*
** Blocks whose rewrite failed are unreadable; if there are more of them than
** can be remembered, the whole file is treated as unreadable
*/
static int mcTempBlockIsBroken(mcTempCipher* pTemp, sqlite3_int64 iBlock)
{
  int i;
  if (pTemp->allBroken) return 1;
  for (i = 0; i < pTemp->nBroken; i++)
  {
    if (pTemp->aBroken[i] == iBlock) return 1;
  }
  return 0;
}

static void mcTempBlockMarkBroken(mcTempCipher* pTemp, sqlite3_int64 iBlock)
{
  if (mcTempBlockIsBroken(pTemp, iBlock)) return;
  if (pTemp->nBroken < MC_TEMP_MAX_BROKEN) pTemp->aBroken[pTemp->nBroken++] = iBlock;
  else pTemp->allBroken = 1;
}

static void mcTempClearBroken(mcTempCipher* pTemp, sqlite3_int64 iBlock)
{
  int i;
  for (i = 0; i < pTemp->nBroken; i++)
  {
    if (pTemp->aBroken[i] == iBlock) pTemp->aBroken[i] = pTemp->aBroken[--pTemp->nBroken];
  }
}

/*
** Blocks that a truncate removed are no longer unreadable
*/
static void mcTempClearBrokenFrom(mcTempCipher* pTemp, sqlite3_int64 iFirst)
{
  int i;
  for (i = 0; i < pTemp->nBroken; )
  {
    if (pTemp->aBroken[i] >= iFirst)
      pTemp->aBroken[i] = pTemp->aBroken[--pTemp->nBroken];
    else
      i++;
  }
}

/*
** XOR the keystream of a counter value into data, which starts at byte iOff of
** the block
*/
static void mcTempXorKeystream(mcTempCipher* pTemp, sqlite3_uint64 counter,
                               uint8_t* data, int iOff, int n)
{
  uint8_t nonce[12];
  uint32_t block = (uint32_t) (iOff / 64);
  int skip = iOff % 64;
  int i;
  memset(nonce, 0, sizeof(nonce));
  for (i = 0; i < 8; i++) nonce[i] = (uint8_t) (counter >> (8 * i));
  if (skip > 0)
  {
    uint8_t ks[64];
    int m = (n < 64 - skip) ? n : 64 - skip;
    memset(ks, 0, sizeof(ks));
    chacha20_xor(ks, sizeof(ks), pTemp->key, nonce, block++);
    for (i = 0; i < m; i++) data[i] ^= ks[skip + i];
    sqlite3mcSecureZeroMemory(ks, sizeof(ks));
    data += m;
    n -= m;
  }
  if (n > 0)
  {
    chacha20_xor(data, (size_t) n, pTemp->key, nonce, block);
  }
}

/*
** Read the counter value in front of a block; 0 means the block was never
** written
*/
static sqlite3_uint64 mcTempCounterOf(const uint8_t* header)
{
  sqlite3_uint64 counter = 0;
  int i;
  for (i = 0; i < 8; i++) counter |= ((sqlite3_uint64) header[i]) << (8 * i);
  return counter;
}

static void mcTempPutCounter(uint8_t* header, sqlite3_uint64 counter)
{
  int i;
  for (i = 0; i < 8; i++) header[i] = (uint8_t) (counter >> (8 * i));
}

/*
** Remove what sits behind the end of the file: the rest of a failed write, or
** the blocks that a truncate kept because the file has a chunk size. Their
** counter value is cleared, also if only a part of it was kept, so that they
** read as never written.
*/
static void mcTempDropTail(sqlite3mc_file* mcFile)
{
  static const uint8_t zero[MC_TEMP_HEADER] = { 0 };
  mcTempCipher* pTemp = mcFile->tempCipher;
  sqlite3_file* pReal = REALFILE(mcFile);
  sqlite3_int64 slot = MC_TEMP_HEADER + pTemp->blockSize;
  sqlite3_int64 iBlock = pTemp->size / pTemp->blockSize;
  int iOff = (int) (pTemp->size % pTemp->blockSize);
  sqlite3_int64 physical = iBlock * slot + (iOff > 0 ? MC_TEMP_HEADER + iOff : 0);
  sqlite3_int64 kept = 0;
  sqlite3_int64 b = (pTemp->size + pTemp->blockSize - 1) / pTemp->blockSize;

  pTemp->tailStale = (pReal->pMethods->xTruncate(pReal, physical) != SQLITE_OK);
  if (pReal->pMethods->xFileSize(pReal, &kept) != SQLITE_OK) { pTemp->tailStale = 1; return; }
  while (b * slot < kept)
  {
    if (pReal->pMethods->xWrite(pReal, zero, MC_TEMP_HEADER, b * slot) != SQLITE_OK)
    {
      mcTempBlockMarkBroken(pTemp, b);
      pTemp->tailStale = 1;
    }
    b++;
  }
}

/*
** Read from a temporary file. Everything that was never written, and
** everything behind the end of the file, is returned as zeros.
*/
static int mcTempRead(sqlite3mc_file* mcFile, void* buffer, int count, sqlite3_int64 offset)
{
  mcTempCipher* pTemp = mcFile->tempCipher;
  sqlite3_file* pReal = REALFILE(mcFile);
  sqlite3_int64 pos, end = offset + count;
  int rc = SQLITE_OK;
  assert(offset >= 0 && count >= 0);
  if (end > pTemp->size) rc = SQLITE_IOERR_SHORT_READ;
  for (pos = offset; pos < end; )
  {
    sqlite3_int64 iBlock = pos / pTemp->blockSize;
    int iOff = (int) (pos % pTemp->blockSize);
    int n = (pTemp->blockSize - iOff < end - pos) ? pTemp->blockSize - iOff : (int) (end - pos);
    int nValid = mcTempBlockValid(pTemp, iBlock);
    int nDecrypt = 0;
    uint8_t* data = (uint8_t*) buffer + (pos - offset);

    if (mcTempBlockIsBroken(pTemp, iBlock)) return SQLITE_IOERR_READ;
    if (iOff < nValid)
    {
      int nRead = MC_TEMP_HEADER + iOff + n;
      sqlite3_uint64 counter;
      if (mcTempBufferAllocated(pTemp) != SQLITE_OK) return SQLITE_NOMEM;
      int rcRead = pReal->pMethods->xRead(pReal, pTemp->buffer, nRead, mcTempSlot(pTemp, iBlock));
      if (rcRead != SQLITE_OK && rcRead != SQLITE_IOERR_SHORT_READ) return rcRead;
      counter = mcTempCounterOf(pTemp->buffer);
      if (counter != 0)
      {
        nDecrypt = (iOff + n < nValid) ? n : nValid - iOff;
        memcpy(data, pTemp->buffer + MC_TEMP_HEADER + iOff, (size_t) nDecrypt);
        mcTempXorKeystream(pTemp, counter, data, iOff, nDecrypt);
      }
    }
    if (nDecrypt < n) memset(data + nDecrypt, 0, (size_t) (n - nDecrypt));
    pos += n;
  }
  return rc;
}

/*
** Write one block: the counter value and the payload from the work buffer, or
** only the new bytes when the keystream of the block is continued
*/
static int mcTempWriteBlock(sqlite3mc_file* mcFile, sqlite3_int64 iBlock, int iStart, int nEnd,
                            sqlite3_uint64 counter)
{
  mcTempCipher* pTemp = mcFile->tempCipher;
  sqlite3_file* pReal = REALFILE(mcFile);
  mcTempXorKeystream(pTemp, counter, pTemp->buffer + MC_TEMP_HEADER + iStart, iStart, nEnd - iStart);
  if (iStart == 0)
  {
    mcTempPutCounter(pTemp->buffer, counter);
    return pReal->pMethods->xWrite(pReal, pTemp->buffer, MC_TEMP_HEADER + nEnd, mcTempSlot(pTemp, iBlock));
  }
  return pReal->pMethods->xWrite(pReal, pTemp->buffer + MC_TEMP_HEADER + iStart, nEnd - iStart,
                                 mcTempSlot(pTemp, iBlock) + MC_TEMP_HEADER + iStart);
}

/*
** Fill up the last, incomplete block of the file with zeros, so that a write
** behind it never leaves a partly written block in the middle of the file
*/
static int mcTempWrite(sqlite3mc_file* mcFile, const void* buffer, int count, sqlite3_int64 offset);

static int mcTempFillTail(sqlite3mc_file* mcFile, sqlite3_int64 iBlock)
{
  static const uint8_t zeros[MC_TEMP_BLOCK] = { 0 };
  mcTempCipher* pTemp = mcFile->tempCipher;
  sqlite3_int64 iLast = (pTemp->size > 0) ? (pTemp->size - 1) / pTemp->blockSize : -1;
  int nValid, nFill;
  if (iLast < 0 || iLast >= iBlock) return SQLITE_OK;
  nValid = mcTempBlockValid(pTemp, iLast);
  if (nValid == 0 || nValid == pTemp->blockSize) return SQLITE_OK;
  for (nFill = pTemp->blockSize - nValid; nFill > 0; )
  {
    int n = (nFill < MC_TEMP_BLOCK) ? nFill : MC_TEMP_BLOCK;
    int rc = mcTempWrite(mcFile, zeros, n, pTemp->size);
    if (rc != SQLITE_OK) return rc;
    nFill -= n;
  }
  return SQLITE_OK;
}

/*
** Encrypt and write to a temporary file, block by block
*/
static int mcTempWrite(sqlite3mc_file* mcFile, const void* buffer, int count, sqlite3_int64 offset)
{
  mcTempCipher* pTemp = mcFile->tempCipher;
  sqlite3_file* pReal = REALFILE(mcFile);
  sqlite3_int64 pos, end = offset + count;
  int rc;
  assert(offset >= 0 && count >= 0);
  if (pTemp->buffer == NULL &&
      (mcFile->openFlags & (SQLITE_OPEN_TEMP_DB | SQLITE_OPEN_TRANSIENT_DB)) &&
      count >= 512 && count <= MC_TEMP_MAX_BLOCK && (count & (count - 1)) == 0 && offset % count == 0)
  {
    /* A database uses its page size as block size, so that writing a page
    ** never rewrites another; the first write tells the size */
    pTemp->blockSize = count;
  }
  if (mcTempBufferAllocated(pTemp) != SQLITE_OK) return SQLITE_NOMEM;

  if (offset > pTemp->size)
  {
    /* Only the last block of a file may be incomplete, and nothing that a
    ** failed write left behind its end may look like a block */
    rc = mcTempFillTail(mcFile, offset / pTemp->blockSize);
    if (rc != SQLITE_OK) return rc;
    if (pTemp->tailStale) mcTempDropTail(mcFile);
  }
  for (pos = offset; pos < end; )
  {
    sqlite3_int64 iBlock = pos / pTemp->blockSize;
    int iOff = (int) (pos % pTemp->blockSize);
    int n = (pTemp->blockSize - iOff < end - pos) ? pTemp->blockSize - iOff : (int) (end - pos);
    int nValid = mcTempBlockValid(pTemp, iBlock);
    sqlite3_uint64 counter;
    int iStart;  /* First byte of the block to encrypt and write */
    int nKeep;   /* Bytes at the start of the block whose content is kept */
    int nEnd;    /* Bytes of the block that are valid afterwards */

    if (iBlock == pTemp->iTail && iOff == pTemp->nTailUsed && nValid == iOff)
    {
      /* Append: the keystream of the block behind its valid part is unused */
      counter = pTemp->tailCounter;
      iStart = nKeep = iOff;
    }
    else
    {
      /* Rewrite the block with the next counter value, keeping the bytes
      ** before and behind the new data */
      counter = ++pTemp->counter;
      iStart = nKeep = 0;
      if (nValid > 0 && (iOff > 0 || iOff + n < nValid))
      {
        sqlite3_uint64 old;
        if (mcTempBlockIsBroken(pTemp, iBlock)) return SQLITE_IOERR_WRITE;
        nKeep = nValid;
        rc = pReal->pMethods->xRead(pReal, pTemp->buffer, MC_TEMP_HEADER + nKeep, mcTempSlot(pTemp, iBlock));
        if (rc != SQLITE_OK) return (rc == SQLITE_IOERR_SHORT_READ) ? SQLITE_IOERR_READ : rc;
        old = mcTempCounterOf(pTemp->buffer);
        if (old != 0) mcTempXorKeystream(pTemp, old, pTemp->buffer + MC_TEMP_HEADER, 0, nKeep);
        else memset(pTemp->buffer + MC_TEMP_HEADER, 0, (size_t) nKeep);
      }
    }
    /* A gap before the new data reads as zeros */
    if (nKeep < iOff) memset(pTemp->buffer + MC_TEMP_HEADER + nKeep, 0, (size_t) (iOff - nKeep));
    memcpy(pTemp->buffer + MC_TEMP_HEADER + iOff, (const uint8_t*) buffer + (pos - offset), (size_t) n);

    nEnd = (iOff + n > nKeep) ? iOff + n : nKeep;
    rc = mcTempWriteBlock(mcFile, iBlock, iStart, nEnd, counter);
    pTemp->iTail = iBlock;
    pTemp->tailCounter = counter;
    pTemp->nTailUsed = nEnd;
    if (rc != SQLITE_OK)
    {
      /* Bytes behind the end of the file read as zeros, as if the write had
      ** not happened. If the write reached into the part of the block that was
      ** already valid, reading the block fails until it is written completely
      ** again, because half of it may still be encrypted with the old counter
      ** value. */
      if (iStart < nValid) mcTempBlockMarkBroken(pTemp, iBlock);
      mcTempDropTail(mcFile);
      return rc;
    }
    if (iStart == 0) mcTempClearBroken(pTemp, iBlock);
    if (iBlock * pTemp->blockSize + pTemp->nTailUsed > pTemp->size)
    {
      pTemp->size = iBlock * pTemp->blockSize + pTemp->nTailUsed;
    }
    pos += n;
  }
  return SQLITE_OK;
}

/*
** Truncate a temporary file. The counter values are kept, so no keystream is
** used twice when the file grows again.
*/
static int mcTempTruncate(sqlite3mc_file* mcFile, sqlite3_int64 size)
{
  mcTempCipher* pTemp = mcFile->tempCipher;
  sqlite3_int64 iBlock = size / pTemp->blockSize;
  int iOff = (int) (size % pTemp->blockSize);
  sqlite3_int64 physical = mcTempSlot(pTemp, iBlock) + (iOff > 0 ? MC_TEMP_HEADER + iOff : 0);
  int rc;
  if (size > pTemp->size)
  {
    rc = mcTempFillTail(mcFile, iBlock);
    if (rc != SQLITE_OK) return rc;
    /* Old blocks behind the end must not become part of the file again */
    if (pTemp->tailStale) mcTempDropTail(mcFile);
  }
  rc = REALFILE(mcFile)->pMethods->xTruncate(REALFILE(mcFile), physical);
  if (rc == SQLITE_OK)
  {
    pTemp->size = size;
    mcTempClearBrokenFrom(pTemp, (size + pTemp->blockSize - 1) / pTemp->blockSize);
    mcTempDropTail(mcFile);
  }
  return rc;
}

/*
** Forget the content of a temporary file from the given size on, without
** touching the file on disk. The blocks behind the new end keep their old
** ciphertext, until they are written again with a new counter value, or until
** mcTempDropTail removes them, because a write leaves a gap or the file grows.
** The last block does not continue its keystream if a part of it was discarded,
** since nTailUsed still counts the discarded bytes.
*/
static void mcTempDiscard(mcTempCipher* pTemp, sqlite3_int64 size)
{
  if (size < pTemp->size)
  {
    pTemp->size = size;
    pTemp->tailStale = 1;
    mcTempClearBrokenFrom(pTemp, (size + pTemp->blockSize - 1) / pTemp->blockSize);
  }
}

/*
** Size of a temporary file as SQLite sees it, without the counter values
*/
static int mcTempFileSize(sqlite3mc_file* mcFile, sqlite3_int64* pSize)
{
  *pSize = mcFile->tempCipher->size;
  return SQLITE_OK;
}

#define SQLITE3MC_VFS_NAME ("multipleciphers")

#define SQLITE3MC_FCNTL_PVFS   0x3f98c078
#define SQLITE3MC_FCNTL_PCODEC 0x3f98c079

/*
** Header sizes of WAL journal files
*/
static const int walFrameHeaderSize = 24;
static const int walFileHeaderSize = 32;

/*
** Global I/O method structure of SQLite3 Multiple Ciphers VFS
*/

#define IOMETHODS_VERSION_MIN 1
#define IOMETHODS_VERSION_MAX 3
#define IOMETHODS_VERSION_NOSHM 4

static sqlite3_io_methods mcIoMethodsGlobal1 =
{
  1,                          /* iVersion */
  mcIoClose,                  /* xClose */
  mcIoRead,                   /* xRead */
  mcIoWrite,                  /* xWrite */
  mcIoTruncate,               /* xTruncate */
  mcIoSync,                   /* xSync */
  mcIoFileSize,               /* xFileSize */
  mcIoLock,                   /* xLock */
  mcIoUnlock,                 /* xUnlock */
  mcIoCheckReservedLock,      /* xCheckReservedLock */
  mcIoFileControl,            /* xFileControl */
  mcIoSectorSize,             /* xSectorSize */
  mcIoDeviceCharacteristics,  /* xDeviceCharacteristics */
  0,                          /* xShmMap */
  0,                          /* xShmLock */
  0,                          /* xShmBarrier */
  0,                          /* xShmUnmap */
  0,                          /* xFetch */
  0,                          /* xUnfetch */
};

static sqlite3_io_methods mcIoMethodsGlobal2 =
{
  2,                          /* iVersion */
  mcIoClose,                  /* xClose */
  mcIoRead,                   /* xRead */
  mcIoWrite,                  /* xWrite */
  mcIoTruncate,               /* xTruncate */
  mcIoSync,                   /* xSync */
  mcIoFileSize,               /* xFileSize */
  mcIoLock,                   /* xLock */
  mcIoUnlock,                 /* xUnlock */
  mcIoCheckReservedLock,      /* xCheckReservedLock */
  mcIoFileControl,            /* xFileControl */
  mcIoSectorSize,             /* xSectorSize */
  mcIoDeviceCharacteristics,  /* xDeviceCharacteristics */
  mcIoShmMap,                 /* xShmMap */
  mcIoShmLock,                /* xShmLock */
  mcIoShmBarrier,             /* xShmBarrier */
  mcIoShmUnmap,               /* xShmUnmap */
  0,                          /* xFetch */
  0,                          /* xUnfetch */
};

static sqlite3_io_methods mcIoMethodsGlobal3 =
{
  3,                          /* iVersion */
  mcIoClose,                  /* xClose */
  mcIoRead,                   /* xRead */
  mcIoWrite,                  /* xWrite */
  mcIoTruncate,               /* xTruncate */
  mcIoSync,                   /* xSync */
  mcIoFileSize,               /* xFileSize */
  mcIoLock,                   /* xLock */
  mcIoUnlock,                 /* xUnlock */
  mcIoCheckReservedLock,      /* xCheckReservedLock */
  mcIoFileControl,            /* xFileControl */
  mcIoSectorSize,             /* xSectorSize */
  mcIoDeviceCharacteristics,  /* xDeviceCharacteristics */
  mcIoShmMap,                 /* xShmMap */
  mcIoShmLock,                /* xShmLock */
  mcIoShmBarrier,             /* xShmBarrier */
  mcIoShmUnmap,               /* xShmUnmap */
  mcIoFetch,                  /* xFetch */
  mcIoUnfetch,                /* xUnfetch */
};

static sqlite3_io_methods mcIoMethodsGlobal4 =
{
  3,                          /* iVersion */
  mcIoClose,                  /* xClose */
  mcIoRead,                   /* xRead */
  mcIoWrite,                  /* xWrite */
  mcIoTruncate,               /* xTruncate */
  mcIoSync,                   /* xSync */
  mcIoFileSize,               /* xFileSize */
  mcIoLock,                   /* xLock */
  mcIoUnlock,                 /* xUnlock */
  mcIoCheckReservedLock,      /* xCheckReservedLock */
  mcIoFileControl,            /* xFileControl */
  mcIoSectorSize,             /* xSectorSize */
  mcIoDeviceCharacteristics,  /* xDeviceCharacteristics */
  0,                          /* xShmMap */
  0,                          /* xShmLock */
  0,                          /* xShmBarrier */
  0,                          /* xShmUnmap */
  mcIoFetch,                  /* xFetch */
  mcIoUnfetch,                /* xUnfetch */
};

static sqlite3_io_methods* mcIoMethodsGlobal[] =
  { 0, &mcIoMethodsGlobal1 , &mcIoMethodsGlobal2 , &mcIoMethodsGlobal3, &mcIoMethodsGlobal4 };

/*
** Internal functions
*/

/*
** Add an item to the list of main database files, if it is not already present.
*/
static void mcMainListAdd(sqlite3mc_file* pFile)
{
  assert( (pFile->openFlags & SQLITE_OPEN_MAIN_DB) );
  sqlite3_mutex_enter(pFile->pVfsMC->mutex);
  pFile->pMainNext = pFile->pVfsMC->pMain;
  pFile->pVfsMC->pMain = pFile;
  sqlite3_mutex_leave(pFile->pVfsMC->mutex);
}

/*
** Remove an item from the list of main database files.
*/
static void mcMainListRemove(sqlite3mc_file* pFile)
{
  sqlite3mc_file** pMainPrev;
  sqlite3_mutex_enter(pFile->pVfsMC->mutex);
  for (pMainPrev = &pFile->pVfsMC->pMain; *pMainPrev && *pMainPrev != pFile; pMainPrev = &((*pMainPrev)->pMainNext)){}
  if (*pMainPrev) *pMainPrev = pFile->pMainNext;
  pFile->pMainNext = 0;
  sqlite3_mutex_leave(pFile->pVfsMC->mutex);
}

/*
** Given that zFileName points to a buffer containing a database file name passed to
** either the xOpen() or xAccess() VFS method, search the list of main database files
** for a file handle opened by the same database connection on the corresponding
** database file.
*/
static sqlite3mc_file* mcFindDbMainFileName(sqlite3mc_vfs* mcVfs, const char* zFileName)
{
  sqlite3mc_file* pDb;
  sqlite3_mutex_enter(mcVfs->mutex);
  for (pDb = mcVfs->pMain; pDb && pDb->zFileName != zFileName; pDb = pDb->pMainNext){}
  sqlite3_mutex_leave(mcVfs->mutex);
  return pDb;
}

/*
** Find a pointer to the Multiple Ciphers VFS in use for a database connection.
*/
static sqlite3mc_vfs* mcFindVfs(sqlite3* db, const char* zDbName)
{
  int dbIndex = (zDbName) ? sqlite3FindDbName(db, zDbName) : 0;
  Btree* pBt = (dbIndex >= 0) ? db->aDb[dbIndex].pBt : NULL;
  sqlite3_vfs* dbVfs = (pBt != NULL) ? sqlite3BtreePager(pBt)->pVfs : NULL;

  sqlite3mc_vfs* pVfsMC = NULL;
  if (dbVfs && dbVfs->xOpen == mcVfsOpen)
  {
    /* The top level VFS is a Multiple Ciphers VFS */
    pVfsMC = (sqlite3mc_vfs*)(dbVfs);
  }
  else
  {
    /*
    ** The top level VFS is not a Multiple Ciphers VFS.
    ** Retrieve the Multiple Ciphers VFS via file control function,
    ** if it is included in the VFS stack.
    */
    sqlite3mc_vfs* pVfs = NULL;
    if ((sqlite3_file_control(db, zDbName, SQLITE3MC_FCNTL_PVFS, &pVfs) == SQLITE_OK) &&
        (pVfs && pVfs->base.xOpen == mcVfsOpen))
    {
      pVfsMC = pVfs;
    }
  }
  return pVfsMC;
}

/*
** Check whether the VFS of the database file corresponding
** to the database schema name supports encryption.
*/
SQLITE_PRIVATE int sqlite3mcIsEncryptionSupported(sqlite3* db, const char* zDbName)
{
  sqlite3mc_vfs* pVfsMC = mcFindVfs(db, zDbName);
  return (pVfsMC != NULL);
}

/*
** Find the codec of the database file
** corresponding to the database schema name.
*/
SQLITE_PRIVATE Codec* sqlite3mcGetCodec(sqlite3* db, const char* zDbName)
{
  Codec* codec = NULL;
  sqlite3mc_vfs* pVfsMC = mcFindVfs(db, zDbName);

  if (pVfsMC)
  {
    const char* dbFileName = sqlite3_db_filename(db, zDbName);
    sqlite3mc_file* pDbMain = mcFindDbMainFileName(pVfsMC, dbFileName);
    if (pDbMain)
    {
      codec = pDbMain->codec;
    }
  }
  return codec;
}

/*
** Find the codec of the main database file.
*/
SQLITE_PRIVATE Codec* sqlite3mcGetMainCodec(sqlite3* db)
{
  return sqlite3mcGetCodec(db, "main");
}

static Codec* mcGetCodecFromBtree(Btree* pBt)
{
  Codec* codec = NULL;
  Pager* pPager = sqlite3BtreePager(pBt);
  if (pPager->fd && pPager->fd->pMethods)   /* corresponds to isOpen(fd) */
  {
    sqlite3OsFileControlHint(pPager->fd, SQLITE3MC_FCNTL_PCODEC, &codec);
  }
  return codec;
}

SQLITE_PRIVATE int sqlite3mcIsAnyDbEncrypted(sqlite3* db)
{
  int encrypted = -1;
  if (db != NULL)
  {
    int nDb = db->nDb;
    int j;
    encrypted = 0;
    for (j = 0; j < nDb; ++j)
    {
      if (j == 1) continue;
      Codec* codec = mcGetCodecFromBtree(db->aDb[j].pBt);
      if (codec != NULL && sqlite3mcIsEncrypted(codec))
      {
        encrypted = 1;
        break;
      }
    }
  }
  return encrypted;
}

static int mcCheckEncryptTempDb(sqlite3mc_file* mcFile, sqlite3* db)
{
  int encryptTempDb = -1;
  if (db != NULL && db->mcConfig != NULL && ((CodecConfig*)db->mcConfig)->m_globalConfigTable != NULL)
  {
    CodecParameter* globalCodecParams = ((CodecConfig*)db->mcConfig)->m_globalConfigTable;
    CipherParams* param = globalCodecParams[0].m_params;
    for (; param->m_name[0] != 0; ++param)
    {
      if (sqlite3_stricmp("encrypt_temp_db", param->m_name) == 0) break;
    }
    if (param->m_name[0] != 0)
    {
      encryptTempDb = param->m_value;
    }
  }
  return encryptTempDb != 0;
}

SQLITE_PRIVATE int sqlite3mcOpenTempFile(Pager* pPager, sqlite3_file* pFile)
{
  if (pFile != NULL && pPager != NULL)
  {
    if (sqlite3JournalIsInMemory(pFile))
    {
      MemJournal* pMemJournal = (MemJournal*)pFile;
      pMemJournal->mcDb = pPager->mcDb;
      pPager->mcDb = NULL;
    }
    else if (pFile->pMethods == &mcIoMethodsGlobal1 ||
             pFile->pMethods == &mcIoMethodsGlobal2 ||
             pFile->pMethods == &mcIoMethodsGlobal3 ||
             pFile->pMethods == &mcIoMethodsGlobal4)
    {
      sqlite3mc_file* mcFile = (sqlite3mc_file*)pFile;
      mcFile->pageSize = (int)pPager->pageSize;

      int forceEncrypt = mcCheckEncryptTempDb(mcFile, pPager->mcDb);
      if (!forceEncrypt && sqlite3mcIsAnyDbEncrypted(pPager->mcDb) == 0)
      {
        /* Remove temp cipher, if no database within this connection is encrypted */
        if (mcFile->tempCipher != NULL)
        {
          mcTempCipherFree(mcFile->tempCipher);
          mcFile->tempCipher = 0;
        }
      }
      pPager->mcDb = NULL;
    }
  }
  return 0;
}

SQLITE_PRIVATE int sqlite3mcOpenTempJournal(sqlite3* pDb, sqlite3_file* pFile)
{
  if (pFile != NULL &&
      (pFile->pMethods == &mcIoMethodsGlobal1 ||
       pFile->pMethods == &mcIoMethodsGlobal2 ||
       pFile->pMethods == &mcIoMethodsGlobal3 ||
       pFile->pMethods == &mcIoMethodsGlobal4))
  {
    sqlite3mc_file* mcFile = (sqlite3mc_file*)pFile;
    int forceEncrypt = mcCheckEncryptTempDb(mcFile, pDb);
    if (!forceEncrypt && sqlite3mcIsAnyDbEncrypted(pDb) == 0)
    {
      if (mcFile->tempCipher != NULL)
      {
        mcTempCipherFree(mcFile->tempCipher);
        mcFile->tempCipher = 0;
      }
    }
    if (mcFile->tempCipher != NULL && mcFile->tempCipher->buffer == NULL &&
        (mcFile->openFlags & SQLITE_OPEN_TEMP_JOURNAL) && pDb != NULL && pDb->aDb[0].pBt != NULL)
    {
      /* The sorter reads and writes its files in units of the page size of the
      ** main database. With larger blocks every write into the used part of a
      ** file would rewrite the rest of the block. */
      int pageSize = sqlite3BtreeGetPageSize(pDb->aDb[0].pBt);
      if (pageSize >= 512 && pageSize < MC_TEMP_BLOCK) mcFile->tempCipher->blockSize = pageSize;
    }
  }
  return 0;
}

/*
** SQLite reuses the sub-journal from the given offset on (see
** sqlite3PagerSavepoint), but truncates it only if it is held in memory. An
** encrypted file has to know which bytes are still in use, otherwise writing a
** part of a block decrypts and re-encrypts the obsolete rest of the block.
** Files that are not encrypted, or not handled directly by this VFS, are left
** alone.
*/
SQLITE_PRIVATE void sqlite3mcDiscardTempFile(sqlite3_file* pFile, sqlite3_int64 size)
{
  if (pFile != NULL &&
      (pFile->pMethods == &mcIoMethodsGlobal1 ||
       pFile->pMethods == &mcIoMethodsGlobal2 ||
       pFile->pMethods == &mcIoMethodsGlobal3 ||
       pFile->pMethods == &mcIoMethodsGlobal4))
  {
    sqlite3mc_file* mcFile = (sqlite3mc_file*)pFile;
    if (mcFile->tempCipher != NULL)
    {
      mcTempDiscard(mcFile->tempCipher, size);
    }
  }
}

SQLITE_PRIVATE int sqlite3mcIsBackupSupported(sqlite3* pSrc, const char* zSrc, sqlite3* pDest, const char* zDest)
{
  int ok = 1;
  if (pSrc != pDest)
  {
    Codec* codecSrc = sqlite3mcGetCodec(pSrc, zSrc);
    Codec* codecDest = sqlite3mcGetCodec(pDest, zDest);
    if (codecSrc && codecDest)
    {
      /* Both databases have a codec, are encrypted, and have the same page size */
      ok = sqlite3mcIsEncrypted(codecSrc) && sqlite3mcIsEncrypted(codecDest) &&
           (sqlite3mcGetPageSizeReadCipher(codecSrc) == sqlite3mcGetPageSizeWriteCipher(codecDest)) &&
           (sqlite3mcGetReservedReadCipher(codecSrc) == sqlite3mcGetReservedWriteCipher(codecDest));
    }
    else
    {
      /* At least one database has no codec */
      /* Backup supported if both databases are plain databases */
      ok = !codecSrc && !codecDest;
    }
  }
  return ok;
}

/*
** Set the codec of the database file with the given database file name.
**
** The parameter db, the handle of the database connection, is currently
** not used to determine the database file handle, for which the codec
** should be set. The reason is that for shared cache mode the database
** connection handle is not unique, and it is not even clear which
** connection handle is actually valid, because the association between
** connection handles and database file handles is not maintained properly.
*/
SQLITE_PRIVATE void sqlite3mcSetCodec(sqlite3* db, const char* zDbName, const char* zFileName, Codec* codec)
{
  sqlite3mc_file* pDbMain = NULL;
  sqlite3mc_vfs* pVfsMC = mcFindVfs(db, zDbName);
  if (pVfsMC)
  {
    pDbMain = mcFindDbMainFileName(pVfsMC, zFileName);
  }
  if (pDbMain)
  {
    Codec* prevCodec = pDbMain->codec;
    Codec* msgCodec = (codec) ? codec : prevCodec;
    pDbMain->codec = codec;
    mcVersionCheckReset(pDbMain);
    if (msgCodec)
    {
      /* Reset error state of pager */
      mcReportCodecError(sqlite3mcGetBtShared(msgCodec), SQLITE_OK);
    }
    if (prevCodec)
    {
      /*
      ** Free a codec that was already associated with this main database file handle
      */
      sqlite3mcCodecFree(prevCodec);
    }
  }
  else
  {
    /*
    ** No main database file handle found, free codec
    */
    sqlite3mcCodecFree(codec);
  }
}

/*
** This function is called by the wal module when writing page content
** into the log file.
**
** This function returns a pointer to a buffer containing the encrypted
** page content. If a malloc fails, this function may return NULL.
*/
SQLITE_PRIVATE void* sqlite3mcPagerCodec(PgHdrMC* pPg)
{
  sqlite3_file* pFile = sqlite3PagerFile(pPg->pPager);
  void* aData = (char*) pPg->pData;
  Codec* codec = NULL;
  /*
  ** Ask the file for its codec instead of checking its methods: another VFS
  ** shim may sit above the Multiple Ciphers VFS and wrap the file.
  */
  if (pFile->pMethods != NULL)
  {
    sqlite3OsFileControlHint(pFile, SQLITE3MC_FCNTL_PCODEC, &codec);
  }
  if (codec != 0 && sqlite3mcIsEncrypted(codec))
  {
    int rc;
    aData = sqlite3mcCodec(codec, pPg->pData, pPg->pgno, 6);
    rc = sqlite3mcGetCodecLastError(codec);
    if (rc != SQLITE_OK)
    {
      aData = 0;
    }
  }
  return aData;
}

/*
** Implementation of VFS methods
*/

static int mcVfsOpen(sqlite3_vfs* pVfs, const char* zName, sqlite3_file* pFile, int flags, int* pOutFlags)
{
  int rc;
  sqlite3mc_vfs* mcVfs = (sqlite3mc_vfs*) pVfs;
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;
  mcFile->pFile = (sqlite3_file*) &mcFile[1];
  mcFile->pVfsMC = mcVfs;
  mcFile->openFlags = flags;
  mcFile->zFileName = zName;
  mcFile->codec = 0;
  mcFile->verTrailerLen = 0;
  mcFile->verCodec = 0;
  mcFile->verCipher = 0;
  mcFile->nPagesTxnStart = MC_PAGES_UNKNOWN;
  mcFile->ckptCopy = 0;
  mcFile->ckptCopyBuffer = NULL;
  mcFile->pMainDb = 0;
  mcFile->pMainNext = 0;
  mcFile->pageNo = 0;
  mcFile->pageSize = 0;
  mcFile->pageNoOffset = 0;
  mcFile->checksumOffset = -1;
  mcFile->afterPage = 0;
  mcFile->tempCipher = 0;

  /*
  ** For every file one of the following open flags is set.
  ** If a valid filename is given, encryption is fully under
  ** user/applicationcontrol (PRAGMA key). If the filename
  ** is not given, the file is a temporary file. Encryption
  ** will be enabled, if at least one database belonging to
  ** the current connection is encrypted.
  **
  ** Typically with filename:
  **   - SQLITE_OPEN_MAIN_DB
  **   - SQLITE_OPEN_MAIN_JOURNAL
  **   - SQLITE_OPEN_SUBJOURNAL
  **   - SQLITE_OPEN_SUPER_JOURNAL
  **   - SQLITE_OPEN_WAL
  **
  ** Always without filename:
  **   - SQLITE_OPEN_TEMP_DB      (block size = page size)
  **   - SQLITE_OPEN_TRANSIENT_DB (block size = page size)
  **   - SQLITE_OPEN_TEMP_JOURNAL (default block size)
  **
  ** Super journals contains only administrative information
  ** No encryption necessary
  */
  if (SQLITE3MC_ENCRYPT_TEMP_FILES && zName == NULL)
  {
    mcFile->tempCipher = mcTempCipherCreate();
    if (mcFile->tempCipher == NULL) return SQLITE_NOMEM;
  }

  if (zName)
  {
    if (flags & SQLITE_OPEN_MAIN_DB)
    {
      mcFile->zFileName = zName;
      SQLITE3MC_DEBUG_LOG("mcVfsOpen MAIN: mcFile=%p fileName=%s\n", mcFile, mcFile->zFileName);
    }
    else if (flags & SQLITE_OPEN_MAIN_JOURNAL)
    {
      const char* dbFileName = sqlite3_filename_database(zName);
      mcFile->pMainDb = mcFindDbMainFileName(mcFile->pVfsMC, dbFileName);
      mcFile->zFileName = zName;
      SQLITE3MC_DEBUG_LOG("mcVfsOpen MAIN Journal: mcFile=%p fileName=%s dbFileName=%s\n", mcFile, mcFile->zFileName, dbFileName);
    }
    else if (flags & SQLITE_OPEN_SUBJOURNAL)
    {
      const char* dbFileName = sqlite3_filename_database(zName);
      mcFile->pMainDb = mcFindDbMainFileName(mcFile->pVfsMC, dbFileName);
      mcFile->zFileName = zName;
      SQLITE3MC_DEBUG_LOG("mcVfsOpen SUB Journal: mcFile=%p fileName=%s dbFileName=%s\n", mcFile, mcFile->zFileName, dbFileName);
    }
    else if (flags & SQLITE_OPEN_WAL)
    {
      const char* dbFileName = sqlite3_filename_database(zName);
      mcFile->pMainDb = mcFindDbMainFileName(mcFile->pVfsMC, dbFileName);
      mcFile->zFileName = zName;
      SQLITE3MC_DEBUG_LOG("mcVfsOpen WAL Journal: mcFile=%p fileName=%s dbFileName=%s\n", mcFile, mcFile->zFileName, dbFileName);
    }
  }

  rc = REALVFS(pVfs)->xOpen(REALVFS(pVfs), zName, mcFile->pFile, flags, pOutFlags);
  if (rc == SQLITE_OK)
  {
    /*
    ** Real open succeeded
    ** Initialize methods (use same version number as underlying implementation
    ** Register main database files
    */
    int ioMethodsVersion = mcFile->pFile->pMethods->iVersion;
    if (ioMethodsVersion < IOMETHODS_VERSION_MIN ||
        ioMethodsVersion > IOMETHODS_VERSION_MAX)
    {
      /* If version out of range, use highest known version */
      ioMethodsVersion = IOMETHODS_VERSION_MAX;
    }
    if (ioMethodsVersion == 3 && mcFile->pFile->pMethods->xShmMap == NULL)
    {
      /* Version is 3, but SHM not supported */
      pFile->pMethods = mcIoMethodsGlobal[IOMETHODS_VERSION_NOSHM];
    }
    else if (ioMethodsVersion == 2 && mcFile->pFile->pMethods->xShmMap == NULL)
    {
      /* Version is 2, but SHM not supported: version 2 adds nothing but the SHM methods */
      pFile->pMethods = mcIoMethodsGlobal[1];
    }
    else
    {
      pFile->pMethods = mcIoMethodsGlobal[ioMethodsVersion];
    }
    if (flags & SQLITE_OPEN_MAIN_DB)
    {
      mcMainListAdd(mcFile);
    }
  }
  else
  {
    mcTempCipherFree(mcFile->tempCipher);
    mcFile->tempCipher = 0;
  }
  return rc;
}

static int mcVfsDelete(sqlite3_vfs* pVfs, const char* zName, int syncDir)
{
  return REALVFS(pVfs)->xDelete(REALVFS(pVfs), zName, syncDir);
}

static int mcVfsAccess(sqlite3_vfs* pVfs, const char* zName, int flags, int* pResOut)
{
  return REALVFS(pVfs)->xAccess(REALVFS(pVfs), zName, flags, pResOut);
}

static int mcVfsFullPathname(sqlite3_vfs* pVfs, const char* zName, int nOut, char* zOut)
{
  return REALVFS(pVfs)->xFullPathname(REALVFS(pVfs), zName, nOut, zOut);
}

static void* mcVfsDlOpen(sqlite3_vfs* pVfs, const char* zFilename)
{
  return REALVFS(pVfs)->xDlOpen(REALVFS(pVfs), zFilename);
}

static void mcVfsDlError(sqlite3_vfs* pVfs, int nByte, char* zErrMsg)
{
  REALVFS(pVfs)->xDlError(REALVFS(pVfs), nByte, zErrMsg);
}

static void (*mcVfsDlSym(sqlite3_vfs* pVfs, void* p, const char* zSymbol))(void)
{
  return REALVFS(pVfs)->xDlSym(REALVFS(pVfs), p, zSymbol);
}

static void mcVfsDlClose(sqlite3_vfs* pVfs, void* p)
{
  REALVFS(pVfs)->xDlClose(REALVFS(pVfs), p);
}

static int mcVfsRandomness(sqlite3_vfs* pVfs, int nByte, char* zOut)
{
  return REALVFS(pVfs)->xRandomness(REALVFS(pVfs), nByte, zOut);
}

static int mcVfsSleep(sqlite3_vfs* pVfs, int microseconds)
{
  return REALVFS(pVfs)->xSleep(REALVFS(pVfs), microseconds);
}

static int mcVfsCurrentTime(sqlite3_vfs* pVfs, double* pOut)
{
  return REALVFS(pVfs)->xCurrentTime(REALVFS(pVfs), pOut);
}

static int mcVfsGetLastError(sqlite3_vfs* pVfs, int code, char* pOut)
{
  return REALVFS(pVfs)->xGetLastError(REALVFS(pVfs), code, pOut);
}

static int mcVfsCurrentTimeInt64(sqlite3_vfs* pVfs, sqlite3_int64* pOut)
{
  return REALVFS(pVfs)->xCurrentTimeInt64(REALVFS(pVfs), pOut);
}

static int mcVfsSetSystemCall(sqlite3_vfs* pVfs, const char* zName, sqlite3_syscall_ptr pNewFunc)
{
  return REALVFS(pVfs)->xSetSystemCall(REALVFS(pVfs), zName, pNewFunc);
}

static sqlite3_syscall_ptr mcVfsGetSystemCall(sqlite3_vfs* pVfs, const char* zName)
{
  return REALVFS(pVfs)->xGetSystemCall(REALVFS(pVfs), zName);
}

static const char* mcVfsNextSystemCall(sqlite3_vfs* pVfs, const char* zName)
{
  return REALVFS(pVfs)->xNextSystemCall(REALVFS(pVfs), zName);
}

/*
** IO methods
*/

static int mcIoClose(sqlite3_file* pFile)
{
  int rc;
  sqlite3mc_file* p = (sqlite3mc_file*) pFile;

  /*
  ** Unregister main database files
  */
  if (p->openFlags & SQLITE_OPEN_MAIN_DB)
  {
    mcMainListRemove(p);
  }

  /*
  ** Release codec memory
  */
  if (p->codec)
  {
    sqlite3mcCodecFree(p->codec);
    p->codec = 0;
  }
  mcVersionCheckReset(p);
  mcTempCipherFree(p->tempCipher);
  p->tempCipher = 0;

  assert(p->pMainNext == 0 && p->pVfsMC->pMain != p);
  rc = REALFILE(pFile)->pMethods->xClose(REALFILE(pFile));
  return rc;
}

/*
** Returns the database size in pages as stored in the header of page 1
** in the database file, or 0 if it is not available or not valid.
**
** The value is only valid if the "version-valid-for" number (offset 92)
** equals the file change counter (offset 24), the same rule SQLite applies.
** Page 1 in the file is not necessarily unchanged during a write transaction:
** it can be written back with the size of the database at a later point of the
** transaction (for example when a savepoint is rolled back). Therefore this
** size is only used as long as the size at the start of the transaction is
** not known (see mcIoLock).
*/
static unsigned int mcDbPagesFromFileHeader(sqlite3mc_file* mcFile)
{
  Codec* codec = mcFile->codec;
  const int pageSize = sqlite3mcGetPageSize(codec);
  unsigned int nPages = 0;
  unsigned char* buf = (unsigned char*) sqlite3_malloc(pageSize);
  if (buf != NULL)
  {
    if (REALFILE(mcFile)->pMethods->xRead(REALFILE(mcFile), buf, pageSize, 0) == SQLITE_OK &&
        sqlite3mcHasReadCipher(codec) &&
        sqlite3mcDecrypt(codec, 1, buf, pageSize) == SQLITE_OK &&
        memcmp(buf + 24, buf + 92, 4) == 0)
    {
      nPages = ((unsigned int) buf[28] << 24) |
               ((unsigned int) buf[29] << 16) |
               ((unsigned int) buf[30] << 8)  |
               (unsigned int) buf[31];
    }
    sqlite3_free(buf);
  }
  return nPages;
}

/*
** Returns 1 if the page pageNo, which was read from the main database
** file as all-zero raw page, may be a page that was never written.
**
** SQLite reads pages behind the end of the database in a write transaction,
** for example to set a flag after it moved a page in auto-vacuum mode. The
** content of such a page is not meaningful. If the file is longer than
** the database (SQLITE_FCNTL_CHUNK_SIZE, size hint, leftovers), the page is
** in the file and is read as zeros without a short read. The size of the
** pager (dbOrigSize) cannot be used here, because it is derived from the
** file length and not from the database header.
**
** Every page up to the database size at the start of the write transaction was
** written with MAC at some time. For such a page an all-zero raw page is damage
** and has to fail. A valid page is never all-zero in the raw form, because nonce
** and MAC are not zero. Pages behind that size may be gaps, which SQLite reads
** as zeros: page 1 and the pages above the size at the start of the transaction
** are written in any order, the file can have gaps while the transaction runs.
*/
static int mcZeroPageIsUnwritten(sqlite3mc_file* mcFile, unsigned int pageNo)
{
  BtShared* pBt = sqlite3mcGetBtShared(mcFile->codec);
  Pager* pPager = (pBt != NULL) ? pBt->pPager : NULL;
  if (pPager == NULL || pPager->eState < PAGER_WRITER_LOCKED)
  {
    return 0;
  }
  return pageNo > ((mcFile->nPagesTxnStart != MC_PAGES_UNKNOWN) ? mcFile->nPagesTxnStart : mcDbPagesFromFileHeader(mcFile));
}

static int mcIsZeroPage(const unsigned char* data, int size)
{
  return (size > 0 && data[0] == 0 && memcmp(data, data + 1, size - 1) == 0);
}

/*
** Version check of page 1
** -----------------------
** Whenever SQLite acquires a shared lock on the database file in rollback
** journal mode (that is, at the start of every read transaction except the
** very first one), it reads the 16 bytes at offset 24 of page 1 to find out
** whether another connection changed the database. For an encrypted database
** the VFS has to read, authenticate and decrypt the complete page 1 for this.
**
** For ciphers that store a nonce chosen at random for every write of a page
** (or a random IV) together with the tag in the reserved bytes at the end of
** the page, the reserved bytes of page 1 change with every write of page 1.
** Therefore the VFS remembers the reserved bytes of page 1 together with the
** decrypted bytes 24..39 after a successful version check. On the next version
** check it reads only the reserved bytes; if they are unchanged, it returns
** the remembered bytes without authenticating and decrypting the page again.
** Otherwise page 1 is read and decrypted as before and the values are
** remembered anew.
**
** Security: If the reserved bytes are unchanged, but other bytes of page 1
** were modified (which only an attacker can achieve), SQLite is told that the
** database did not change and keeps using its page cache, which holds
** authenticated content. The same effect can be achieved by restoring an
** older copy of the database file, which the ciphers cannot detect anyway.
** As soon as page 1 itself is read again, the modification is detected by
** the tag check as before. Modified reserved bytes always lead to the full
** check.
**
** The remembered values are discarded whenever the database file is written
** or truncated through this file handle, and whenever the codec changes.
** They are bound to the codec and its read cipher, too.
*/
static void mcVersionCheckReset(sqlite3mc_file* mcFile)
{
  mcFile->verTrailerLen = 0;
  mcFile->verCodec = 0;
  mcFile->verCipher = 0;
}

/*
** Returns the number of reserved bytes of page 1, if the read cipher of the
** codec is a builtin cipher which stores a random nonce or IV in the reserved
** bytes of every page; otherwise 0.
*/
static int mcVersionCheckTrailerLen(Codec* codec, int pageSize)
{
  int reserved;
  DecryptPage_t decryptPage;
  if (!sqlite3mcHasReadCipher(codec))
  {
    return 0;
  }
  /*
  ** Identify the cipher by its function, not by its id or name: the ids of the
  ** builtin ciphers depend on the build configuration, and the name of a
  ** builtin cipher not included in the build could be used by a cipher
  ** registered by the application.
  */
  decryptPage = globalCodecDescriptorTable[codec->m_readCipherType - 1].m_decryptPage;
  if (0
#if HAVE_CIPHER_CHACHA20
      || decryptPage == mcChaCha20Descriptor.m_decryptPage
#endif
#if HAVE_CIPHER_SQLCIPHER
      || decryptPage == mcSQLCipherDescriptor.m_decryptPage
#endif
#if HAVE_CIPHER_ASCON128
      || decryptPage == mcAscon128Descriptor.m_decryptPage
#endif
#if HAVE_CIPHER_AEGIS
      || decryptPage == mcAegisDescriptor.m_decryptPage
#endif
#if HAVE_CIPHER_AES256GCM
      || decryptPage == mcAes256GcmDescriptor.m_decryptPage
#endif
     )
  {
    reserved = (codec->m_readReserved >= 0) ? codec->m_readReserved : codec->m_reserved;
    /* At least 16 bytes of the reserved area are random (nonce or IV) */
    if (reserved >= 16 && reserved <= MC_VERSION_TRAILER_MAX && reserved < pageSize)
    {
      return reserved;
    }
  }
  return 0;
}

/*
** Version check of page 1: read 16 bytes at offset 24
*/
static int mcReadVersionCheck(sqlite3_file* pFile, unsigned char* buffer, int pageSize)
{
  int rc;
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;
  Codec* codec = mcFile->codec;
  unsigned char* pageBuffer;
  unsigned char trailer[MC_VERSION_TRAILER_MAX];
  int trailerLen = mcVersionCheckTrailerLen(codec, pageSize);

  if (trailerLen > 0 && mcFile->verTrailerLen == trailerLen &&
      mcFile->verCodec == codec && mcFile->verCipher == codec->m_readCipher)
  {
    rc = REALFILE(pFile)->pMethods->xRead(REALFILE(pFile), trailer, trailerLen, pageSize - trailerLen);
    if (rc == SQLITE_OK && memcmp(trailer, mcFile->verTrailer, trailerLen) == 0)
    {
      memcpy(buffer, mcFile->verBytes, 16);
      return SQLITE_OK;
    }
  }
  mcVersionCheckReset(mcFile);

  /*
  ** Read, authenticate and decrypt page 1
  */
  pageBuffer = sqlite3mcGetPageBuffer(codec);
  rc = REALFILE(pFile)->pMethods->xRead(REALFILE(pFile), pageBuffer, pageSize, 0);
  if (rc != SQLITE_OK)
  {
    /* SQLite expects the unread remainder of the buffer to be zero-filled */
    if (rc == SQLITE_IOERR_SHORT_READ)
    {
      memset(buffer, 0, 16);
    }
    return rc;
  }
  if (trailerLen > 0)
  {
    memcpy(trailer, pageBuffer + pageSize - trailerLen, trailerLen);
  }
  sqlite3mcCodec(codec, pageBuffer, 1, 3);
  rc = sqlite3mcGetCodecLastError(codec);
  if (rc == SQLITE_OK)
  {
    memcpy(buffer, pageBuffer + 24, 16);
    if (trailerLen > 0)
    {
      memcpy(mcFile->verTrailer, trailer, trailerLen);
      memcpy(mcFile->verBytes, buffer, 16);
      mcFile->verCodec = codec;
      mcFile->verCipher = codec->m_readCipher;
      mcFile->verTrailerLen = trailerLen;
    }
  }
  return rc;
}

/*
** Read operation on main database file
*/
static int mcReadMainDb(sqlite3_file* pFile, void* buffer, int count, sqlite3_int64 offset, int shortRead)
{
  int rc = SQLITE_OK;
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;

  /*
  ** Special case: read 16 bytes salt from beginning of database file without decrypting
  */
  if (offset == 0 && count == 16)
  {
    return rc;
  }

  if (mcFile->codec != 0 && sqlite3mcIsEncrypted(mcFile->codec))
  {
    const int pageSize = sqlite3mcGetPageSize(mcFile->codec);
    const int deltaOffset = offset % pageSize;
    const int deltaCount = count % pageSize;
    if (offset == 24 && count == 16)
    {
      /*
      ** Version check of page 1
      */
      rc = mcReadVersionCheck(pFile, (unsigned char*) buffer, pageSize);
    }
    else if (deltaOffset || deltaCount)
    {
      /*
      ** Read partial page(s): process the requested range page by page
      */
      unsigned char* pageBuffer = sqlite3mcGetPageBuffer(mcFile->codec);
      unsigned char* dest = (unsigned char*)buffer;
      sqlite3_int64 pageOffset = offset - deltaOffset;
      int skip = deltaOffset;   /* bytes to skip in the first page only */
      int remaining = count;

      rc = SQLITE_OK;
      while (remaining > 0)
      {
        int chunk = pageSize - skip;
        unsigned int pageNo;
        void* bufferDecrypted;

        if (chunk > remaining)
          chunk = remaining;

        /*
        ** Read complete page from file
        */
        rc = REALFILE(pFile)->pMethods->xRead(REALFILE(pFile), pageBuffer, pageSize, pageOffset);
        if (rc != SQLITE_OK)
        {
          /* SQLite expects the unread remainder of the buffer to be zero-filled */
          if (rc == SQLITE_IOERR_SHORT_READ)
          {
            memset(dest, 0, remaining);
          }
          return rc;
        }

        /*
        ** Determine page number and decrypt page buffer
        */
        pageNo = (unsigned int)(pageOffset / pageSize) + 1;
        bufferDecrypted = sqlite3mcCodec(mcFile->codec, pageBuffer, pageNo, 3);
        rc = sqlite3mcGetCodecLastError(mcFile->codec);
        if (rc != SQLITE_OK)
          break;

        /*
        ** Copy the requested part of this page, never beyond the page end
        */
        memcpy(dest, pageBuffer + skip, chunk);
        dest += chunk;
        remaining -= chunk;
        pageOffset += pageSize;
        skip = 0;
      }
    }
    else
    {
      /*
      ** Read full page(s)
      **
      ** In fact, SQLite reads only one database page at a time.
      ** This would allow to remove the page loop below.
      */
      unsigned char* data = (unsigned char*) buffer;
      unsigned int pageNo = offset / pageSize + 1;
      unsigned int nPages = count / pageSize;
      unsigned int iPage;
      sqlite3_int64 fileSize = 0;
      if (shortRead)
      {
        /*
        ** The read stopped at the end of the file, and the rest of the buffer
        ** is zero-filled. SQLite reads pages behind the end of the file, for
        ** example when it moves pages in auto-vacuum mode, and expects zeros
        ** there. Such pages are not decrypted. A page that is only partly in
        ** the file is still decrypted, so that a truncated file is reported
        ** as corrupt.
        */
        rc = REALFILE(pFile)->pMethods->xFileSize(REALFILE(pFile), &fileSize);
        if (rc != SQLITE_OK)
        {
          return rc;
        }
      }
      for (iPage = 0; iPage < nPages; ++iPage)
      {
        void* bufferDecrypted;
        if (shortRead && offset >= fileSize)
        {
          /*
          ** Behind the end of the file only pages that were never written
          ** may be read as zeros: all pages of an empty (new) database file
          ** and the pages behind the database size in a write transaction.
          ** Everywhere else a missing page means the file was truncated
          ** (for example in WAL mode, where the pages are not in the WAL).
          ** The zero-filled page then goes to the codec, which fails.
          */
          if (fileSize == 0 || mcZeroPageIsUnwritten(mcFile, pageNo))
          {
            break;
          }
        }
        if (mcIsZeroPage(data, pageSize) && mcZeroPageIsUnwritten(mcFile, pageNo))
        {
          /*
          ** Page behind the end of the database, never written: keep it
          ** zero-filled and do not decrypt it. Any page with a non-zero
          ** byte is still decrypted and verified.
          */
          data += pageSize;
          offset += pageSize;
          ++pageNo;
          continue;
        }
        bufferDecrypted = sqlite3mcCodec(mcFile->codec, data, pageNo, 3);
        rc = sqlite3mcGetCodecLastError(mcFile->codec);
        if (rc != SQLITE_OK)
        {
          break;
        }
        data += pageSize;
        offset += pageSize;
        ++pageNo;
      }
    }
  }
  return rc;
}

/*
** Returns 1 if the bytes are consistent with a plaintext SQLite page 1.
**
** This is a heuristic. Ciphertext is reported as plain only if all checks
** pass by chance. Measured with random bytes behind a genuine plaintext
** header (2e7 samples per configuration): no hit for header sizes up to
** 72 bytes and for page sizes up to 4096; about 8e-6 for 64 KiB pages
** with a plaintext header of 100 bytes (the SQLite3MC maximum).
**
** Known limits:
** - A completely plaintext page 1 (SQLCipher recovery VFS mode, plaintext
**   header up to the page size) cannot be told from a plaintext database
**   by definition. Do not tighten the checks for this case.
** - The result is used for the journal records first and for the main file
**   only as fallback (see mcHotJournalGuard), never for the main file alone.
** - A main file of 0 bytes is not covered: hasHotJournal() in the SQLite
**   pager deletes the journal without reading it, so the guard is not
**   reached.
*/

#define MC_PAGE1_CHECK_SIZE 128

#define MC_IS_POW2(x)           (((x) & ((x) - 1)) == 0)
#define MC_VALID_PAGE_SIZE(x)   ((x) >= 512 && (x) <= 65536 && MC_IS_POW2(x))
#define MC_VALID_SECTOR_SIZE(x) ((x) >= 32 && MC_IS_POW2(x))

static int mcPage1LooksPlain(const unsigned char* p)
{
  static const unsigned char magic[16] = "SQLite format 3";
  unsigned int pageSize, usable, hdrSize, freeBlock, nCell, cellStart;
  unsigned int ptrBase, nCheck, i, ptr;
  unsigned int schemaFormat, textEnc, maxRoot, incrVacuum;

  if (memcmp(p, magic, 16) != 0) return 0;

  /* Payload fractions: must be 64, 32, 32. */
  if (p[21] != 64 || p[22] != 32 || p[23] != 32) return 0;
  /* File format versions: 1 or 2 */
  if ((p[18] != 1 && p[18] != 2) || (p[19] != 1 && p[19] != 2)) return 0;

  /* Page size (the value 1 stands for 65536); usable size at least 480 */
  pageSize = ((unsigned int)p[16] << 8) | p[17];
  if (pageSize == 1) pageSize = 65536;
  if (!MC_VALID_PAGE_SIZE(pageSize)) return 0;
  usable = pageSize - p[20];
  if (usable < 480) return 0;

  /* Schema format number: 0 (empty database) or 1..4 */
  schemaFormat = sqlite3Get4byte(p + 44);
  if (schemaFormat > 4) return 0;
  /* Text encoding: 0 (empty database), 1 = UTF-8, 2 = UTF-16le, 3 = UTF-16be */
  textEnc = sqlite3Get4byte(p + 56);
  if (textEnc > 3) return 0;
  /* Largest root b-tree page / incremental vacuum flag:
  ** incremental vacuum is only possible if auto-vacuum is on (root page != 0) */
  maxRoot = sqlite3Get4byte(p + 52);
  incrVacuum = sqlite3Get4byte(p + 64);
  if (maxRoot == 0 && incrVacuum != 0) return 0;
  if (incrVacuum > 1) return 0;
  /* Reserved for expansion, must be zero (bytes 72..91) */
  for (i = 72; i < 92; ++i)
  {
    if (p[i] != 0) return 0;
  }

  /* B-tree header of page 1: always a table b-tree (leaf 0x0d or interior 0x05) */
  if (p[100] != 0x0d && p[100] != 0x05) return 0;
  hdrSize = (p[100] == 0x05) ? 12 : 8;
  freeBlock = ((unsigned int)p[101] << 8) | p[102];
  nCell = ((unsigned int)p[103] << 8) | p[104];
  cellStart = ((unsigned int)p[105] << 8) | p[106];
  if (cellStart == 0) cellStart = 65536;
  if (cellStart < 100 + hdrSize + 2 * nCell || cellStart > usable) return 0;
  if (freeBlock != 0 && (freeBlock < 100 + hdrSize || freeBlock > usable - 4)) return 0;
  /* Number of fragmented free bytes in the cell content area: at most 60 */
  if (p[107] > 60) return 0;

  /* Cell pointer array: the pointers that fit into the buffer must point
  ** into the cell content area. */
  ptrBase = 100 + hdrSize;
  nCheck = (MC_PAGE1_CHECK_SIZE - ptrBase) / 2;
  if (nCell < nCheck) nCheck = nCell;
  for (i = 0; i < nCheck; ++i)
  {
    ptr = ((unsigned int)p[ptrBase + 2 * i] << 8) | p[ptrBase + 2 * i + 1];
    if (ptr < cellStart || ptr >= usable) return 0;
  }
  return 1;
}

/*
** Check whether main database seems to be encrypted
**
** A database looks encrypted, if page 1 does not start with the
** SQLite magic string (except for databases with a plaintext header).
** An empty file, a file shorter than the checked header or a file
** whose checked header consists of zero bytes only (preallocated, never
** written) is not considered to be encrypted.
** A key salt of 16 zero bytes is valid (PRAGMA cipher_salt, raw key with
** salt), so the first 16 bytes alone do not tell anything.
**
** Returns 1, if the main database file of the journal is encrypted
*/

static int mcMainDbLooksEncrypted(sqlite3mc_file* mcFile, int* isEncrypted)
{
  unsigned char page1[MC_PAGE1_CHECK_SIZE];
  int j;
  int allZero = 1;
  sqlite3_file* mainFile = (sqlite3_file*)mcFile->pMainDb;
  sqlite3_file* realMainFile = REALFILE(mainFile);
  int rc = realMainFile->pMethods->xRead(realMainFile, page1, MC_PAGE1_CHECK_SIZE, 0);
  if (rc == SQLITE_IOERR_SHORT_READ)
  {
    /* File shorter than checked header: can be legitimate "empty/plain text" */
    *isEncrypted = 0;
    return SQLITE_OK;
  }
  if (rc != SQLITE_OK)
  {
    /* unknown: assume encrypted (fail closed); not to be evaluated on error */
    *isEncrypted = 1;
    return rc;
  }
  for (j = 0; j < MC_PAGE1_CHECK_SIZE; ++j)
  {
    if (page1[j] != 0)
    {
      allZero = 0;
      break;
    }
  }
  if (allZero)
  {
    *isEncrypted = 0;
    return SQLITE_OK;
  }
  *isEncrypted = !mcPage1LooksPlain(page1);
  return SQLITE_OK;
}

#define MC_JREC_NONE    0  /* no (complete) record that SQLite would play back */
#define MC_JREC_PLAIN   1  /* page 1 record is plaintext */
#define MC_JREC_ENC     2  /* page 1 record is not plaintext -> encrypted */
#define MC_JREC_UNKNOWN 3  /* no usable page 1 record found */

#define MC_JREC_MAX_SCAN 16     /* records examined while looking for page 1 */
#define MC_JREC_MAX_SEGMENTS 64 /* journal headers followed while doing so */

/*
** Look for the record of page 1 among the first records of a (hot) journal
** and tell whether its content is plaintext.
**
** The journal is walked exactly as the pager plays it back (pager_playback):
** a journal consists of one or more segments, each one starting with a header
** on a sector boundary, followed by the number of records given in the header
** (nRec). Records behind the nRec records of a segment do not exist for the
** pager. They must not be examined, and the bytes found there must not be
** taken for records: the next segment starts on the next sector boundary,
** not directly behind the last record.
**
**   nRec == 0xffffffff  journal written without sync: all complete records
**                       up to the end of the file belong to the segment
**   nRec == 0           header was never synced: the pager plays back no
**                       record of this segment
*/
static int mcJournalFirstRecordState(sqlite3_file* pFile, int* state)
{
  static const unsigned char journalMagic[8] = { 0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7 };
  sqlite3_file* realJournal = REALFILE(pFile);
  unsigned char header[28];
  unsigned char pgno[4];
  unsigned char content[MC_PAGE1_CHECK_SIZE];
  unsigned int sectorSize = 0, pageSize = 0;
  sqlite3_int64 journalSize = 0;
  sqlite3_int64 hdrOffset = 0;   /* offset of the header of the current segment */
  sqlite3_int64 offset = 0;
  sqlite3_int64 stride = 0;
  int nScanned = 0;              /* records examined so far */
  int nSegments = 0;
  int rc;

  *state = MC_JREC_UNKNOWN;

  rc = realJournal->pMethods->xFileSize(realJournal, &journalSize);
  if (rc != SQLITE_OK) return rc;   /* unknown: fail closed */

  while (nScanned < MC_JREC_MAX_SCAN && nSegments < MC_JREC_MAX_SEGMENTS)
  {
    sqlite3_int64 nRec;
    sqlite3_int64 i;

    /* Header of the segment */
    if (hdrOffset + (sqlite3_int64) sizeof(header) > journalSize) break;
    rc = realJournal->pMethods->xRead(realJournal, header, sizeof(header), hdrOffset);
    if (rc == SQLITE_IOERR_SHORT_READ) break;
    if (rc != SQLITE_OK) return rc; /* unknown: fail closed */
    if (memcmp(header, journalMagic, 8) != 0) break;   /* end of the journal for SQLite */

    if (nSegments == 0)
    {
      /* Sector size and page size are taken from the first header only */
      sectorSize = sqlite3Get4byte(header + 20);
      pageSize = sqlite3Get4byte(header + 24);
      if (!MC_VALID_SECTOR_SIZE(sectorSize) || !MC_VALID_PAGE_SIZE(pageSize))
      {
        *state = MC_JREC_NONE;      /* header rejected by SQLite as well */
        return SQLITE_OK;
      }
      /* Record layout: 4 byte page number, page data, 4 byte checksum */
      stride = (sqlite3_int64) pageSize + 8;
    }
    ++nSegments;

    /* Records follow the header, which is padded to one sector */
    offset = hdrOffset + (sqlite3_int64) sectorSize;
    nRec = (sqlite3_int64) sqlite3Get4byte(header + 8);
    if (nRec == 0xffffffff)
    {
      nRec = (journalSize > offset) ? (journalSize - offset) / stride : 0;
    }

    for (i = 0; i < nRec && nScanned < MC_JREC_MAX_SCAN; ++i, ++nScanned, offset += stride)
    {
      if (offset + stride > journalSize)
      {
        /* Truncated record: SQLite stops playback here */
        *state = (nScanned == 0) ? MC_JREC_NONE : MC_JREC_UNKNOWN;
        return SQLITE_OK;
      }
      rc = realJournal->pMethods->xRead(realJournal, pgno, 4, offset);
      if (rc != SQLITE_OK) return (rc == SQLITE_IOERR_SHORT_READ) ? SQLITE_IOERR_READ : rc;

      if (sqlite3Get4byte(pgno) != 1) continue;

      rc = realJournal->pMethods->xRead(realJournal, content, MC_PAGE1_CHECK_SIZE, offset + 4);
      if (rc != SQLITE_OK) return (rc == SQLITE_IOERR_SHORT_READ) ? SQLITE_IOERR_READ : rc;

      *state = mcPage1LooksPlain(content) ? MC_JREC_PLAIN : MC_JREC_ENC;
      return SQLITE_OK;
    }
    if (i < nRec) break;            /* scan limit reached within this segment */

    /* The header of the next segment starts on the next sector boundary */
    hdrOffset = ((offset + (sqlite3_int64) sectorSize - 1) / (sqlite3_int64) sectorSize) * (sqlite3_int64) sectorSize;
  }

  /*
  ** No record at all that SQLite would play back, or page 1 not among the records examined.
  ** If the limit of followed segments was reached, further segments (with records) may
  ** follow, even if the segments seen so far contained none (nRec == 0): unknown, too.
  */
  *state = (nScanned == 0 && nSegments < MC_JREC_MAX_SEGMENTS) ? MC_JREC_NONE : MC_JREC_UNKNOWN;
  return SQLITE_OK;
}

/*
** Returns SQLITE_OK if the access is to be passed through unchanged,
** SQLITE_NOTADB if the database is encrypted and the journal records
** cannot be verified without a key, or the I/O error of a failed probe.
*/
static int mcHotJournalGuard(sqlite3mc_file* mcFile, sqlite3_file* pFile)
{
  int jstate = MC_JREC_UNKNOWN;
  int isEnc = 0;
  int rc = mcJournalFirstRecordState(pFile, &jstate);
  if (rc != SQLITE_OK) return rc;                /* unknown: fail closed */

  switch (jstate)
  {
  case MC_JREC_NONE:
  case MC_JREC_PLAIN: return SQLITE_OK;        /* nothing encrypted to protect */
  case MC_JREC_ENC:   return SQLITE_NOTADB;    /* state of main file irrelevant */
  default: break;                              /* UNKNOWN: ask the main file */
  }

  rc = mcMainDbLooksEncrypted(mcFile, &isEnc);
  if (rc != SQLITE_OK) return rc;
  return isEnc ? SQLITE_NOTADB : SQLITE_OK;
}

/*
** A key is set, and SQLite is about to play back a hot journal: check
** that the key fits the journal before SQLite plays it back.
**
** With a wrong key, a cipher without authentication (aes128cbc, aes256cbc)
** decrypts the journal records into garbage without an error. SQLite then
** sees a record whose checksum does not match, takes it as the end of the
** journal, and finalizes the journal without having restored anything:
** the database stays half changed and the journal is gone.
**
** A hot journal written with sync has a header with the journal magic and
** the number of records (nRec > 0); SQLite writes it only after the records
** have been synced, and only then changes the database file. So the records
** counted in nRec are complete, and with the right key their checksums match.
** If one does not, the key is wrong: refuse the access (SQLITE_NOTADB), so
** that the journal is kept for an attempt with the right key.
**
** Journals without nRec (0xffffffff: no sync, or SQLITE_IOCAP_SAFE_APPEND)
** and journals that can't be examined are passed through unchanged.
*/
#define MC_HJ_CHECK_RECORDS 8

static int mcHotJournalKeyCheck(sqlite3_file* pFile, Codec* codec)
{
  static const unsigned char journalMagic[8] = { 0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7 };
  sqlite3_file* realJournal = REALFILE(pFile);
  unsigned char header[28];
  unsigned char recordHead[4];
  unsigned char recordTail[4];
  unsigned char* page;
  unsigned int nRec, cksumInit, sectorSize, pageSize, pgno, cksum, iRec, lockPage;
  int i, rc, wrongKey = 0;

  rc = realJournal->pMethods->xRead(realJournal, header, 28, 0);
  if (rc != SQLITE_OK || memcmp(header, journalMagic, 8) != 0) return SQLITE_OK;

  nRec = sqlite3Get4byte(header + 8);
  cksumInit = sqlite3Get4byte(header + 12);
  sectorSize = sqlite3Get4byte(header + 20);
  pageSize = sqlite3Get4byte(header + 24);
  if (nRec == 0 || nRec == 0xffffffff) return SQLITE_OK;
  if (!MC_VALID_SECTOR_SIZE(sectorSize) || !MC_VALID_PAGE_SIZE(pageSize)) return SQLITE_OK;
  /*
  ** The page size of the journal header is used (as SQLite does for the playback), even if the
  ** pager does not know the database's page size yet (connection page size differs).
  */

  page = (unsigned char*) sqlite3_malloc((int) pageSize);
  if (page == NULL) return SQLITE_NOMEM;

  /*
  ** Records of the first segment: page number, page content, checksum. SQLite's record
  ** checksum only adds every 200th byte of the page (5 bytes of a 1 KiB page), so a single
  ** record lets a wrong key pass now and then (about 1 in 2000 wrong keys with 1 KiB pages).
  ** SQLite verifies every record before it restores it and stops at the first mismatch; all
  ** records counted in nRec are complete. Up to MC_HJ_CHECK_RECORDS records are verified,
  ** until a record SQLite would stop at (page number 0 or the lock-byte page).
  */
  lockPage = (unsigned int) WX_PAGER_MJ_PGNO(pageSize);
  for (iRec = 0; iRec < nRec && iRec < MC_HJ_CHECK_RECORDS; ++iRec)
  {
    sqlite3_int64 recOffset = (sqlite3_int64) sectorSize + (sqlite3_int64) iRec * ((sqlite3_int64) pageSize + 8);
    rc = realJournal->pMethods->xRead(realJournal, recordHead, 4, recOffset);
    if (rc != SQLITE_OK) break;
    pgno = sqlite3Get4byte(recordHead);
    if (pgno == 0 || pgno == lockPage) break;
    rc = realJournal->pMethods->xRead(realJournal, recordTail, 4, recOffset + 4 + pageSize);
    if (rc != SQLITE_OK) break;
    rc = realJournal->pMethods->xRead(realJournal, page, (int) pageSize, recOffset + 4);
    if (rc != SQLITE_OK) break;

    /* Decrypt with the current key and compute the checksum as SQLite does (pager_cksum) */
    if ((int) pageSize == sqlite3mcGetPageSize(codec))
    {
      sqlite3mcCodec(codec, (char*) page, pgno, 3);
      rc = sqlite3mcGetCodecLastError(codec);
    }
    else
    {
      rc = sqlite3mcHasReadCipher(codec) ? sqlite3mcDecrypt(codec, (int) pgno, page, (int) pageSize) : SQLITE_OK;
    }
    cksum = cksumInit;
    for (i = (int) pageSize - 200; i > 0; i -= 200)
    {
      cksum += page[i];
    }
    if (rc != SQLITE_OK || cksum != sqlite3Get4byte(recordTail))
    {
      wrongKey = 1;
      break;
    }
  }
  sqlite3mcSecureZeroMemory(page, pageSize);
  sqlite3_free(page);

  /* A record that can't be read: leave the decision to SQLite */
  return (wrongKey) ? SQLITE_NOTADB : SQLITE_OK;
}

/*
** Read operation on main journal file
*/
static int mcReadMainJournal(sqlite3_file* pFile, const void* buffer, int count, sqlite3_int64 offset)
{
  int rc = SQLITE_OK;
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;
  Codec* codec = (mcFile->pMainDb) ? mcFile->pMainDb->codec : 0;

  if (codec != 0 && sqlite3mcIsEncrypted(codec))
  {
    const int pageSize = sqlite3mcGetPageSize(codec);
    /*
    ** Page number and expected checksum offset are only valid for the
    ** operation that directly follows. Take them over and invalidate them.
    */
    const unsigned int pageNo = mcFile->pageNo;
    const sqlite3_int64 checksumOffset = mcFile->checksumOffset;
    mcFile->pageNo = 0;
    mcFile->checksumOffset = -1;

    if (count == pageSize && pageNo != 0 && offset == mcFile->pageNoOffset + 4)
    {
      /* Decrypt the page buffer, but only if the page number is valid */
      sqlite3mcCodec(codec, (char*) buffer, pageNo, 3);
      rc = sqlite3mcGetCodecLastError(codec);
      /* The record checksum, if SQLite reads it, follows directly after the page */
      mcFile->checksumOffset = offset + pageSize;
    }
    else if (offset == 0 && count == 1 && ((const unsigned char*)buffer)[0] != 0)
    {
      /* Check whether a journal is hot (see below): does the key fit the journal? */
      rc = mcHotJournalKeyCheck(pFile, codec);
    }
    else if (count == 4)
    {
      if (offset == checksumOffset)
      {
        /* Record checksum at its expected position: ignore */
      }
      else
      {
        /* Anything else is a page number (or a header field, which is harmless) */
        mcFile->pageNo = sqlite3Get4byte(buffer);
        mcFile->pageNoOffset = offset;
      }
    }
  }
  else if (offset == 0 && count == 1 &&
           ((const unsigned char*)buffer)[0] != 0 &&
           mcFile->pMainDb != 0)
  {
    /*
    ** This is the check whether a journal is hot: SQLite reads the first byte
    ** of an existing journal (count == 1, offset 0), if no other connection
    ** holds a lock on the database. A first byte of 0 (for example a journal
    ** kept with journal_mode=PERSIST) means: not hot. Only a journal that is
    ** hot candidate is examined, other journal accesses (ROLLBACK of the
    ** current transaction, ...) are not affected.
    **
    ** No key (yet), but the database is encrypted: The journal records are
    ** encrypted as well, their checksums can't be verified. Refuse the access
    ** to keep the journal for a later attempt with the key.
    ** (A journal with plaintext records, for example from an interrupted
    ** encryption of a plain database, is passed through for the rollback.)
    **
    ** If a probe read fails, the state of the database is unknown. The
    ** error is passed on instead of treating the file as plaintext, so the
    ** journal stays untouched and can be examined by a later attempt.
    */
    rc = mcHotJournalGuard(mcFile, pFile);
  }

  return rc;
}

/*
** Read operation on subjournal file
*/
static int mcReadSubJournal(sqlite3_file* pFile, const void* buffer, int count, sqlite3_int64 offset)
{
  int rc = SQLITE_OK;
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;
  Codec* codec = (mcFile->pMainDb) ? mcFile->pMainDb->codec : 0;

  if (codec != 0 && sqlite3mcIsEncrypted(codec))
  {
    const int pageSize = sqlite3mcGetPageSize(codec);
    /*
    ** The page number is only valid for the operation that directly follows it.
    ** Take it over and invalidate it for all following operations.
    */
    const unsigned int pageNo = (unsigned int)mcFile->pageNo;
    const int afterPage = mcFile->afterPage;
    mcFile->pageNo = 0;
    mcFile->afterPage = 0;

    if (count == pageSize && pageNo != 0 && offset == mcFile->pageNoOffset + 4)
    {
      /*
      ** Decrypt the page buffer, but only if the page number is valid
      */
      void* bufferDecrypted = sqlite3mcCodec(codec, (char*) buffer, pageNo, 3);
      rc = sqlite3mcGetCodecLastError(codec);
      mcFile->afterPage = 1;
    }
    else if (count == 4 && !afterPage)
    {
      /*
      ** SQLite always reads the page number from the journal file
      ** immediately before the corresponding page content is read.
      ** (A 4-byte read directly after a page is the record checksum.)
      */
      mcFile->pageNo = sqlite3Get4byte(buffer);
      mcFile->pageNoOffset = offset;
    }
  }
  return rc;
}

/*
** Read operation on WAL journal file
*/
/*
** Page size of the WAL file (bytes 8..11 of the WAL header), 0 if unknown.
** The WAL page size is authoritative for the frame layout. It can differ from
** sqlite3mcGetPageSize() while the database page size is not yet known, which
** happens for formats that encrypt the whole page 1 (rc4, legacy AES-CBC): the
** btree starts with the default page size and learns the real one from page 1,
** which in WAL mode is read from the WAL. Cached in pageSize (unused for WAL files).
*/
static int mcWalPageSize(sqlite3mc_file* mcFile)
{
  if (mcFile->pageSize == 0)
  {
    unsigned char ac[4];
    if (REALFILE(mcFile)->pMethods->xRead(REALFILE(mcFile), ac, 4, 8) == SQLITE_OK)
    {
      int walPageSize = (int) sqlite3Get4byte(ac);
      if (MC_VALID_PAGE_SIZE(walPageSize))
      {
        mcFile->pageSize = walPageSize;
      }
    }
  }
  return mcFile->pageSize;
}

/*
** Checkpoint without decryption and re-encryption
**
** A checkpoint copies the latest frame of each page from the WAL journal to
** the database file: sqlite3OsRead() of the page from the WAL file, directly
** followed by sqlite3OsWrite() of the same buffer to the database file at the
** position of the page. Normally the frame is decrypted on reading
** (mcReadWal) and encrypted again on writing (mcWriteMainDb).
**
** A frame is encrypted with the write cipher for its page number, exactly
** like a page of the database file. As long as the read cipher equals the
** write cipher (no rekey in progress, see sqlite3mcCanCopyCiphertext), the
** frame is a valid encrypted page at its place in the database file and can
** be copied unchanged. SQLite brackets the copy loop with the file controls
** SQLITE_FCNTL_CKPT_START and SQLITE_FCNTL_CKPT_DONE on the database file.
** In between:
** - mcReadWal does not decrypt a page-sized frame read and remembers the
**   buffer (ckptCopyBuffer); the page number from the frame header is not
**   needed and not read.
** - mcWriteMainDb verifies the frame on a decrypted copy (see
**   mcCkptVerifyFrame), then writes a full page from exactly this buffer
**   unchanged. Any other write while a frame is pending (a VFS above this one copied
**   the data, for example) takes the safe way: decrypt a copy for the page
**   number of the write, then encrypt it as usual. A page that does not
**   decrypt makes the write fail, as before.
**
** As in the normal way, the checkpoint fails on a damaged frame, if the cipher
** scheme has an authentication tag: the damaged frame must not replace the
** page in the database file, which may be the last good copy. Only the
** encryption is saved.
**
** Compile with SQLITE3MC_OMIT_CHECKPOINT_COPY to disable.
*/

static void mcCkptCopyStart(sqlite3mc_file* mcFile)
{
#ifndef SQLITE3MC_OMIT_CHECKPOINT_COPY
  mcFile->ckptCopy = (mcFile->codec != 0) && sqlite3mcCanCopyCiphertext(mcFile->codec);
#else
  mcFile->ckptCopy = 0;
#endif
  mcFile->ckptCopyBuffer = NULL;
}

static void mcCkptCopyDone(sqlite3mc_file* mcFile)
{
  if (mcFile->ckptCopy && mcFile->codec != 0)
  {
    /* Remove the decrypted copy of the last frame (see mcCkptVerifyFrame) */
    sqlite3mcSecureZeroMemory(sqlite3mcGetPageBuffer(mcFile->codec), sqlite3mcGetPageSize(mcFile->codec));
  }
  mcFile->ckptCopy = 0;
  mcFile->ckptCopyBuffer = NULL;
}

/*
** Checks an encrypted frame before it is copied into the database file at the
** position of page pageNo. The frame itself is not changed.
**
** On failure sqlite3mcCodec also puts the pager into the error state, as in
** the normal way. This is necessary: transactions committed after the damaged
** frame would get lost, because the WAL recovery stops at this frame.
**
** Cipher schemes without reserved bytes have no authentication tag. For them
** only page 1 is checked (plausibility of the database header).
*/
static int mcCkptVerifyFrame(Codec* codec, const void* frame, unsigned int pageNo, int pageSize)
{
  unsigned char* copy;
  if (pageNo != 1 && sqlite3mcGetReservedReadCipher(codec) <= 0)
  {
    return SQLITE_OK;
  }
  copy = sqlite3mcGetPageBuffer(codec);
  memcpy(copy, frame, pageSize);
  sqlite3mcCodec(codec, copy, pageNo, 3);
  return sqlite3mcGetCodecLastError(codec);
}

static int mcReadWal(sqlite3_file* pFile, const void* buffer, int count, sqlite3_int64 offset)
{
  int rc = SQLITE_OK;
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;
  Codec* codec = (mcFile->pMainDb) ? mcFile->pMainDb->codec : 0;

  if (codec != 0 && sqlite3mcIsEncrypted(codec))
  {
    const int pageSize = sqlite3mcGetPageSize(codec);
    const int walPageSize = mcWalPageSize(mcFile);
    const int framePageSize = (walPageSize != 0) ? walPageSize : pageSize;
    int decrypt = 0;

    /* The page data of a frame starts after the 32-byte WAL header and the 24-byte frame header */
    if (offset >= 32 + walFrameHeaderSize &&
        (offset - 32 - walFrameHeaderSize) % (framePageSize + walFrameHeaderSize) == 0)
    {
      if (count == pageSize)
      {
        /* Normal case; or the prefix of a larger WAL page: sqlite3WalReadFrame()
        ** reads min(pager page size, WAL page size) bytes */
        decrypt = 1;
      }
      else if (count == walPageSize && count < pageSize && sqlite3mcGetLegacyReadCipher(codec))
      {
        /* Whole WAL page, smaller than the assumed page size: page 1 of a format
        ** without a plaintext header, read before the real page size is known */
        decrypt = 2;
      }
    }
    if (mcFile->pMainDb->ckptCopy)
    {
      /* Any WAL read ends a pending frame copy */
      mcFile->pMainDb->ckptCopyBuffer = NULL;
      if (decrypt == 1 && walPageSize == pageSize)
      {
        /* Checkpoint: keep the frame encrypted, mcWriteMainDb copies it unchanged */
        mcFile->pMainDb->ckptCopyBuffer = buffer;
        return SQLITE_OK;
      }
    }
    if (decrypt)
    {
      unsigned int pageNo = 0;
      unsigned char ac[4];

      /*
      ** Determine page number
      **
      ** It is necessary to explicitly read the page number from the frame header.
      */
      rc = REALFILE(pFile)->pMethods->xRead(REALFILE(pFile), ac, 4, offset - walFrameHeaderSize);
      if (rc == SQLITE_OK)
      {
        pageNo = sqlite3Get4byte(ac);
      }

      /*
      ** Decrypt page content if page number is valid
      */
      if (pageNo != 0)
      {
        if (decrypt == 1)
        {
          void* bufferDecrypted = sqlite3mcCodec(codec, (char*)buffer, pageNo, 3);
          rc = sqlite3mcGetCodecLastError(codec);
        }
        else
        {
          rc = sqlite3mcDecrypt(codec, pageNo, (unsigned char*) buffer, count);
          if (rc != SQLITE_OK)
          {
            memset((void*) buffer, 0, count);
          }
        }
      }
    }
  }
  return rc;
}

static int mcIoRead(sqlite3_file* pFile, void* buffer, int count, sqlite3_int64 offset)
{
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;
  int rc;
  if (mcFile->tempCipher)
  {
    return mcTempRead(mcFile, buffer, count, offset);
  }

  rc = REALFILE(pFile)->pMethods->xRead(REALFILE(pFile), buffer, count, offset);
  if (rc != SQLITE_OK && rc != SQLITE_IOERR_SHORT_READ)
  {
    /* Return error code from real read, except SQLITE_IOERR_SHORT_READ */
    return rc;
  }
  if (rc == SQLITE_IOERR_SHORT_READ && !(mcFile->openFlags & SQLITE_OPEN_MAIN_DB))
  {
    /* Return SQLITE_IOERR_SHORT_READ except for main db  */
    return rc;
  }

  if (mcFile->openFlags & SQLITE_OPEN_MAIN_DB)
  {
    int rcRead = rc;
    rc = mcReadMainDb(pFile, buffer, count, offset, rcRead == SQLITE_IOERR_SHORT_READ);
    if (rc == SQLITE_OK) rc = rcRead;   /* Keep Short-Read state */
  }
  else if (mcFile->openFlags & SQLITE_OPEN_MAIN_JOURNAL)
  {
    rc = mcReadMainJournal(pFile, buffer, count, offset);
  }
  else if (mcFile->openFlags & SQLITE_OPEN_SUBJOURNAL)
  {
    rc = mcReadSubJournal(pFile, buffer, count, offset);
  }
  else if (mcFile->openFlags & SQLITE_OPEN_WAL)
  {
    rc = mcReadWal(pFile, buffer, count, offset);
  }
  return rc;
}

/*
** Write operation on main database file
*/
static int mcWriteMainDb(sqlite3_file* pFile, const void* buffer, int count, sqlite3_int64 offset)
{
  int rc = SQLITE_OK;
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;

  mcVersionCheckReset(mcFile);
  if (mcFile->codec != 0 && sqlite3mcIsEncrypted(mcFile->codec))
  {
    const int pageSize = sqlite3mcGetPageSize(mcFile->codec);
    const int deltaOffset = offset % pageSize;
    const int deltaCount = count % pageSize;

    if (deltaOffset || deltaCount)
    {
      /*
      ** Write partial page(s)
      **
      ** SQLite itself never writes partial database pages. A VFS above this one
      ** can split writes, for example to align them to sectors or to log them.
      ** Passing such a part on would put plaintext into the encrypted file. It
      ** cannot be encrypted alone, either: the part is not a page, and an
      ** incomplete page cannot be put together from the parts reliably (the
      ** intermediate pages are not valid pages, and while the key or the cipher
      ** is changed, the old and the new page need different keys). Therefore
      ** the write fails and the file stays unchanged.
      */
      rc = SQLITE_IOERR_WRITE;
    }
    else
    {
      /*
      ** Write full page(s)
      **
      ** In fact, SQLite writes only one database page at a time.
      ** This would allow to remove the page loop below.
      */
      char* data = (char*) buffer;
      unsigned int pageNo = offset / pageSize + 1;
      unsigned int nPages = count / pageSize;
      unsigned int iPage;
      unsigned char* plain = NULL;

      if (mcFile->ckptCopyBuffer != NULL)
      {
        /*
        ** Checkpoint: the frame was read from the WAL without decryption
        ** (see mcCkptCopyStart)
        */
        const void* frame = mcFile->ckptCopyBuffer;
        mcFile->ckptCopyBuffer = NULL;
        if (frame == buffer && count == pageSize)
        {
          /* If the frame is a valid encrypted page at this position: copy it */
          rc = mcCkptVerifyFrame(mcFile->codec, buffer, pageNo, pageSize);
          if (rc != SQLITE_OK)
          {
            return rc;
          }
          return REALFILE(pFile)->pMethods->xWrite(REALFILE(pFile), buffer, pageSize, offset);
        }
        /*
        ** Not the plain copy of the frame: the data are encrypted nevertheless.
        ** Decrypt a copy, then encrypt it as usual.
        */
        plain = (unsigned char*) sqlite3_malloc(count);
        if (plain == NULL)
        {
          return SQLITE_NOMEM;
        }
        memcpy(plain, buffer, count);
        for (iPage = 0; iPage < nPages && rc == SQLITE_OK; ++iPage)
        {
          sqlite3mcCodec(mcFile->codec, plain + (sqlite3_int64) iPage * pageSize, pageNo + iPage, 3);
          rc = sqlite3mcGetCodecLastError(mcFile->codec);
        }
        if (rc != SQLITE_OK)
        {
          sqlite3_free(plain);
          return rc;
        }
        data = (char*) plain;
      }

      for (iPage = 0; iPage < nPages; ++iPage)
      {
        void* bufferEncrypted = sqlite3mcCodec(mcFile->codec, data, pageNo, 6);
        rc = sqlite3mcGetCodecLastError(mcFile->codec);
        if (rc == SQLITE_OK)
        {
          rc = REALFILE(pFile)->pMethods->xWrite(REALFILE(pFile), bufferEncrypted, pageSize, offset);
        }
        if (rc != SQLITE_OK)
        {
          break;
        }
        data += pageSize;
        offset += pageSize;
        ++pageNo;
      }
      if (plain != NULL)
      {
        sqlite3mcSecureZeroMemory(plain, count);
        sqlite3_free(plain);
      }
    }
  }
  else
  {
    /*
    ** Write buffer without encryption
    */
    rc = REALFILE(pFile)->pMethods->xWrite(REALFILE(pFile), buffer, count, offset);
  }
  return rc;
}

/*
** Write operation on main journal file
*/
static int mcWriteMainJournal(sqlite3_file* pFile, const void* buffer, int count, sqlite3_int64 offset)
{
  int rc = SQLITE_OK;
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;
  Codec* codec = (mcFile->pMainDb) ? mcFile->pMainDb->codec : 0;

  if (codec != 0 && sqlite3mcIsEncrypted(codec))
  {
    const int pageSize = sqlite3mcGetPageSize(codec);
    /*
    ** The page number is only valid for the operation that directly follows it.
    ** Take it over and invalidate it for all following operations.
    */
    const unsigned int pageNo = mcFile->pageNo;
    const int afterPage = mcFile->afterPage;
    mcFile->pageNo = 0;
    mcFile->afterPage = 0;

    if (count == pageSize && pageNo != 0 && offset == mcFile->pageNoOffset + 4)
    {
      /*
      ** Encrypt the page buffer, but only if the page number is valid
      */
      void* bufferEncrypted = sqlite3mcCodec(codec, (char*) buffer, pageNo, 7);
      rc = sqlite3mcGetCodecLastError(codec);
      if (rc == SQLITE_OK)
      {
        rc = REALFILE(pFile)->pMethods->xWrite(REALFILE(pFile), bufferEncrypted, pageSize, offset);
      }
      mcFile->afterPage = (rc == SQLITE_OK) ? 1 : 0;
    }
    else
    {
      /*
      ** Write buffer without encryption. This includes journal headers,
      ** even if they are as large as a page (sector size >= page size).
      */
      rc = REALFILE(pFile)->pMethods->xWrite(REALFILE(pFile), buffer, count, offset);
      if (rc == SQLITE_OK && count == 4 && !afterPage)
      {
        /*
        ** SQLite always writes the page number to the journal file
        ** immediately before the corresponding page content is written.
        ** (A 4-byte write directly after a page is the record checksum.)
        */
        mcFile->pageNo = sqlite3Get4byte(buffer);
        mcFile->pageNoOffset = offset;
      }
    }
  }
  else
  {
    /*
    ** Write buffer without encryption
    */
    rc = REALFILE(pFile)->pMethods->xWrite(REALFILE(pFile), buffer, count, offset);
  }
  return rc;
}

/*
** Write operation on subjournal file
*/
static int mcWriteSubJournal(sqlite3_file* pFile, const void* buffer, int count, sqlite3_int64 offset)
{
  int rc = SQLITE_OK;
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;
  Codec* codec = (mcFile->pMainDb) ? mcFile->pMainDb->codec : 0;

  if (codec != 0 && sqlite3mcIsEncrypted(codec))
  {
    const int pageSize = sqlite3mcGetPageSize(codec);
    /*
    ** The page number is only valid for the operation that directly follows it.
    ** Take it over and invalidate it for all following operations.
    */
    const unsigned int pageNo = (unsigned int)mcFile->pageNo;
    mcFile->pageNo = 0;

    if (count == pageSize && pageNo != 0 && offset == mcFile->pageNoOffset + 4)
    {
      /*
      ** Encrypt the page buffer, but only if the page number is valid
      */
      void* bufferEncrypted = sqlite3mcCodec(codec, (char*) buffer, pageNo, 7);
      rc = sqlite3mcGetCodecLastError(codec);
      if (rc == SQLITE_OK)
      {
        rc = REALFILE(pFile)->pMethods->xWrite(REALFILE(pFile), bufferEncrypted, pageSize, offset);
      }
    }
    else
    {
      /*
      ** Write buffer without encryption
      */
      rc = REALFILE(pFile)->pMethods->xWrite(REALFILE(pFile), buffer, count, offset);
      if (count == 4)
      {
        /*
        ** SQLite always writes the page number to the journal file
        ** immediately before the corresponding page content is written.
        */
        mcFile->pageNo = (rc == SQLITE_OK) ? sqlite3Get4byte(buffer) : 0;
        mcFile->pageNoOffset = offset;
      }
    }
  }
  else
  {
    /*
    ** Write buffer without encryption
    */
    rc = REALFILE(pFile)->pMethods->xWrite(REALFILE(pFile), buffer, count, offset);
  }
  return rc;
}

/*
** Write operation on WAL journal file
*/
static int mcWriteWal(sqlite3_file* pFile, const void* buffer, int count, sqlite3_int64 offset)
{
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;
  if (offset == 0)
  {
    /* (Re)writing the WAL header: forget the cached WAL page size (see mcWalPageSize) */
    mcFile->pageSize = 0;
  }
  return REALFILE(pFile)->pMethods->xWrite(REALFILE(pFile), buffer, count, offset);
}

static int mcIoWrite(sqlite3_file* pFile, const void* buffer, int count, sqlite3_int64 offset)
{
  int rc = SQLITE_OK;
  int doDefault = 1;
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;

  if (mcFile->tempCipher)
  {
    rc = mcTempWrite(mcFile, buffer, count, offset);
  }
  else if (mcFile->openFlags & SQLITE_OPEN_MAIN_DB)
  {
    rc = mcWriteMainDb(pFile, buffer, count, offset);
  }
  else if (mcFile->openFlags & SQLITE_OPEN_MAIN_JOURNAL)
  {
    rc = mcWriteMainJournal(pFile, buffer, count, offset);
  }
  else if (mcFile->openFlags & SQLITE_OPEN_SUBJOURNAL)
  {
    rc = mcWriteSubJournal(pFile, buffer, count, offset);
}
  /*
  ** The page content is encrypted in memory in the WAL journal handler.
  ** This provides for compatibility with legacy applications using the
  ** previous SQLITE_HAS_CODEC encryption API.
  */
  else if (mcFile->openFlags & SQLITE_OPEN_WAL)
  {
    rc = mcWriteWal(pFile, buffer, count, offset);
  }
  else
  {
    rc = REALFILE(pFile)->pMethods->xWrite(REALFILE(pFile), buffer, count, offset);
  }
  return rc;
}

static int mcIoTruncate(sqlite3_file* pFile, sqlite3_int64 size)
{
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;
  if (mcFile->tempCipher)
  {
    return mcTempTruncate(mcFile, size);
  }
  mcVersionCheckReset(mcFile);
  return REALFILE(pFile)->pMethods->xTruncate(REALFILE(pFile), size);
}

static int mcIoSync(sqlite3_file* pFile, int flags)
{
  return REALFILE(pFile)->pMethods->xSync(REALFILE(pFile), flags);
}

static int mcIoFileSize(sqlite3_file* pFile, sqlite3_int64* pSize)
{
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;
  if (mcFile->tempCipher)
  {
    return mcTempFileSize(mcFile, pSize);
  }
  return REALFILE(pFile)->pMethods->xFileSize(REALFILE(pFile), pSize);
}

static int mcIoLock(sqlite3_file* pFile, int lock)
{
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;
  int rc = REALFILE(pFile)->pMethods->xLock(REALFILE(pFile), lock);
  if (rc == SQLITE_OK && lock >= SQLITE_LOCK_RESERVED &&
      mcFile->nPagesTxnStart == MC_PAGES_UNKNOWN &&
      (mcFile->openFlags & SQLITE_OPEN_MAIN_DB) && mcFile->codec != 0)
  {
    /*
    ** A write transaction starts: remember the size of the database. Up to the first write
    ** to the database file nothing has changed, so the header of page 1 in the file is still
    ** the one from the start of the transaction.
    */
    mcFile->nPagesTxnStart = mcDbPagesFromFileHeader(mcFile);
  }
  return rc;
}

static int mcIoUnlock(sqlite3_file* pFile, int lock)
{
  sqlite3mc_file* mcFile = (sqlite3mc_file*) pFile;
  if (lock < SQLITE_LOCK_RESERVED)
  {
    mcFile->nPagesTxnStart = MC_PAGES_UNKNOWN;
  }
  return REALFILE(pFile)->pMethods->xUnlock(REALFILE(pFile), lock);
}

static int mcIoCheckReservedLock(sqlite3_file* pFile, int* pResOut)
{
  return REALFILE(pFile)->pMethods->xCheckReservedLock(REALFILE(pFile), pResOut);
}

static int mcIoFileControl(sqlite3_file* pFile, int op, void* pArg)
{
  int rc = SQLITE_OK;
  int doReal = 1;
  sqlite3mc_file* p = (sqlite3mc_file*) pFile;

  switch (op)
  {
    case SQLITE3MC_FCNTL_PVFS:
      {
        *(sqlite3mc_vfs**) pArg = p->pVfsMC;
        doReal = 0;
      }
      break;
    case SQLITE3MC_FCNTL_PCODEC:
    {
      *(Codec**)pArg = p->codec;
      doReal = 0;
    }
    break;
    case SQLITE_FCNTL_CKPT_START:
      if (p->openFlags & SQLITE_OPEN_MAIN_DB)
      {
        mcCkptCopyStart(p);
      }
      break;
    case SQLITE_FCNTL_CKPT_DONE:
      if (p->openFlags & SQLITE_OPEN_MAIN_DB)
      {
        mcCkptCopyDone(p);
      }
      break;
    /*
**  case SQLITE_FCNTL_PDB:
**    {
**      sqlite3* db = *((sqlite3**) pArg);
**    }
**    break;
**
** pArg points to the sqlite3* handle for which the database file was opened.
** In shared cache mode this function is invoked for every use of the database
** file in a connection. Unfortunately there is no notification, when a database
** file is no longer used by a connection (close in normal mode).
**
** For now, the database handle will not be stored in the file object.
** In the future, this behaviour may be changed, especially, if shared cache mode
** is disabled. Shared cache mode is enabled for backward compatibility only, its
** use is not recommended. A future version of SQLite might disable it by default.
*/

/*
** Handle pragmas specific to this database file
**
**  case SQLITE_FCNTL_PRAGMA:
**      {
**        char* pragmaName = ((char**) pArg)[1];
**        char* pragmaValue = ((char**) pArg)[2];
**        if (sqlite3StrICmp(pragmaName, "...") == 0)
**        {
**          ((char**) pArg)[0] = sqlite3_mprintf("error msg.");
**          doReal = 0;
**        }
**      }
**      break;
**
** SQLite invokes this function for all pragmas, which are related to the schema
** associated with this database file. In case of an unknown pragma, this function
** should return SQLITE_NOTFOUND. However, since this VFS is just a shim, handling
** of the pragma is forwarded to the underlying real VFS in such a case.
**
** For now, all pragmas are handled at the connection level.
** For this purpose the SQLite's pragma handling is intercepted.
** The latter requires a patch of SQLite's amalgamation code.
** Maybe a future version will be able to abandon the patch.
*/

    default:
      break;
  }
  if (doReal)
  {
    rc = REALFILE(pFile)->pMethods->xFileControl(REALFILE(pFile), op, pArg);
    if (rc == SQLITE_OK && op == SQLITE_FCNTL_VFSNAME)
    {
      sqlite3mc_vfs* pVfsMC = p->pVfsMC;
      char* zIn = *(char**)pArg;
      char* zOut = sqlite3_mprintf("%s/%z", pVfsMC->base.zName, zIn);
      *(char**)pArg = zOut;
      if (zOut == 0) rc = SQLITE_NOMEM;
    }
  }
  return rc;
}

static int mcIoSectorSize(sqlite3_file* pFile)
{
  if (REALFILE(pFile)->pMethods->xSectorSize)
    return REALFILE(pFile)->pMethods->xSectorSize(REALFILE(pFile));
  else
    return SQLITE_DEFAULT_SECTOR_SIZE;
}

#define MC_IOCAP_ATOMIC_ALL 0x000001FF  /* ATOMIC, ATOMIC512 ... ATOMIC64K */

static int mcIoDeviceCharacteristics(sqlite3_file* pFile)
{
  int dc = REALFILE(pFile)->pMethods->xDeviceCharacteristics(REALFILE(pFile));
  /* Mask ATOMIC capabilities, because the main journal isn't written in the expected way anymore */
  dc &= ~MC_IOCAP_ATOMIC_ALL;
#ifdef SQLITE_IOCAP_BATCH_ATOMIC
  dc &= ~SQLITE_IOCAP_BATCH_ATOMIC;
#endif
  return dc;
}

static int mcIoShmMap(sqlite3_file* pFile, int iPg, int pgsz, int map, void volatile** p)
{
  return REALFILE(pFile)->pMethods->xShmMap(REALFILE(pFile), iPg, pgsz, map, p);
}

static int mcIoShmLock(sqlite3_file* pFile, int offset, int n, int flags)
{
  return REALFILE(pFile)->pMethods->xShmLock(REALFILE(pFile), offset, n, flags);
}

static void mcIoShmBarrier(sqlite3_file* pFile)
{
  REALFILE(pFile)->pMethods->xShmBarrier(REALFILE(pFile));
}

static int mcIoShmUnmap(sqlite3_file* pFile, int deleteFlag)
{
  return REALFILE(pFile)->pMethods->xShmUnmap(REALFILE(pFile), deleteFlag);
}

static int mcIoFetch(sqlite3_file* pFile, sqlite3_int64 iOfst, int iAmt, void** pp)
{
  if (((sqlite3mc_file*) pFile)->tempCipher)
  {
    /* No memory mapping for encrypted temporary files; SQLite falls back to xRead */
    *pp = 0;
    return SQLITE_OK;
  }
  return REALFILE(pFile)->pMethods->xFetch(REALFILE(pFile), iOfst, iAmt, pp);
}

static int mcIoUnfetch( sqlite3_file* pFile, sqlite3_int64 iOfst, void* p)
{
  return REALFILE(pFile)->pMethods->xUnfetch(REALFILE(pFile), iOfst, p);
}

/*
** SQLite3 Multiple Ciphers internal API functions
*/

/*
** Check the requested VFS
*/
SQLITE_PRIVATE int
sqlite3mcCheckVfs(const char* zVfs)
{
  int rc = SQLITE_OK;
  sqlite3_vfs* pVfs = sqlite3_vfs_find(zVfs);
  if (pVfs == NULL && zVfs != NULL)
  {
    /* VFS not found */
    int prefixLen = (int) strlen(SQLITE3MC_VFS_NAME);
    if (strncmp(zVfs, SQLITE3MC_VFS_NAME, prefixLen) == 0)
    {
      /* VFS name starts with prefix. */
      const char* zVfsNameEnd = zVfs + strlen(SQLITE3MC_VFS_NAME);
      if (*zVfsNameEnd == '-')
      {
        /* Prefix separator found, determine the name of the real VFS. */
        const char* zVfsReal = zVfsNameEnd + 1;
        pVfs = sqlite3_vfs_find(zVfsReal);
        if (pVfs != NULL)
        {
          /* Real VFS exists */
          /* Create VFS with encryption support based on real VFS */
          rc = sqlite3mc_vfs_create(zVfsReal, 0);
        }
      }
    }
  }
  return rc;
}

SQLITE_PRIVATE int
sqlite3mcPagerHasCodec(PagerMC* pPager)
{
  int hasCodec = 0;
  if (pPager->fd && pPager->fd->pMethods)   /* corresponds to isOpen(fd) */
  {
    Codec* codec = NULL;
    sqlite3OsFileControlHint(pPager->fd, SQLITE3MC_FCNTL_PCODEC, &codec);
    /* Check whether codec is enabled for associated database file */
    hasCodec = (codec != 0 && sqlite3mcIsEncrypted(codec));
  }
  return hasCodec;
}

/*
** SQLite3 Multiple Ciphers external API functions
*/

static void mcVfsDestroy(sqlite3_vfs* pVfs)
{
  if (pVfs && pVfs->xOpen == mcVfsOpen)
  {
    /* Destroy the VFS instance only if no file is referring to it any longer */
    if (((sqlite3mc_vfs*) pVfs)->pMain == 0)
    {
      sqlite3_mutex_free(((sqlite3mc_vfs*)pVfs)->mutex);
      sqlite3_vfs_unregister(pVfs);
      sqlite3_free(pVfs);
    }
  }
}

/*
** Unregister and destroy a Multiple Ciphers VFS
** created by an earlier call to sqlite3mc_vfs_create().
*/
SQLITE_API void sqlite3mc_vfs_destroy(const char* zName)
{
  mcVfsDestroy(sqlite3_vfs_find(zName));
}

#define MC_VFS_FORWARD_IF(member, fwd)  pVfsNew->base.member = pVfsReal->member ? (fwd) : NULL

/*
** Create a Multiple Ciphers VFS based on the underlying VFS with name given by zVfsReal.
** If makeDefault is true, the VFS is set as the default VFS.
*/
SQLITE_API int sqlite3mc_vfs_create(const char* zVfsReal, int makeDefault)
{
  static sqlite3_vfs mcVfsTemplate =
  {
    3,                      /* iVersion */
    0,                      /* szOsFile */
    1024,                   /* mxPathname */
    0,                      /* pNext */
    0,                      /* zName */
    0,                      /* pAppData */
    mcVfsOpen,              /* xOpen */
    mcVfsDelete,            /* xDelete */
    mcVfsAccess,            /* xAccess */
    mcVfsFullPathname,      /* xFullPathname */
#ifndef SQLITE_OMIT_LOAD_EXTENSION
    mcVfsDlOpen,            /* xDlOpen */
    mcVfsDlError,           /* xDlError */
    mcVfsDlSym,             /* xDlSym */
    mcVfsDlClose,           /* xDlClose */
#else
    0, 0, 0, 0,
#endif
    mcVfsRandomness,        /* xRandomness */
    mcVfsSleep,             /* xSleep */
    mcVfsCurrentTime,       /* xCurrentTime */
    mcVfsGetLastError,      /* xGetLastError */
    mcVfsCurrentTimeInt64,  /* xCurrentTimeInt64 */
    mcVfsSetSystemCall,     /* xSetSystemCall */
    mcVfsGetSystemCall,     /* xGetSystemCall */
    mcVfsNextSystemCall     /* xNextSystemCall */
  };
  sqlite3mc_vfs* pVfsNew = 0;  /* Newly allocated VFS */
  sqlite3_vfs* pVfsReal = sqlite3_vfs_find(zVfsReal); /* Real VFS */
  int rc;

  if (pVfsReal)
  {
    size_t nPrefix = strlen(SQLITE3MC_VFS_NAME);
    size_t nRealName = strlen(pVfsReal->zName);
    size_t nName =  nPrefix + nRealName + 1;
    size_t nByte = sizeof(sqlite3mc_vfs) + nName + 1;
    pVfsNew = (sqlite3mc_vfs*) sqlite3_malloc64(nByte);
    if (pVfsNew)
    {
      char* zSpace = (char*) &pVfsNew[1];
      memset(pVfsNew, 0, nByte);
      memcpy(&pVfsNew->base, &mcVfsTemplate, sizeof(sqlite3_vfs));
      pVfsNew->base.iVersion = pVfsReal->iVersion;
      pVfsNew->base.pAppData = pVfsReal;
      pVfsNew->base.mxPathname = pVfsReal->mxPathname;
      pVfsNew->base.szOsFile = sizeof(sqlite3mc_file) + pVfsReal->szOsFile;

      /* Set name of new VFS as combination of the multiple ciphers prefix and the name of the underlying VFS */
      pVfsNew->base.zName = (const char*) zSpace;
      memcpy(zSpace, SQLITE3MC_VFS_NAME, nPrefix);
      memcpy(zSpace + nPrefix, "-", 1);
      memcpy(zSpace + nPrefix + 1, pVfsReal->zName, nRealName);

      /* Set up function forwarding if the real VFS implements the function */
      MC_VFS_FORWARD_IF(xDelete, mcVfsDelete);
      MC_VFS_FORWARD_IF(xAccess, mcVfsAccess);
      MC_VFS_FORWARD_IF(xFullPathname, mcVfsFullPathname);
      MC_VFS_FORWARD_IF(xDlOpen, mcVfsDlOpen);
      MC_VFS_FORWARD_IF(xDlError, mcVfsDlError);
      MC_VFS_FORWARD_IF(xDlSym, mcVfsDlSym);
      MC_VFS_FORWARD_IF(xDlClose, mcVfsDlClose);
      MC_VFS_FORWARD_IF(xSleep, mcVfsSleep);
      MC_VFS_FORWARD_IF(xCurrentTime, mcVfsCurrentTime);
      MC_VFS_FORWARD_IF(xGetLastError, mcVfsGetLastError);
      MC_VFS_FORWARD_IF(xCurrentTimeInt64, mcVfsCurrentTimeInt64);
      MC_VFS_FORWARD_IF(xSetSystemCall, mcVfsSetSystemCall);
      MC_VFS_FORWARD_IF(xGetSystemCall, mcVfsGetSystemCall);
      MC_VFS_FORWARD_IF(xNextSystemCall, mcVfsNextSystemCall);

      /* Allocate the mutex and register the new VFS */
      pVfsNew->mutex = sqlite3_mutex_alloc(SQLITE_MUTEX_RECURSIVE);
      if (pVfsNew->mutex)
      {
        rc = sqlite3_vfs_register(&pVfsNew->base, makeDefault);
        if (rc != SQLITE_OK)
        {
          sqlite3_mutex_free(pVfsNew->mutex);
        }
      }
      else
      {
        /* Mutex could not be allocated */
        rc = SQLITE_NOMEM;
      }
      if (rc != SQLITE_OK)
      {
        /* Mutex could not be allocated or new VFS could not be registered */
        sqlite3_free(pVfsNew);
      }
    }
    else
    {
      /* New VFS could not be allocated */
      rc = SQLITE_NOMEM;
    }
  }
  else
  {
    /* Underlying VFS not found */
    rc = SQLITE_NOTFOUND;
  }
  return rc;
}

/*
** Shutdown all registered SQLite3 Multiple Ciphers VFSs
*/
SQLITE_API void sqlite3mc_vfs_shutdown()
{
  sqlite3_vfs* pVfs;
  sqlite3_vfs* pVfsNext;
  for (pVfs = sqlite3_vfs_find(0); pVfs; pVfs = pVfsNext)
  {
    pVfsNext = pVfs->pNext;
    mcVfsDestroy(pVfs);
  }
}
