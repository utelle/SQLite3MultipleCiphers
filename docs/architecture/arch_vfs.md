---
layout: default
title: Virtual File System
parent: Architecture
nav_order: 1
---
## Virtual File System

In this section only those aspects of _SQLite's Virtual File System_ will be discussed which are relevant for the implementation of the new encryption extension. A full description of _SQLite's Virtual File System_ can be found [here](https://www.sqlite.org/vfs.html).

_SQLite's Virtual File System_ is used to access various types of database files:

  - **Main database files** (Open flag `SQLITE_OPEN_MAIN_DB`)
  - Temporary database files (Open flag `SQLITE_OPEN_TEMP_DB`)
  - Transient database files (Open flag `SQLITE_OPEN_TRANSIENT_DB`)
  - **Main rollback journal files** (Open flag `) SQLITE_OPEN_MAIN_JOURNAL`)
  - Temporary rollback journal files (Open flag `SQLITE_OPEN_TEMP_JOURNAL`)
  - _Subjournal files_ (Open flag `SQLITE_OPEN_SUBJOURNAL`)
  - Master journal files (Open flag `SQLITE_OPEN_MASTER_JOURNAL`)
  - **WAL journal files** (Open flag `SQLITE_OPEN_WAL`)

In accordance with the previous implementation of the encryption extension the key of the database is used only for main database files and journal files (rollback as well as WAL; marked in **bold** in the above list). Temporary files are handled separately (see below).

Unfortunately, the encryption implementation based on _SQLite's Virtual File System_ can support only databases based on ordinary files, not memory based databases. _SQLite's Virtual File System_ API offers no means to detect the related main database file for temporary files. Therefore temporary files are not encrypted with the key of the main database, but with their own random key (see [Temporary Files]({{ site.baseurl }}{% link docs/architecture/arch_temp_files.md %}); this is possible since version 2.6.0). Temporary files are the files opened without a file name; they are marked as not bold in the above list.

Only the content of database pages will be encrypted. Just as in the previous implementation data structures used for housekeeping of journals will not be encrypted. Details of SQLite's file formats can be found [here](https://sqlite.org/fileformat.html).

An important information item for the encryption is the page number of a database page. Unfortunately the page number is not passed into the VFS methods, but has to be deduced from the given information, offset and size of the file chunk to be read or written.

### Main database files

A main database file consists of database pages of fixed size. Therefore the page number can be deduced from the offset of the file chunk.

On writing only full database pages are written. On reading there are a few special cases where a database page is read only partially. This affects only the first database page, which contains the database header.

### Rollback journal files

Rollback journal files mainly consist of a file header and page records. A page record consists of the page number, the page content, and a checksum. Page number, page content, and checksum are read and written separately in the given order. Therefore the page number can be deduced from the read or write operation preceeding the read or write operation for the page content.

_Subjournal files_ are always temporary. Since version 2.6.0 they are encrypted like all other temporary files (see [Temporary Files]({{ site.baseurl }}{% link docs/architecture/arch_temp_files.md %})). Keeping temporary data in memory remains the most efficient and most secure option.

### WAL journal files

WAL journal files consist of a file header and  WAL frames. Each frame consists of a frame header and the page content. The frame header contains the page number and various checksums.

Unfortunately, the frame header and the page content are not read or written in a particular order. Therefore on reading or writing the content of a page an additional read operation is required to read the page number from the frame header.

### Checksums in journal files

For rollback journals as well as for WAL journals SQLite uses checksums to verify the integrity of a journal file. _SQLite3 Multiple Ciphers_ handles the various journal types differently.

#### Rollback journal

In the previous implementation SQLite calculated checksums **after** the page content was encrypted. In the new implementation SQLite uses the **unencrypted** page content to calculate checksums. In the transition from the previous to the new implementation this could possibly cause problems, if journal files written by the previous implementation have to be processed by the new implementation. Therefore it is strongly recommended to do the transition for intact databases without active journal files.

#### WAL journal

Up to version 1.2.5 _SQLite3 Multiple Ciphers_ encrypted the WAL journal frames within the VFS implementation.  As a consequence WAL journal files were not compatible with the previous implementation. Since active journal files are a common case for WAL journal mode, this could cause problems not only in the transition phase, but also when concurrent access from legacy applications (for example, _System.Data.SQLite_ or _SQLCipher_) has to be supported.

Beginning with version 1.3.0 the encryption implementation for WAL journals was modified to be compatible with legacy applications. That is, checksums are now calculated based on the **encrypted** page content.

Unfortunately the new implementation is not compatible with that used up to version 1.2.5. For a transitional period the configuration parameter `mc_legacy_wal` allowed to access WAL journals created by those versions. Since version 2.7.0 this _legacy_ mode for WAL journal encryption is **no longer supported**, and the parameter `mc_legacy_wal` as well as the compile time symbol `SQLITE3MC_LEGACY_WAL` have been removed. WAL journals left behind by versions up to 1.2.5 can only be recovered with a release up to 2.6.x of _SQLite3 Multiple Ciphers_ (using `mc_legacy_wal=1`) before switching to a current version.

### Wrong keys and hot journals

Before a hot rollback journal is replayed, the key is checked against the journal; with a wrong key the journal is retained and `SQLITE_NOTADB` is returned. For [legacy]({{ site.baseurl }}{% link docs/ciphers/cipher_legacy_mode.md %}) ciphers the page size of WAL frames is taken from the WAL header.
