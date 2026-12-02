---
layout: default
title: SQLite Patches
parent: Architecture
nav_order: 2
---
## SQLite Patches

Of course, it would be the preferred solution to avoid patching the SQLite3 amalgamation code. However, there are a few aspects that can't be handled conveniently without patching. These aspects are described in the following sections.

### Initializing and shutting down SQLite

The patched functions `sqlite3_initialize()` and `sqlite3_shutdown()` call the internal functions `sqlite3mc_initialize()` and `sqlite3mc_shutdown()`. The first one sets up the tables of the cipher schemes and registers the VFS shim; the second one releases all resources, including ciphers registered at runtime. Calling `sqlite3_initialize()` again after a shutdown performs a complete reinitialization.

Earlier versions used the _undocumented_ macros `SQLITE_EXTRA_INIT` and `SQLITE_EXTRA_SHUTDOWN` for this purpose. They are no longer needed and remain available for the application. The patch also initializes a wrapper for SQLite's memory management (see `PRAGMA memory_security`) and registers the built-in extensions (for example the VLE functions) as automatic extensions.

### Handling for attached databases

The previous `SQLITE_HAS_CODEC` based implementation had support for specifying the passphrase for an attached database through a special _undocumented_ `KEY` parameter of SQLite's `ATTACH` statement. In the public SQLite version 3.32.x and later this parameter is no longer passed forward anywhere, but silently ignored.

Without patching SQLite3 applications could no longer make use of this `KEY` parameter. As a workaround the `key` URI parameter could be used, but this would require to modify the application accordingly.

Therefore, **SQLite3 Multiple Ciphers** modifies the SQLite's function for handling the `ATTACH` statement by adding a function call. The called function processes the `KEY` parameter and URI parameters, if they were specified. Specifying a key both in the `KEY` parameter and as URI parameter is an error.

Handling of the URI parameters could be postponed until the first database file access. That is, this patch could be avoided, if dropping support for the `KEY` parameter of the `ATTACH` statement is acceptable.

### Handling for main databases and VFS check

It is convenient to be able to handle URI parameters at an early stage. Therefore, **SQLite3 Multiple Ciphers** modifies the SQLite's function for opening a database file by adding a function call. The called function processes URI parameters, if they were specified. In addition, the function resolving the VFS name checks that the _SQLite3 Multiple Ciphers_ VFS shim exists for the requested VFS (see the [FAQ]({{ site.baseurl }}{% link docs/faq/faq_overview.md %}) on non-default VFS).

However, handling of the URI parameters could be postponed until the first database file access. That is, this patch could be avoided.

### Handling for page content

Encryption of a database page must not change the page buffer held in SQLite's page cache. Therefore the pager's write paths (the writing of pages to the database file and to the WAL file) obtain the data to be written from the function `sqlite3mcPagerCodec()`, which returns a buffer with the encrypted page content. For the WAL this ensures that the checksums are calculated from the **encrypted** page content (see [Virtual File System]({{ site.baseurl }}{% link docs/architecture/arch_vfs.md %})).

For encrypted databases the pager's memory-mapped read path (`USEFETCH`) is disabled, because mapped pages would bypass the decryption of the VFS shim.

### Temporary files

Temporary files are opened by SQLite without a file name. The pager and the in-memory journal code are patched to call the functions `sqlite3mcOpenTempFile()` and `sqlite3mcOpenTempJournal()` after opening a temporary file or a journal that spills to disk. These functions decide whether the file is encrypted (see [Temporary Files]({{ site.baseurl }}{% link docs/architecture/arch_temp_files.md %})). To know which database connection a pager belongs to, the pager structure is extended with a reference to its connection (`mcDb`), which is updated whenever a B-tree is entered.

### Further patches

- The structure `sqlite3` is extended by a pointer `mcConfig` that holds the encryption configuration of the connection.
- The backup API is only allowed if source and target are compatible: either both databases are unencrypted, or both are encrypted with the same page size and the same number of reserved bytes per page (as required by the codec of the target). Otherwise the error "backup is not supported with incompatible source and target databases" is returned.
- `VACUUM` does not change the page size of an encrypted database (see [FAQ]({{ site.baseurl }}{% link docs/faq/faq_overview.md %})).
- The macro `MAX_PATHNAME` can be set with the symbol `SQLITE3MC_MAX_PATHNAME` (default of SQLite: 512).

### Pragma handling

**SQLite3 Multiple Ciphers** keeps certain configuration parameters in a data structure which is bound to each database connection. Access to this data structure is implemented by a user-defined SQL function. The parameters held in this data structure can be queried or modified by `PRAGMA` statements or by calling user-defined functions.

In principle, `PRAGMA` statements could be handled in the VFS shim implementation. However, this works only for file based main databases. That is, if the main database is a memory based database, it would be impossible to handle dedicated `PRAGMA` statements, because unknown `PRAGMA` statements are silently ignored by SQLite.

Therefore, **SQLite3 Multiple Ciphers** replaces the call of `sqlite3_file_control(..., SQLITE_FCNTL_PRAGMA, ...)` in SQLite's `PRAGMA` handling by a call to its own function `sqlite3mcFileControlPragma()`. This function checks for dedicated `PRAGMA` statements and handles them, before the request is passed on to the VFS and SQLite's own handling.

This patch could be avoided, if the encryption related data structure would be bound to a database file instead of the database connection.
