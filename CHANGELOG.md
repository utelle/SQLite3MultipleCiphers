# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Build: all test programs are combined in one program `testsuite` (`test/testsuite.c`, VS project `sqlite3mc_testsuite`), which compiles the library source only once. Usage: `testsuite <test> [args]` or `testsuite all`. The single tests can still be built standalone (autotools: `make cryptotest` etc.).
- Release workflow: the Windows build compiles only the projects needed for the release packages (DLLs and shells), no test programs.
- VFS: faster version check of page 1 in rollback journal mode ([#326](https://github.com/utelle/SQLite3MultipleCiphers/issues/326)). At the start of every read transaction SQLite reads 16 bytes of page 1 to detect changes by other connections; so far the VFS authenticated and decrypted the complete page 1 for this. For the cipher schemes with a random nonce in the reserved bytes of each page (`chacha20`, `sqlcipher`, `aes256gcm`, `ascon128`, `aegis`) the VFS now remembers the reserved bytes and the decrypted bytes and reads only the reserved bytes, as long as they are unchanged. New test `testsuite versioncheck`.
- WAL mode: a checkpoint copies the encrypted WAL frames unchanged into the database file instead of decrypting and re-encrypting them (not while a rekey is in progress). Checkpoints of encrypted databases are now about as fast as those of unencrypted ones. The authentication tag of a copied page is checked when the page is read from the database file, no longer during the checkpoint. Compile-time option `SQLITE3MC_OMIT_CHECKPOINT_COPY` restores the previous behaviour. New test `testsuite ckptcopy`.
- Temporary files: reusing a statement journal on disk no longer decrypts and re-encrypts its obsolete content ([#328](https://github.com/utelle/SQLite3MultipleCiphers/issues/328)). After `RELEASE` of a savepoint, and after each statement that needs a statement journal, SQLite writes the journal again from an earlier position, but does not truncate the file; the encryption of temporary files therefore preserved the old bytes of every block. Now SQLite tells the VFS which part of the file is still in use. Affects encrypted databases with `temp_store=FILE` only.
- Temporary files: the encrypted files of the sorter use the page size of the main database as block size, if it is smaller than 4096 bytes ([#329](https://github.com/utelle/SQLite3MultipleCiphers/issues/329)). The sorter writes in units of the page size; with blocks of 4096 bytes each block was decrypted and encrypted up to 8 times while sorting large amounts of data. Affects encrypted databases with `temp_store=FILE` and a page size below 4096 only.
- Updated _miniz_ to version 3.1.2 (used with `SQLITE3MC_USE_MINIZ=1` by the extensions COMPRESS, SQLAR and ZIPFILE and by the shell).
- The _miniz_ functions are no longer exported from the library (`MINIZ_EXPORT` is defined as `static` in `sqlite3mc.c`), so that they cannot clash with another copy of _miniz_ in the same application. In `miniz.h` the keyword `extern` was removed from 3 declarations.

### Fixed

- _miniz_: the slow path of the Huffman decoder (used near the end of the input) now fails on a code length of 0. For some malformed streams with incomplete Huffman tables _miniz_ produced output without consuming input, until the output buffer was full. A blob of 14 bytes could make `uncompress()` allocate and fill about 512 MB. Not fixed in _miniz_ 3.1.2; the fix in _miniz_ 3.1.2 (CVE-2018-12913) covers the fast path only.
- Extension COMPRESS: `uncompress()` returns NULL if the size header claims more than the 1032-fold of the compressed data (the maximum expansion of Deflate), before allocating the output buffer. Previously a crafted blob of a few bytes could make `uncompress()` allocate and fill a buffer of up to the allocation limit, because _miniz_ produces output for some malformed streams without consuming input; a size header of 5 bytes without data caused an "out of memory" error.

## [2.8.0] - 2026-12-10

### Security

- Fixed symbol collision with _libsodium_ ([GHSA-r3rv-3mw2-rv5c](https://github.com/utelle/SQLite3MultipleCiphers/security/advisories/GHSA-r3rv-3mw2-rv5c), CVE requested). Since version 2.6.0, the ChaCha20/Poly1305 code derived from _libsodium_ exported symbols with the same names as _libsodium_. If an application links _SQLite3 Multiple Ciphers_ **statically** together with _libsodium_, _libsodium_ calls of the application could be resolved to the _SQLite3 Multiple Ciphers_ variants, causing crashes or, in the worst case, acceptance of forged authentication tags. Database encryption itself is not affected. Affected versions: 2.6.0, 2.6.1, 2.7.0, 2.7.1. The symbols are now renamed and have internal linkage; the internal _BearSSL_ AES symbols and the extension init functions are hidden as well. The database file format is unchanged.

### Added

- `PRAGMA cipher='name{param=value,...}'` selects a cipher scheme and configures several of its parameters at once. Only parameters of the specified cipher scheme are accepted. Presets (e.g. `legacy` of SQLCipher) are applied first, values may be aliases or enclosed in single quotes. Errors in the structure of the list, unknown cipher or parameter names and invalid values are reported as errors; in this case nothing is changed.
- Add plausibility check of param value alias names
- Add new cipher scheme `aes256gcm`
- Cipher scheme `aes256gcm`: parameter `preset` selects predefined key derivation parameters
- Add preliminary support for SQLCipher 5 (currently in beta phase) - **DO NOT USE FOR PRODUCTION!**
- Add parameter `revision` for `ascon128` and `aegis`: with `revision=1` the unencrypted header bytes of page 1 are authenticated (default 0, not stored in the file, converted by rekey)

### Changed

- Revised AES implementation
- Unified cipher configuration
  The separate implementations for the 4 configuration methods (C API, SQL functions, PRAGMA statements, URI parameters) were unified to use common helper functions.
- Add an option to take all random values directly from the OS
- Update `libaegis` code to version 0.10.7
- Changed syntax for raw key material to avoid misinterpreting binary and hexadecimal strings
- The extension `fileio` (`readfile`, `writefile`, `fsdir`) is no longer enabled in the library by default; the SQLite shell still provides it. Applications that need it have to define `SQLITE_ENABLE_FILEIO=1`
- The build files no longer require a C++ compiler

### Fixed
- Shared cache: the key identity of a shared database file is checked; attaching with a different key is rejected, attaching without key inherits the key; attach is serialized
- Hot journal: the key is verified before replay (wrong key: `SQLITE_NOTADB`, journal kept); `PRAGMA rekey` replays a hot journal first; rekey during an active backup is rejected
- Legacy ciphers: the WAL page size is taken from the WAL header
- ChaCha20: page 1 is also verified against the known cipher salt, so that a database with a damaged salt in the first 16 bytes can be opened by giving `cipher_salt`
- Malformed `hexkey` at open time is reported; the connection is marked unusable
- ARM NEON hardware acceleration is only used on little-endian ARM64
- Patch scripts verify the expected number of hits per stage and strip trailing blanks
- Ciphers `ascon128`, `aegis`, and `aes256gcm`: the reserved size in the database header (offset 20) was not verified against the reserved size of the cipher scheme, so that a modified header byte made SQLite interpret authenticated pages with a wrong usable size. Databases with a wrong value are now rejected (`SQLITE_NOTADB`), unless in recovery mode (`hmac_check=0`).
  The reserved size is also checked for `sqlcipher`, if the byte at offset 20 is not encrypted (like non-legacy mode, or if `plaintext_header_size` is greater or equal 32. For the cipher scheme `rc4` it is checked that **no** reserved bytes are used, because the cipher scheme encrypts always whole pages unconditionally.
- mcReadDatabaseHeader ignored the result of sqlite3OsFileSize; a failed size query made a short header read look like an empty file, for which a new random salt is generated
- sqlite3_rekey_v2 looked up the schema index, the database file name, the b-tree and the codec before it entered the connection mutex; on a serialized connection another thread could detach the database in this window
- Handle failure on setting up a key from URI parameter
  - the hexkey URI parameter is decoded into an allocated buffer; if the allocation failed, no key was set and no error was reported, so sqlite3_open and ATTACH succeeded and wrote the database in plaintext
  - if the cipher configuration or the key of the main database fails in sqlite3_open, mark the returned connection handle as unusable (SQLITE_STATE_SICK), as SQLite does for every other failed open; until now the handle stayed fully usable without encryption although sqlite3_open had returned an error
- Fix possible use after free of cipher config
  After sqlite3_close_v2() with unfinalized statements, `db->mcConfig` points to the freed cipher configuration. Clear the pointer in the destructor of the cipher configuration.
- Check full database header for all-zero
  - mcMainDbLooksEncrypted treated a database whose first 16 bytes are zero as not encrypted
  - an all-zero salt is a supported configuration (PRAGMA cipher_salt, raw key with salt)
  - only a checked header that is zero as a whole (preallocated file that was never written) is taken for "not encrypted"
- Fix state check of page 1 in a hot journal
  - mcJournalFirstRecordState scanned 16 records with a fixed stride and ignored the record count (nRec) of the journal header
  - if the first journal segment holds fewer than 16 records (pager spilled early, small page cache), the scan ran into the next segment at a misaligned position and took page content for page numbers
  - follow the segment headers on sector boundaries and examine only the nRec records of each segment, exactly as pager_playback does
  - limit the number of headers followed, so a crafted journal can not cause an unbounded number of reads
- Detect OOM for BLOB and TEXT args in VLE functions
- a file with version 2 I/O methods and without xShmMap was given the method table with the SHM forwarders (only version 3 was handled); SQLite then accepted WAL mode and called the missing method
- Fix issue with autovacuum (Don't decrypt pages behind the end of the database file)
- A failed `PRAGMA rekey` now rolls back a remaining hot journal immediately; removing the encryption could otherwise leave a database that could no longer be opened
- Build with musl in C23 mode, and with Android API < 34 in C23 mode
- Added the missing license notice for the AES code derived from Botan

## [2.7.1] - 2026-11-15

### Fixed

- Fixed issue [#308](../../issues/#308) - In 64-bit WASM builds random number generation aborts. Most likely the cause is that parameters are passed as `BigInt`. The parameters are now converted to `Number` to avoid the problem.
- Fixed issue [#309](../../issues/#309) - `sqlite3_rekey` did not use the transient cipher parameter values, if the old and new cipher scheme were identical. Instead the default values were used. The expected behaviour has been restored.
- Fixed issue [#310](../../issues/#310) - Call `sqlite3OsFileControlHint` instead of `sqlite3OsFileControl` to check whether a codec is in use.
  Only SQLITE_TEST builds are affected by the problem described in the issue ("Codec lookup through `SQLITE3MC_FCNTL_PCODEC` swallows simulated allocation failures in `SQLITE_TEST` builds")

## [2.7.0] - 2026-11-13

### Added

- _VLE_: `sqlite3mc_vle_version(value)`: returns the format version of a VLE value (NULL if the argument is not a VLE value).
- _VLE_: Option `legacy=0|1` for `sqlite3mc_vle_key()` (default 1): when 0, values in format version 1 are rejected on decryption.
- _VLE_: INTEGER values are accepted as scope (equivalent to `CAST(scope AS TEXT)`).
- Added compile-time symbol `SQLITE3MC_WASM_USE_GETENTROPY` to select `getentropy()` instead of `__wasi_random_get()` for random number generation on WASI targets.

### Changed

- Based on SQLite version 3.54.1
- Updated several SQLite extensions
- Added various missing OOM checks
- Removed unused function from AEGIS cipher implementation
- _Argon2_ parameters are now validated:
  - `tcost`: 1 … 2^31-1
  - `mcost`: 8 … 2^31-1 (in KiB)
  - `pcost`: 1 … 16777215
  - Additionally, _Argon2_ requires `mcost >= 8 * pcost`. This combined constraint is enforced when the key is derived, not when the individual parameter is set.
- _VLE_: **Breaking (UTF-16 databases only):** TEXT passphrase and salt of `sqlite3mc_vle_key()` are now always interpreted as UTF-8. Databases with UTF-8 encoding (the default) are not affected. For UTF-16 databases, the previous key can be reproduced by passing the passphrase and salt as `CAST(... AS BLOB)`.
- _VLE_: FLOAT values are rejected as scope when encrypting or when decrypting version 2 values (use `CAST(... AS TEXT)`).
- _VLE_: A TEXT scope is now used as UTF-8 for version 2 values, independent of the database encoding.
- Improved handling of raw key and salt
  The specification of raw key and salt was ambigous. This has been changed by introducing a secondary prefix in addition to the primary prefix "raw:":
  - Prefix "raw:bin:" - the value is interpreted as a binary string
  - Prefix "raw:hex:" - the value is interpreted as a hexadecimal string
  - Prefix "raw:" will be interpreted as a
    - hexadecimal string if it consists of hexadecimal characters only
    - binary string if it contains at least 1 non-hexadecimal character
  In all cases the input length (excluding the prefix) must match the expected length:
  - hexadecimal: `2*keyLength` or `2*(keyLength+saltLength)`
  - binary: `keyLength` or `(keyLength+saltLength)`
  An invalid input length or an invalid encoding will be reported as an error.
  For the SQLCipher notation the behaviour is the same as in the original: any value that does not exactly match the raw key format is treated as a normal passphrase.
- Improved cipher configuration
  - The SQL function `sqlite3mc_config` did not fully check for valid parameter values (like valid page sizes). This has been fixed. In case of invalid parameter values error messages are now returned instead of NULL values.
  - Integer parameters (including URI and VLE parameters) are now read as 64-bit values and checked against the valid 32-bit range. Oversized values are rejected instead of being silently converted (previously they could wrap to small, accepted values).
  - Key specification in ATTACH statements is now checked properly to prevent silently ignoring encryption if the VFS of the attached database doesn't support encryption.
  - Cipher parameter tables exist per connection. The global parameter tables cannot be changed through a connection.
- Cipher _aes256cbc_ now obeys a change of the parameter `kdf_iter`. Previously the parameter was accepted, but always 4001 iterations were used.
- Removed support for WAL legacy mode
- Prevent ChaCha20 counter overflow
  A counter overflow is handled differently in the hardware-accelerated ChaCha20 implementations than in the scalar implementation. A counter overflow is now prevented, so that all ChaCha20 implementations deliver the same encryption.
- Options `SQLITE_ENABLE_ATOMIC_WRITE` and `SQLITE_ENABLE_BATCH_ATOMIC_WRITE` are now disabled (also removed from the Android build), as atomic-write journal handling is not supported by the encryption layer
- Functions `sqlite3mc_config` and `sqlite3mc_codec_data` are now registered as direct-only (they can no longer be used in triggers, views, etc.)
- The maximum length of cipher names (custom cipher registration) was increased to 64, as documented (names up to 63 characters)
- Restructured rekey operation
- Improved initialization sequence and error handling (mainly VFS)

### Fixed

- Resolved the following issues:  
  1. Rollback journal used wrong page number value (only trunk affected)
  2. Partial page read error silently dropped
  3. Legacy WAL frame write discarded write result code
  4. Encryption errors on writing not propagated
  5. Memory leak in `sqlite3_rekey_v2`
  6. Error reporting from pragma handling had a latent crash risk
- Fixed issues [#291](../../issues/291), [#292](../../issues/292), [#293](../../issues/293), and [#294](../../issues/294)  
  - Do not change salt on rekeying, unless explicitly requested (pragma rekey_salt)
  - Added checks to identify encrypted database and hot journal to prevent removing a valid journal
- Fixed issue [#280](../../issues/#280) - Check in backup procedure corrected
- Fixed issue [#286](../../issues/286) - Issues compiling versions 2.6.0 and 2.6.1 to WebAssembly
  - Defining the symbol `SQLITE3MC_WASM_USE_GETENTROPY` restores the behaviour of versions < 2.6.0 (use of `getentropy()` instead of `__wasi_random_get()`)
  - The order of checks in `sqlite3mcSecureZeroMemory` was changed, so that `explicit_bzero` is used on WASI targets even if the compiler defaults to C23 (`memset_explicit` is not available in wasi libc)
- Fixed _wxSQLite3_ issue [#134](https://github.com/utelle/wxsqlite3/issues/134) - Build fails if `memset_s` is unavailable (for example, on PowerPC macOS). The selection of the secure zeroing function via preprocessor macros was adjusted (this also fixes the function selection for NetBSD).
- Errors occurring during key setup via URI parameters are now passed up (previously a database could silently be left unencrypted)
- Fixed bugs in VLE feature and improved error handling
- **Argon2: return code of key derivation is now checked.**
  Previously, _SQLite3 Multiple Ciphers_ did not evaluate the return value of the _Argon2_ key derivation function. If _Argon2_ rejected the parameters (e.g. `mcost < 8 * pcost`) or failed internally (e.g. memory allocation failure), the error was silently ignored and the cipher continued with a key that had not been derived from the passphrase. Such failures are now detected and reported as an error, e.g. by `PRAGMA key`, `PRAGMA rekey`, `sqlite3_key`, `sqlite3_rekey` and when opening a database.
- _VLE_: Missing check of the return value of `sqlite3_set_clientdata` in the VLE context setup (potential use after free on out-of-memory).
- _VLE_: Plaintext remained in the buffer after a failed authentication; temporary buffers are now wiped.
- _VLE_: Corrupt decrypted values led to a silent NULL result instead of an error.
- Fixed encryption of temporary files; stale counter data behind the end of a temporary file is now cleared
- Fixed deadlock caused by sorter worker threads
- Fixed various mutex issues; access to global state variables (including cached CPU and AES hardware features) is now thread-safe
- Fixed codec use in sqlite3_deserialize
- Cloning a cipher no longer invalidates the source cipher
- The secure memory allocator is no longer wrapped twice
- Errors on adjusting the page size while setting the key are now reported (previously ignored)
- `PRAGMA cipher_salt`: an allocation failure no longer deletes the pending salt
- `sqlite3mc_cipher_name_copy`: the size of the result buffer is now checked (previously a zero-size buffer could be written to)
- Cipher schemes _aes128cbc_ and _aes256cbc_: fixed signed integer overflow (undefined behaviour) in the IV derivation at page number 2^31-1
- Fixed order of two entry pairs in the core dispatch table (`preupdate_old/new`, `win32_set_directory8/16`)
- Fixed opening of `/dev/random` (now with `O_CLOEXEC`)

### Compatibility note

- Applications that used _Argon2_ parameter combinations rejected by the _Argon2_ library will now receive an error instead of continuing silently.
- Databases created with _aes256cbc_ and a non-default `kdf_iter` value were actually encrypted with 4001 iterations. To open such databases, set `kdf_iter` to 4001.
- Applications must enable encryption (i.e. specify the key) before using a temporary database. Temporary files opened while encryption was not yet enabled are not encrypted.
- For legacy _SQLCipher_ databases setting `legacy` != 0 is mandatory. The compile-time defaults are only valid for non-legacy databases.
- WAL legacy mode is no longer supported.

### VLE Migration

Re-encrypt values from format version 1 to version 2, then optionally
disable legacy reading:

```SQL
    UPDATE t
       SET col = sqlite3mc_vle_encrypt(sqlite3mc_vle_decrypt(col, scope_expr), scope_expr)
     WHERE sqlite3mc_vle_version(col) = 1;

    SELECT sqlite3mc_vle_key(passphrase, salt, algorithm, 'legacy=0');
```

### Security

- **VLE: scope was not bound to encrypted values (fixed).**
  - Values encrypted with `sqlite3mc_vle_encrypt()` under one scope could be decrypted successfully under another scope using the same VLE key (ASCON128: scope had no effect at all; ChaCha20: weak derivation; both: non-TEXT/BLOB scopes silently mapped to the default scope).
  - New values are written in format version 2, in which the scope is cryptographically bound via a derived subkey.
  - Existing values (format version 1) remain readable but keep the old weakness until they are re-encrypted.
- Errors during key setup via URI parameters and key specifications in `ATTACH` statements (including attached databases using a different VFS) can no longer silently result in an unencrypted database.

## [2.6.1] - 2026-10-12

### Fixed

- Fixed build failure with older Emscripten versions (for example, emsdk 2.0.23 as used for .NET 6.0 WebAssembly): `explicit_bzero()` is now only used with Emscripten 3.x or newer. Older versions fall back to the generic implementation in `sqlite3mcSecureZeroMemory()`.
- Fixed build failure on 32-bit targets (for example, armhf) caused by the 128-bit integer type used in the _poly1305_ code: the 128-bit type (and the 64-bit _poly1305_ implementation based on it) is now only used if the compiler provides `__int128` (`__SIZEOF_INT128__` is defined). Otherwise, the 32-bit implementation is used.

## [2.6.0] - 2026-10-12

### Added

- Added hardware acceleration for _chacha20_ and _poly1305_ algorithms (adopted from [libsodium](https://github.com/jedisct1/libsodium)
- Added new pragmas `mc_cpu_info`, `mc_aes_info`, and `mc_chacha20_hwaccel`
- Added readline/editline support for SQLite3MC shell on Linux platforms
- Added tests for the cryptographic primitives (contributed by @mtrossbach)
- Added encryption of temporary files with a random key per file (@utelle and @mtrossbach)
- Added pragma `encrypt_temp_db` for forcing encryption of temporary database files

### Changed

- Based on SQLite version 3.54.0
- Reordered MAC verification and decryption process (decrypt only after successful verification of MAC)
- Removed unconditional define for symbol `SQLITE3MC_ENABLE_VLE`
- Modernized `sqlite3mcSecureZeroMemory()` (contributed by @matbech)
- Improved random number generator
- Removed dead code (issue [#256](../../issues/256))  
  The use case that HMACs are not generated and stored in the database for cipher schemes which include a HMAC is not supported any longer. Actually, this feature was not operational since SQLite3MC was separated from wxSQLite3.
- Compare SQLCipher HMAC values in constant time (contributed by @mtrossbach)
- Adjusted target attribute for GCC for AES on aarch64  
  The target attribute _"+crypto"_ was not set even if `aarch64` hardware was detected. That is, AES hardware support was not used on `aarch64` platforms (see PR [#262](../../pull/262)).
- Hardened the Linux entropy source (contributed by @mtrossbach)
- Use fast key erasure in the ChaCha20 random number generator (contributed by @mtrossbach)
- Keep temporary data in memory unless `SQLITE_TEMP_STORE` is explicitly set

### Fixed

- Fixed issue [#263](../../issues/263) - The not existing function `explicit_bzero()` was referenced for Android API 28+. Use function `memset_explicit()` for Android API 34+.
- Fixed issue [#265](../../pull/265) - Fix WASM entropy source when HEAPU8 is not exported (contributed by @mtrossbach)
- Fixed issue [#272](../../pull/272) - Do not drop read errors of the real file (contributed by @mtrossbach)
- Fixed issue [#280](../../issues/280) - Improved check for compatibility with SQLite's backup feature
- Fixed issue [#282](../../issues/282) - Improved handling of legacy cipher modes
- Fixed issue [#283](../../issues/283) - Salt in raw key now takes precedence over salt in the database header.


## [2.5.1] - 2026-08-27

### Changed

- Fixed issue [#252](../../issues/252) - precompiled WASM fails due to compact import encoding

## [2.5.0] - 2026-08-02

### Changed

- Adjusted visibility of internal functions and global data  
  Many functions and global data of the AEGIS and Ascon crypto algorithms were visible to the linker possibly causing name clashes. They have been made consequently `static`.

### Added

- Added 2 compile time symbols, `SQLITE3MC_USE_DISPATCH_TABLE` and `SQLITE3MC_API_TABLE_PREFIX`
  - Symbol `SQLITE3MC_USE_DISPATCH_TABLE` allows to effectively hide all SQLite API functions' symbols from the linker by establishing dispatch tables for calling the SQLite API functions. This avoids linker and runtime conflicts, if an application can't avoid to load multiple SQLite instances. In general, applications should avoid to load multiple instances of SQLite, because that can easily lead to database file corruption, if multiple SQLite instances access the same database file(s). However, if each SQLite instance only accesses a set of database files disjunct to each other, it is usually safe to have multiple SQLite instances in the same process.
  - Symbol `SQLITE3MC_API_TABLE_PREFIX` allows to adjust the external names of the dispatch tables, so that even 2 instances of _SQLite3MC_ could operate in parallel, as long as they don't access the same database file(s). If the symbol is not defined, the default prefix `sqlite3mc` will be used.

## [2.4.0] - 2026-07-25

### Changed

- Based on SQLite version 3.53.4
- Regenerated build files (with some additional options enabled)
- Modified rekey operation to support rekeying in WAL mode  
  Up to now the rekey operation generated a new key salt, but in WAL mode that would have led to corrupted databases, and was therefore not supported. Rekeying in WAL mode is now supported at the price of keeping the previous key salt. However, this is usually only a minor security degradation.

### Added

- Added extension for value-level encryption (VLE)  
  SQL functions `sqlite3mc_vle_key`, `sqlite3mc_vle_encrypt`, and `sqlite3mc_vle_decrypt`were implemented to allow to set up an encryption key for encrypting resp decrypting individual column values.

## [2.3.6] - 2026-07-10

### Changed

- Based on SQLite version 3.53.3

## [2.3.5] - 2026-06-05

### Changed

- Based on SQLite version 3.53.2

## [2.3.4] - 2026-05-06

### Changed

- Based on SQLite version 3.53.1

### Fixed

- Fixed issue [#232](../../issues/232) - Zero out one-time-keys (for cipher schemes `chacha20`, `aegis`, and `ascon128`) after encrypt/decrypt operation
- Resolved issue [#233](../../issues/233) - Add support for specifying plaintext header size in non-legacy mode of the SQLCipher cipher scheme. This option was supported only for legacy mode version 4 (legacy=4), but there is no reason to not support it for non-legacy mode.

## [2.3.3] - 2026-04-10

### Changed

- Based on SQLite version 3.53.0

### Fixed

- Fixed issue [#230](../../issues/230) - Cipher data structures are not nullified securely on freeing

## [2.3.2] - 2026-03-19

### Fixed

- Fixed issue [#227](../../issues/227) - Compile AEGIS with clang version 22 and above
- Fixed issue [#228](../../issues/228) - Function `sqlite3mc_cipher_name` not thread-safe
- Fixed issue [#229](../../issues/229) - Symbol conflicts when static linking to both `sqlite3mc` and `libsodium`

## [2.3.1] - 2026-03-13

### Changed

- Based on SQLite version 3.51.3

## [2.3.0] - 2026-03-08

### Changed

- Based on SQLite version 3.52.0
- Unified architecture names in build files (use _x64_ instead of _Win64_) (to avoid VS2026 conflicts)

### Added

- Added build support for VS2026

### Fixed

- Add support for issue [#222](../../issues/222) - Make AEGIS code compilable for ARM64EC
- Fixed issue [#226](../../issues/226) - Handle raw key and salt material correctly when using the plaintext header option

## [2.2.7] - 2026-01-10

### Changed

- Based on SQLite version 3.51.2

## [2.2.6] - 2025-11-30

### Changed

- Based on SQLite version 3.51.1

## [2.2.5] - 2025-11-06

### Changed

- Based on SQLite version 3.51.0
- Enabled extension PERCENTILE
- Updated build files

### Fixed

- Fixed issue [#215](../../issues/215) - Internal compiler error for VC++ 2017
- Fixed issue [#218](../../issues/218) - Raw keys in SQLCipher notation are not handled correctly
- Fixed issue [#221](../../issues/221) - Allow initializing library without default VFS

## [2.2.4] - 2025-08-01

### Changed

- Based on SQLite version 3.50.4

## [2.2.3] - 2025-07-18

### Changed

- Based on SQLite version 3.50.3

## [2.2.2] - 2025-07-13

### Fixed

- Fixed issue [wxSQLite3 #126](https://github.com/utelle/wxsqlite3/issues/126)) - crash with "illegal instruction" on x86_64 Linux machines without AVX support

## [2.2.1] - 2025-07-09

### Added

- Added plaintext header option to some ciphers (issue [#209](../../issues/209))  
  This option, added to ciphers _chacha20_, _ascon128_, and _aegis_, keeps the database header partially unencrypted and works in the same way as for the cipher scheme _sqlcipher_.

### Changed

- Simplified and unified raw key and salt specification  
  - raw keys (and optionally salt) can be given in both formats, _SQLCipher_ or _sqleet_, for all cipher schemes supporting raw key specification (_chacha20_, _sqlcipher_, _ascon128_, _aegis_)
  - the cipher salt can now also be specified via "pragma cipher_salt" - pragma takes precedence over URI parameter
  - the "cipher" URI parameter is no longer mandatory for the **default** cipher scheme

## [2.2.0] - 2025-07-01

### Changed

- Based on SQLite version 3.50.2
- Removed dependency on security framework for Apple platforms
- Regenerated build files using premake5 5.0.0-beta7
- Added some patches for the SQLite shell source to handle extension inclusion
- Added source code amalgamation release package including "configure" based on _autosetup_

### Fixed

- Adjusted preprocessor instructions to select correct code branch for Apple platforms (issue [#207](../../issues/207))

## [2.1.3] - 2025-06-07

### Changed

- Based on SQLite version 3.50.1

## [2.1.2] - 2025-05-30

### Changed

- Based on SQLite version 3.50.0

## [2.1.1] - 2025-05-08

### Changed

- Based on SQLite version 3.49.2

## [2.1.0] - 2025-03-01

### Changed

- Remove use of `SQLITE_EXTRA_INIT` and `SQLITE_EXTRA_SHUTDOWN`. Application can now use these precompiler symbols for their own purposes.
- Split function `sqlite3mc_initialize()` into 2 parts:
  1) initialization of cipher schemes,
  2) loading builtin extensions automatically on opening a database
- Disable cipher scheme AEGIS for MSVC 2015 and below - workaround for issue [#195](../../issues/195))

### Fixed

- Fixed issue [#194](../../issues/194)) - race condition when registering VFS

## [2.0.4] - 2025-02-18

### Changed

- Based on SQLite version 3.49.1

## [2.0.3] - 2025-02-07

### Changed

- Based on SQLite version 3.49.0

### Fixed

- Fixed issue [#190](../../issues/190)) - build with clang compiler fails

## [2.0.2] - 2025-01-15

### Changed

- Based on SQLite version 3.48.0

## [2.0.1] - 2025-01-06

### Fixed

- Fixed issue [#186](../../issues/186)) - crashes due to _illegal instruction_ exception on some Linux systems
- Fixed issue [#185](../../issues/185)) - missing header file and include path in CMake build file

## [2.0.0] - 2024-12-31

### Added

- Added new cipher scheme AEGIS

### Changed

- Removed User Authentication extension
- Cleaned up some extensions to use SQLITE_API

### Fixed

- Fixed undefined behavior related to function pointer cast

## [1.9.2] - 2024-12-08

### Changed

- Based on SQLite version 3.47.2

### Fixed

- Fixed issue with page size change request for encrypted databases

## [1.9.1] - 2024-11-26

### Changed

- Based on SQLite version 3.47.1
- Remove need to specify AES hw compile time options

## [1.9.0] - 2024-10-22

### Changed

- Based on SQLite version 3.47.0
- Changed signature of cipher scheme method `GenerateKey` (affects only developers of dynamic cipher schemes)

### Fixed

- Using differing KDF and HMAC algorithms resulted in databases incompatible with the original SQLCipher library. Setting the parameter `hmac_algorithm_compat` to 0 restores the (incompatible) behaviour.

## [1.8.7] - 2024-08-14

### Changed

- Based on SQLite version 3.46.1

## [1.8.6] - 2024-06-14

### Changed

- Removed extern keyword in function declarations
- Cleaned up white space
- Added SQLITE_PRIVATE for several internal functions
- The cipher configuration parameter `legacy_page_size` now accepts only valid page sizes
- The cipher configuration parameter `plaintext_header_size` now accepts only values that are multiples of 16

### Fixed

- Fixed issue [#156](../../issues/156)) - corrupted database if MMAP_SIZE > 0 was used
- Fixed issue [#158](../../issues/158)) - add check to verify compatibility of source and target database in backup operation
- Fixed issue [#160](../../issues/160)) - fix accessing memory out of array bounds
- Fixed issue [#162](../../issues/162)) - fix loading/storing misaligned data
- Fixed issue [#164](../../issues/164)) - fix return of error messages from rekey
- Fixed issue [#165](../../issues/165)) - fix rekey function by enforcing page size and number of reserved bytes per page
- Fixed issue [#166](../../issues/166)) - missing attribute SQLITE_PRIVATE for several internal functions
- Fixed issue [#167](../../issues/167)) - improve VFS error reporting
- Fixed issue [#168](../../issues/168)) - add check for encryption support

## [1.8.5] - 2024-05-24

### Changed

- Based on SQLite version 3.46.0

## [1.8.4] - 2024-03-14

### Changed

- Based on SQLite version 3.45.2
- Disable user authentication extension by default

## [1.8.3] - 2024-01-31

### Changed

- Based on SQLite version 3.45.1

## [1.8.2] - 2024-01-16

### Changed

- Based on SQLite version 3.45.0

## [1.8.1] - 2023-12-02

### Changed

- Based on SQLite version 3.44.2
- Applied several modifications to improve support for SQLite3 WASM

### Fixed

- Fixed issue [#133](../../issues/133)) - missing API symbols

## [1.8.0] - 2023-11-23

### Added

- Added new cipher scheme Ascon-128

### Changed

- Based on SQLite version 3.44.1
- Updated CMake support

### Fixed

- Fixed issue [#126](../../issues/126)) - use of quadmath in VSV extension. Use of 128-bit floats for conversion purposes in the VSV extension could cause compilation problems due to the dependency on the GCC-specific quadmath library. This library will now only be used, if the preprocessor symbol `SQLITE_USE_QUADMATH` is defined. This symbol will not be defined by default.

## [1.7.4] - 2023-11-09

### Changed

- Based on SQLite version 3.44.0
- Prevent crashes due to uninitialized cipher tables

## [1.7.3] - 2023-11-05

### Changed

- Based on SQLite version 3.44.0

## [1.7.2] - 2023-10-11

### Changed

- Based on SQLite version 3.43.2

## [1.7.1] - 2023-10-09

### Added

- Added compile time option to omit AES hardware support

### Fixed

- Fixed autoconf/automake build files to be usable with msys/mingw

## [1.7.0] - 2023-10-03

### Added

- Added `PRAGMA memory_security` to allow to clear memory before it is freed. This feature can have a considerable impact on performance and is therefore disabled by default.

### Fixed

- Fixed issue [#118](../../issues/118)) - tvOS/watchOS compilation errors. On Apple platforms the function `SecRandomCopyBytes()` will now be used instead of `getentropy()`.
- Fixed issue [#119](../../issues/119)) - `PRAGMA mmap_size` conflicts with encrypted databases, a check has been added to allow this pragma for unencrypted databases.

## [1.6.5] - 2023-09-14

### Changed

- Based on SQLite version 3.43.1

## [1.6.4] - 2023-08-25

### Changed

- Based on SQLite version 3.43.0

## [1.6.3] - 2023-05-18

### Changed

- Based on SQLite version 3.42.0
- Enabled session extension

### Fixed

- Fixed incorrect patch of SQLite shell source

## [1.6.2] - 2023-03-23

### Changed

- Based on SQLite version 3.41.2

## [1.6.1] - 2023-03-14

### Changed

- Based on SQLite version 3.41.1
- Symbol `MAX_PATHNAME` (used on Unix-like platforms) has a fixed value of **512** in the original SQLite source code. This can now be configured at compile time to use a higher value (like **4096** - which is supported by most Linux variants) (see issue [#104](../../issues/104)). Use symbol `SQLITE3MC_MAX_PATHNAME` to define a higher value.

## [1.6.0] - 2023-02-23

### Changed

- Based on SQLite version 3.41.0
- Added CMake build support (thanks to [@lwttai](https://github.com/lwttai) and [@jammerxd](https://github.com/jammerxd)

### Added

- Added automatic VFS shim instantiation (see issue [#104](../../issues/104))
  To enable encryption support for a non-default VFS it is now enough to specify the name of the requested real VFS with the prefix **multipleciphers-**, either via the URI parameter `vfs` or via the 4th parameter of the SQLite API function `sqlite3_open_v2()`.

## [1.5.5] - 2022-12-29

### Changed

- Based on SQLite version 3.40.1

## [1.5.4] - 2022-11-19

### Changed

- Based on SQLite version 3.40.0

### Fixed

- Issue [#91](../../issues/91): Android NDK build error
- Issue [#92](../../issues/92): iOS build error

## [1.5.3] - 2022-09-30

### Changed

- Based on SQLite version 3.39.4

## [1.5.2] - 2022-09-08

### Changed

- Based on SQLite version 3.39.3

### Fixed

- Fixed retrieval of configuration parameter table (issue [#90](../../issues/90))

## [1.5.1] - 2022-09-08

:warning:️ **Important** :warning:️

This version and version **1.5.0** have a bug in the code for retrieval of the cipher configuration parameter table, leading to a crash on activating encryption for a database connection (see issue [#90](../../issues/90)). **Only builds that _omit_ some of the builtin cipher schemes are affected.**

### Fixed

  - Fixed a bug in shutdown code

## [1.5.0] - 2022-09-06

:warning:️ **Important** :warning:️

This version contains a bug in the shutdown code that leads to a crash on invoking `sqlite3_shutdown`.

### Changed

- Based on SQLite version 3.39.3
- Eliminated a few compile time warnings
- Improved error messages from `sqlite3_rekey`

### Added

- Added option to register cipher schemes dynamically
- Added WebAssembly target support (issues #88, #89)

## [1.4.8] - 2022-07-26

### Changed

- Based on SQLite version 3.39.2

### Fixed

- Issue [#85](../../issues/85): `PRAGMA rekey` could cause a crash

## [1.4.7] - 2022-07-21

### Changed

- Based on SQLite version 3.39.2

## [1.4.6] - 2022-07-14

### Changed

- Based on SQLite version 3.39.1

## [1.4.5] - 2022-07-02

### Changed

- Based on SQLite version 3.39.0
- Enabled preupdate hooks in build files

## [1.4.4] - 2022-05-16

### Changed

- Based on SQLite version 3.38.5

### Added

- Added optional extensions COMPRESS, SQLAR, and ZIPFILE
- Added optional TCL support (source code only)

## [1.4.3] - 2022-05-07

### Changed

- Based on SQLite version 3.38.5

## [1.4.2] - 2022-04-27

### Changed

- Based on SQLite version 3.38.3

## [1.4.1] - 2022-04-27

### Fixed

- Issue [#74](../../issues/74) (only debug builds are affected)

## [1.4.0] - 2022-04-27

### Changed

- Based on SQLite version 3.38.2

### Fixed

- Removed global VFS structure to resolve issue [#73](../../issues/73)

## [1.3.10] - 2022-03-28

### Changed

- Based on SQLite version 3.38.2

### Added

- Added pragma hexkey/hexrekey (resolving issue [#70](../../issues/70))

## [1.3.9] - 2022-03-15

### Changed

- Based on SQLite version 3.38.1

## [1.3.8] - 2022-02-24

### Changed

- Based on SQLite version 3.38.0
- Updated build files (JSON extension is now integral part of SQLite)

### Fixed

- Eliminated compile time warning (issue #66)

## [1.3.7] - 2022-01-08

### Changed

- Based on SQLite version 3.37.2

## [1.3.6] - 2022-01-01

### Changed

- Based on SQLite version 3.37.1

## [1.3.5] - 2021-11-29

### Changed

- Based on SQLite version 3.37.0
- Added build support for Visual C++ 2022
- Applied minor adjustments to ChaCha20 implementation (taken from upstream resilar/sqleet)
- The SQLite3 Multiple Ciphers version information is now exposed in the amalgamation header
- The compile-time configuration options have been moved to a separate header file

### Fixed

- Issue [#55](../../issues/55): Set pager error state on reporting decrypt error condition to avoid assertion when SQLITE_DEBUG is defined
- Issue [#54](../../issues/54): Check definition of symbol `__QNX__` to support compilation for QNX
- Issues [#50](../../issues/50) and [#51](../../issues/51): Numeric cipher ids are now handled correctly, if some of the cipher schemes are excluded from compilation

## [1.3.4] - 2021-07-24

### Changed

- Allow empty passphrase for `PRAGMA key`
- Allow to fully disable including of user authentication by defining `SQLITE_USER_AUTHENTICATION=0`

## [1.3.3] - 2021-06-19

### Changed

- Based on SQLite version 3.36.0

## [1.3.2] - 2021-05-14

:warning:️ **Important Information when operating SQLite in WAL journal mode** :warning:️

To allow concurrent use of SQLite databases in WAL journal mode with legacy encryption implementations like [System.Data.SQLite](https://system.data.sqlite.org) or [SQLCipher](https://www.zetetic.net/sqlcipher/) a new WAL journal encryption implementation was introduced in _SQLite Multiple Ciphers version **1.3.0**_. 

Unfortunately, WAL journals left behind by versions <= 1.2.5 are not compatible with this new implementation. To be able to access WAL journals created by prior versions, the configuration parameter `mc_legacy_wal` was introduced. If the parameter is set to 1, then the prior WAL journal encryption mode is used. The default of this parameter can be set at compile time by setting the symbol `SQLITE3MC_LEGACY_WAL` accordingly, but the actual value can also be set at runtime using the pragma or the URI parameter `mc_legacy_wal`.

In principle, operating generally in WAL legacy mode is possible, but it is strongly recommended to use the WAL legacy mode only to recover WAL journals left behind by prior versions without data loss.

### Added

- Added configuration parameter `mc_legacy_wal` (issue #40)

### Fixed

- Issue [#39](../../issues/39): Corrupted WAL journal due to referencing the wrong codec pointer

## [1.3.1] - 2021-04-28

:stop_sign: **Attention** :stop_sign:

As described in issue [#39](../../issues/39) using SQLite in _WAL journal mode_ is broken in this version.

### Changed

- Prevent rekey in WAL journal mode, because performing a rekeying operation (`PRAGMA rekey`) in WAL journal mode could cause database corruption.

### Fixed

- Fix issue in user authentication extension that prevented VACUUMing or rekeying

## [1.3.0] - 2021-04-23

:stop_sign: **Attention** :stop_sign:

As described in issue [#39](../../issues/39) using SQLite in _WAL journal mode_ is broken in this version.

### Changed

- Based on SQLite version 3.35.5
- Adjusted build files for MinGW
  The compile option was changed from **-march=native** to **-msse4.2 -maes**. Additionally, the MinGW variant _TDM-GCC_ is now supported by replacing the use of `RtlGenRandom` (aka `SystemFunction036`) with the use of the standard function `rand_s` (which internally calls `RtlGenRandom`). The direct call to `RtlGenRandom` can be activated by defining the compile time symbol `SQLITE3MC_USE_RAND_S=0`.

### Fixed

- Issue [#37](../../issues/37): Allow concurrent access from legacy applications by establishing WAL journal mode compatibility
  This change allows concurrent use of applications still using SQLite versions (< 3.32.0) based on the `SQLITE_HAS_CODEC` encryption API and applications using the new _SQLite3 Multiple Ciphers_ implementation in WAL journal mode.
- Issue [#36](../../issues/36): Clear pager cache after setting a new passphrase to force a reread of the database header

## [1.2.5] - 2021-04-20

### Changed

- Based on SQLite version 3.35.5

## [1.2.4] - 2021-04-02

### Changed

- Based on SQLite version 3.35.4

## [1.2.3] - 2021-03-27

### Changed

- Based on SQLite version 3.35.3

## [1.2.2] - 2021-03-22

### Changed

- Based on SQLite version 3.35.2

## [1.2.1] - 2021-03-15

### Changed

- Based on SQLite version 3.35.1

## [1.2.0] - 2021-03-13

### Changed

- Based on SQLite version 3.35.0
- Cleaned up precompiler instructions to exclude cipher schemes from build

### Added

- Enabled new SQLite Math Extension (Note: _log_ function now computes _log10_, not _ln_.)

### Fixed

- Fixed a bug in cipher selection via URI, if cipher schemes were excluded from build (issue [#26](../../issues/26))

## [1.1.4] - 2021-01-23

### Changed

- Based on SQLite version 3.34.1

## [1.1.3] - 2020-12-29

### Changed

- Added code for AES hardware support on ARM platforms
- Added GitHub Actions for CI

## [1.1.2] - 2020-12-10

### Changed

- Added SQLite3 Multple Ciphers version info to shell application

### Fixed

- Fixed a bug on cipher configuration via PRAGMA commands or URI parameters (issue #20)

## [1.1.1] - 2020-12-07

### Fixed

- Fixed a bug on removing encryption from an encrypted database (issue #19)

## [1.1.0] - 2020-12-06

### Changed

- Based on SQLite version 3.34.0
- Added code for AES hardware support on x86 platforms

### Fixed
- Fixed issues with sqlite3_key / sqlite3_rekey

## [1.0.1] - 2020-10-03

### Added

- Added VSV extension (_V_ariably _S_eparated _V_alues)

## [1.0.0] - 2020-08-15

First release of the new implementation of the SQLite3 encryption extension with support for multiple ciphers. The release is based on SQLite version 3.33.0.

The following ciphers are supported:

- AES 128 Bit CBC - No HMAC ([wxSQLite3](https://github.com/utelle/wxsqlite3))
- AES 256 Bit CBC - No HMAC ([wxSQLite3](https://github.com/utelle/wxsqlite3))
- ChaCha20 - Poly1305 HMAC ([sqleet](https://github.com/resilar/sqleet), _default_)
- AES 256 Bit CBC - SHA1/SHA256/SHA512 HMAC ([SQLCipher](https://www.zetetic.net/sqlcipher/), database versions 1, 2, 3, and 4)
- RC4 - No HMAC ([System.Data.SQLite](http://system.data.sqlite.org))

[Unreleased]: ../../compare/v2.7.1...HEAD
[2.7.1]: ../../compare/v2.7.0...v2.7.1
[2.7.0]: ../../compare/v2.6.1...v2.7.0
[2.6.1]: ../../compare/v2.6.0...v2.6.1
[2.6.0]: ../../compare/v2.5.1...v2.6.0
[2.5.1]: ../../compare/v2.5.0...v2.5.1
[2.5.0]: ../../compare/v2.4.0...v2.5.0
[2.4.0]: ../../compare/v2.3.6...v2.4.0
[2.3.6]: ../../compare/v2.3.5...v2.3.6
[2.3.5]: ../../compare/v2.3.4...v2.3.5
[2.3.4]: ../../compare/v2.3.3...v2.3.4
[2.3.3]: ../../compare/v2.3.2...v2.3.3
[2.3.2]: ../../compare/v2.3.1...v2.3.2
[2.3.1]: ../../compare/v2.3.0...v2.3.1
[2.3.0]: ../../compare/v2.2.7...v2.3.0
[2.2.7]: ../../compare/v2.2.6...v2.2.7
[2.2.6]: ../../compare/v2.2.5...v2.2.6
[2.2.5]: ../../compare/v2.2.4...v2.2.5
[2.2.4]: ../../compare/v2.2.3...v2.2.4
[2.2.3]: ../../compare/v2.2.2...v2.2.3
[2.2.2]: ../../compare/v2.2.1...v2.2.2
[2.2.1]: ../../compare/v2.2.0...v2.2.1
[2.2.0]: ../../compare/v2.1.3...v2.2.0
[2.1.3]: ../../compare/v2.1.2...v2.1.3
[2.1.2]: ../../compare/v2.1.1...v2.1.2
[2.1.1]: ../../compare/v2.1.0...v2.1.1
[2.1.0]: ../../compare/v2.0.4...v2.1.0
[2.0.4]: ../../compare/v2.0.3...v2.0.4
[2.0.3]: ../../compare/v2.0.2...v2.0.3
[2.0.2]: ../../compare/v2.0.1...v2.0.2
[2.0.1]: ../../compare/v2.0.0...v2.0.1
[2.0.0]: ../../compare/v1.9.2...v2.0.0
[1.9.2]: ../../compare/v1.9.1...v1.9.2
[1.9.1]: ../../compare/v1.9.0...v1.9.1
[1.9.0]: ../../compare/v1.8.7...v1.9.0
[1.8.7]: ../../compare/v1.8.6...v1.8.7
[1.8.6]: ../../compare/v1.8.5...v1.8.6
[1.8.5]: ../../compare/v1.8.4...v1.8.5
[1.8.4]: ../../compare/v1.8.3...v1.8.4
[1.8.3]: ../../compare/v1.8.2...v1.8.3
[1.8.2]: ../../compare/v1.8.1...v1.8.2
[1.8.1]: ../../compare/v1.8.0...v1.8.1
[1.8.0]: ../../compare/v1.7.4...v1.8.0
[1.7.4]: ../../compare/v1.7.3...v1.7.4
[1.7.3]: ../../compare/v1.7.2...v1.7.3
[1.7.2]: ../../compare/v1.7.1...v1.7.2
[1.7.1]: ../../compare/v1.7.0...v1.7.1
[1.7.0]: ../../compare/v1.6.5...v1.7.0
[1.6.5]: ../../compare/v1.6.4...v1.6.5
[1.6.4]: ../../compare/v1.6.3...v1.6.4
[1.6.3]: ../../compare/v1.6.2...v1.6.3
[1.6.2]: ../../compare/v1.6.1...v1.6.2
[1.6.1]: ../../compare/v1.6.0...v1.6.1
[1.6.0]: ../../compare/v1.5.5...v1.6.0
[1.5.5]: ../../compare/v1.5.4...v1.5.5
[1.5.4]: ../../compare/v1.5.3...v1.5.4
[1.5.3]: ../../compare/v1.5.2...v1.5.3
[1.5.2]: ../../compare/v1.5.1...v1.5.2
[1.5.1]: ../../compare/v1.5.0...v1.5.1
[1.5.0]: ../../compare/v1.4.8...v1.5.0
[1.4.8]: ../../compare/v1.4.7...v1.4.8
[1.4.7]: ../../compare/v1.4.6...v1.4.7
[1.4.6]: ../../compare/v1.4.5...v1.4.6
[1.4.5]: ../../compare/v1.4.4...v1.4.5
[1.4.4]: ../../compare/v1.4.3...v1.4.4
[1.4.3]: ../../compare/v1.4.2...v1.4.3
[1.4.2]: ../../compare/v1.4.1...v1.4.2
[1.4.1]: ../../compare/v1.4.0...v1.4.1
[1.4.0]: ../../compare/v1.3.1...v1.4.0
[1.3.10]: ../../compare/v1.3.9...v1.3.10
[1.3.9]: ../../compare/v1.3.8...v1.3.9
[1.3.8]: ../../compare/v1.3.7...v1.3.8
[1.3.7]: ../../compare/v1.3.6...v1.3.7
[1.3.6]: ../../compare/v1.3.5...v1.3.6
[1.3.5]: ../../compare/v1.3.4...v1.3.5
[1.3.4]: ../../compare/v1.3.3...v1.3.4
[1.3.3]: ../../compare/v1.3.2...v1.3.3
[1.3.2]: ../../compare/v1.3.1...v1.3.2
[1.3.1]: ../../compare/v1.3.0...v1.3.1
[1.3.0]: ../../compare/v1.2.5...v1.3.0
[1.2.5]: ../../compare/v1.2.4...v1.2.5
[1.2.4]: ../../compare/v1.2.3...v1.2.4
[1.2.3]: ../../compare/v1.2.2...v1.2.3
[1.2.2]: ../../compare/v1.2.1...v1.2.2
[1.2.1]: ../../compare/v1.2.0...v1.2.1
[1.2.0]: ../../compare/v1.1.4...v1.2.0
[1.1.4]: ../../compare/v1.1.3...v1.1.4
[1.1.3]: ../../compare/v1.1.2...v1.1.3
[1.1.2]: ../../compare/v1.1.1...v1.1.2
[1.1.1]: ../../compare/v1.1.0...v1.1.1
[1.1.0]: ../../compare/v1.0.1...v1.1.0
[1.0.1]: ../../compare/v1.0.0...v1.0.1
[1.0.0]: ../../compare/v1.0.1...v1.0.0
