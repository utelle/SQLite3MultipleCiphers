---
layout: default
title: Cipher parameters
parent: Supported Ciphers
nav_order: 9
---
## <a name="cipher_parameters"/>Cipher parameters

Every cipher scheme has its own set of configuration parameters. This page lists all parameters of all built-in cipher schemes in a single place. The details of each parameter, and the effects of the values, are described on the pages of the individual cipher schemes.

Parameters are configured per cipher scheme. A parameter that does not belong to a cipher scheme (marked with `–` in the table) cannot be set for this cipher scheme. How the parameters can be set (C API, SQL functions, `PRAGMA` statements, or URI parameters) is described in the chapter [Cipher configuration]({{ site.baseurl }}{% link docs/configuration/config_overview.md %}).

### Parameters by cipher scheme

The table shows the **default values**. If a cell contains `–`, the parameter does not exist for the cipher scheme.

| Parameter | `aes128cbc` | `aes256cbc` | `chacha20` | `sqlcipher` | `rc4` | `ascon128` | `aegis` | `aes256gcm` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `legacy` | 0 | 0 | 0 | 0 | 1 (fixed) | – | – | – |
| `legacy_page_size` | 0 | 0 | 4096 | 4096 | 0 | – | – | – |
| `kdf_iter` | – | 4001 | 64007 | 256000 | – | 64007 | – | 256000 |
| `fast_kdf_iter` | – | – | – | 2 | – | – | – | – |
| `hmac_use` | – | – | – | 1 | – | – | – | – |
| `hmac_pgno` | – | – | – | 1 | – | – | – | – |
| `hmac_salt_mask` | – | – | – | 0x3a | – | – | – | – |
| `kdf_algorithm` | – | – | – | 2 | – | – | – | – |
| `hmac_algorithm` | – | – | – | 2 | – | – | – | – |
| `hmac_algorithm_compat` | – | – | – | 1 | – | – | – | – |
| `kdf` | – | – | – | – | – | – | – | 1 |
| `tcost` | – | – | – | – | – | – | 2 | 2 |
| `mcost` | – | – | – | – | – | – | 19456 | 19456 |
| `pcost` | – | – | – | – | – | – | 1 | 1 |
| `algorithm` | – | – | – | – | – | – | 4 | 1 |
| `revision` | – | – | – | – | – | 0 | 0 | – |
| `plaintext_header_size` | – | – | 0 | 0 | – | 0 | 0 | 0 |

**Notes**
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The default of the parameter `legacy` is 0 for all cipher schemes except `rc4`, unless the build was configured for compatibility with the _legacy_ mode of the original implementation, by defining one of the preprocessor symbols `WXSQLITE3_USE_OLD_ENCRYPTION_SCHEME` (`aes128cbc`, `aes256cbc`), `SQLITE3MC_USE_SQLEET_LEGACY` (`chacha20`), or `SQLITE3MC_USE_SQLCIPHER_LEGACY` (`sqlcipher`); see [Default settings]({{ site.baseurl }}{% link docs/installation/install_overview.md %}#default-settings).
- The parameter `legacy_page_size` is only used in _legacy_ mode. See [Legacy cipher modes]({{ site.baseurl }}{% link docs/ciphers/cipher_legacy_mode.md %}).
- The default of `legacy_page_size` is 4096 for `chacha20` and `sqlcipher` (default: version 4) and 0 for the other cipher schemes. 0 stands for the default page size of SQLite.
- In _legacy_ mode the cipher scheme `chacha20` uses 12345 as the default value for `kdf_iter`, which corresponds to the _sqleet_ implementation.
- The default value of `legacy_page_size` of `sqlcipher` and the defaults of the SQLCipher-specific parameters change with the selected SQLCipher version; see the table of _legacy_ versions on the [SQLCipher page]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %}).
- The parameters `tcost`, `mcost`, and `pcost` of `aes256gcm` are only used, if `kdf` is set to `argon2id` (1); the parameter `kdf_iter` is only used, if `kdf` is set to `pbkdf2-hmac-sha512` (2).
- If the parameter `plaintext_header_size` is > 0, then in non-legacy mode values between 1 and 23 are interpreted as 24. In legacy mode of `chacha20` any value in the range is used as given. For `sqlcipher` the value must be a multiple of 16. See [Plaintext header]({{ site.baseurl }}{% link docs/ciphers/cipher_plaintext_header.md %}).

### Value ranges and symbolic names

| Parameter | Min | Max | Symbolic names | Description |
| :--- | :---: | :---: | :--- | :--- |
| `legacy` | 0 | 1; `sqlcipher`: 4 (5) | | Legacy mode flag; for `sqlcipher` the SQLCipher version (version 5 only in builds with `SQLITE3MC_ENABLE_SQLCIPHER5=1`, preliminary) |
| `legacy_page_size` | 0 | 65536 | | 0 or a power of 2 in the range from 512 to 65536 |
| `kdf_iter` | 1 | 2147483647 | | Number of iterations of PBKDF2 |
| `fast_kdf_iter` | 1 | 2147483647 | | Number of iterations of PBKDF2 for the HMAC key |
| `hmac_use` | 0 | 1 | `off`, `no`, `false` = 0<br/>`on`, `yes`, `true` = 1 | Flag whether a HMAC is used |
| `hmac_pgno` | 0 | 2 | | 0 = native, 1 = little endian, 2 = big endian |
| `hmac_salt_mask` | 0 | 255 | | Mask byte for the HMAC salt |
| `kdf_algorithm` | 0 | 2 | `sha1` = 0, `sha256` = 1, `sha512` = 2 | Hash algorithm of the key derivation function |
| `hmac_algorithm` | 0 | 2 | `sha1` = 0, `sha256` = 1, `sha512` = 2 | Hash algorithm of the HMAC |
| `hmac_algorithm_compat` | 0 | 1 | `off`, `no`, `false` = 0<br/>`on`, `yes`, `true` = 1 | Derive the HMAC key like the original SQLCipher |
| `kdf` | 1 | 2 | `argon2id` = 1, `pbkdf2-hmac-sha512` = 2 | Key derivation function |
| `tcost` | 1 | 2147483647 | | Argon2id: number of iterations |
| `mcost` | 8 | 2147483647 | | Argon2id: memory in kB (additionally `mcost >= 8 * pcost`) |
| `pcost` | 1 | 16777215 | | Argon2id: degree of parallelism |
| `algorithm` | 1 | 6 (`aegis`), 2 (`aes256gcm`) | `aegis`: `aegis-128l` = 1, `aegis-128x2` = 2, `aegis-128x4` = 3, `aegis-256` = 4, `aegis-256x2` = 5, `aegis-256x4` = 6<br/>`aes256gcm`: `aes-256-gcm-siv` = 1, `xaes-256-gcm` = 2 | AEAD algorithm |
| `revision` | 0 | 1 | | Format revision of `ascon128` and `aegis`: 1 = the unencrypted header bytes of page 1 are authenticated (see [AEGIS]({{ site.baseurl }}{% link docs/ciphers/cipher_aegis.md %}#authentication-of-the-unencrypted-header-bytes-parameter-revision)). Not stored in the database file. |
| `plaintext_header_size` | 0 | 100 | | Number of unencrypted bytes at the beginning of the database file |

Where a parameter has symbolic names, the value can be given as a number or as a name in `PRAGMA` statements, in URI parameters, and in the cipher specification list of `PRAGMA cipher`. The C functions `sqlite3mc_config()` and `sqlite3mc_config_cipher()` only accept numerical values; the SQL function `sqlite3mc_config()` accepts numbers and names.
