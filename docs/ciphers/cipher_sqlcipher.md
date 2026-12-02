---
layout: default
title: "SQLCipher: AES 256 Bit"
parent: Supported Ciphers
nav_order: 4
---
## <a name="cipher_sqlcipher"/> SQLCipher:  AES 256 Bit

SQLCipher was developed by [Zetetic LLC](https://www.zetetic.net/sqlcipher) and initially released in 2008. It is a 256 bit AES encryption in CBC mode.

The encryption key is derived from the passphrase using a random salt (stored in the first 16 bytes of the database file) and the standardized PBKDF2 algorithm with an **_SHA1_**, **_SHA256_**, or **_SHA512_** hash function.

A random 16 bytes initial vector (nonce) for the encryption of each database page is used for the AES algorithm. Additionally, an authentication tag per database page is calculated:

- SQLCipher version 1 used **no** tag (0 bytes).
- SQLCipher version 2 to 3 used a **_SHA1_** tag (20 bytes).
- SQLCipher version 4 uses a **_SHA512_** tag (64 bytes), allowing to optionally choose a **_SHA256_** tag (32 bytes) instead.
- SQLCipher version 5 (**optional and preliminary**, see note below) uses no HMAC, but the _authenticated encryption_ algorithm [XAES-256-GCM](https://c2sp.org/XAES-256-GCM) with a 24 bytes nonce and a 16 bytes authentication tag per page.

Therefore this cipher requires 16, 48 or 80 reserved bytes per database page (since the number of reserved bytes is rounded to the next multiple of the AES block size of 16 bytes). SQLCipher version 5 requires 48 reserved bytes per database page.

The following table lists all parameters related to this cipher that can be set before activating database encryption.

| Parameter               | Default | Min   | Max   | Description |
| :---                    | :---:   | :---: | :---: | :--- |
| `kdf_iter`              | 256000  | 1     |       | Number of iterations for key derivation |
| `fast_kdf_iter`         | 2       | 1     |       | Number of iterations for HMAC key derivation |
| `hmac_use`              | 1       | 0     | 1     | Flag whether a HMAC should be used |
| `hmac_pgno`             | 1       | 0     | 2     | Storage type for page number in HMAC:<br/>0 = native, 1 = little endian, 2 = big endian|
| `hmac_salt_mask`        | 0x3a    | 0     | 255   | Mask byte for HMAC salt |
| `legacy`                | 0       | 0     | 4 (5) | SQLCipher version to be used in legacy mode (maximum 4; 5 only if built with `SQLITE3MC_ENABLE_SQLCIPHER5=1`) |
| `legacy_page_size`      | 4096    | 0     | 65536 | Page size to use in legacy mode, 0 = default SQLite page size |
| `kdf_algorithm`         | 2       | 0     | 2     | Hash algorithm for key derivation function<br/>0 = SHA1, 1 = SHA256, 2 = SHA512 |
| `hmac_algorithm`        | 2       | 0     | 2     | Hash algorithm for HMAC calculation<br/>0 = SHA1, 1 = SHA256, 2 = SHA512 |
| `hmac_algorithm_compat` | 1       | 0     | 1     | Flag whether the key for the HMAC is derived with the same hash algorithm as the encryption key (`kdf_algorithm`), as the original SQLCipher does<br/>0 = use `hmac_algorithm` for the derivation (not compatible with the original SQLCipher, if `kdf_algorithm` and `hmac_algorithm` differ) |
| `plaintext_header_size` | 0       | 0     | 100   | Size of plaintext database header<br/>must be a multiple of 16, i.e. 32 |

The following table shows the parameter settings for the various _legacy_ versions of SQLCipher. The columns labelled **v5**, **v4**, **v3**, **v2**, and **v1** correspond to legacy SQLCipher versions **5**, **4**, **3**, **2**, and **1** respectively.  To access databases encrypted with a certain SQLCipher version the listed parameters have to be set explicitly. However, the default _legacy_ mode for the various SQLCipher versions can be easily set using just the parameter `legacy` set to the requested version number. That is, all other parameters have to be specified only, if their requested value deviates from the default value of the respective SQLCipher version.

| Parameter               | v5     | v4     | v3    | v2    | v1     |
| :---                    | :---:  | :---:  | :---: | :---: | :---:  |
| `kdf_iter`              | 256000 | 256000 | 64000 | 4000  | 4000   |
| `fast_kdf_iter`         | 2      | 2      | 2     | 2     | 2      |
| `hmac_use`              | 0      | 1      | 1     | 1     | 0      |
| `hmac_pgno`             | n/a    | 1      | 1     | 1     | n/a    |
| `hmac_salt_mask`        | n/a    | 0x3a   | 0x3a  | 0x3a  | n/a    |
| `legacy`                | 5      | 4      | 3     | 2     | 1      |
| `legacy_page_size`      | 8192   | 4096   | 1024  | 1024  | 1024   |
| `kdf_algorithm`         | 2      | 2      | 0     | 0     | 0      |
| `hmac_algorithm`        | n/a    | 2      | 0     | 0     | 0      |
| `plaintext_header_size` | 0      | 0      | n/a   | n/a   | n/a    |

**Notes**
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- It is not recommended to use [_legacy_ mode]({{ site.baseurl }}{% link docs/ciphers/cipher_legacy_mode.md %}) for encrypting new databases. It is supported for compatibility reasons only, so that databases that were encrypted in _legacy_ mode can be accessed.
- Version 4 of SQLCipher introduced a new parameter `plaintext_header_size` to overcome an issue with shared encrypted databases under **iOS**. If this parameter is set to a non-zero value (like 16 or 32), the corresponding number of bytes at the beginning of the database header are not encrypted allowing **iOS** to identify the file as a SQLite database file. The drawback of this approach is that the cipher salt used for the key derivation can't be stored in the database header any longer. Therefore it is necessary to retrieve the cipher salt on creating a new database, and to specify the salt on opening an existing database. In **SQLite3 Multiple Ciphers** the cipher salt can be retrieved with the function `sqlite3mc_codec_data` using parameter `cipher_salt`, and has to be supplied on opening a database via the database URI parameter `cipher_salt`.
- Only _page size_ values corresponding to a power of 2 (i.e. 0, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536) are allowed.
- SQLCipher version 5 is **not yet officially released** by Zetetic. The support for version 5 in **SQLite3 Multiple Ciphers** is **optional** and **preliminary**: it is **not** included in the release binaries and has to be enabled explicitly when building from source by defining the preprocessor symbol `SQLITE3MC_ENABLE_SQLCIPHER5=1` (see [Installation]({{ site.baseurl }}{% link docs/installation/install_overview.md %}#sqlcipher-5)). Without this symbol the maximum value of parameter `legacy` is 4. Version 5 must not be used for production databases. Support will be enabled in the release binaries as soon as SQLCipher 5 has been officially released. Version 5 databases use the algorithm _XAES-256-GCM_ with an authentication tag per page instead of an HMAC; therefore the parameters `hmac_use`, `hmac_pgno`, `hmac_salt_mask`, and `hmac_algorithm` are not applicable. The parameter `kdf_algorithm` is applied as for the other versions. In contrast to the cipher scheme [AES-256-GCM]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %}), the SQLCipher 5 scheme always uses PBKDF2 for the key derivation.
