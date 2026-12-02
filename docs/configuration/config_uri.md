---
layout: default
title: URI Parameters
parent: Cipher configuration
nav_order: 3
---
## URI Parameters
{: .no_toc }

SQLite3 allows to specify database file names as [SQLite Uniform Resource Identifiers](https://www.sqlite.org/uri.html) on opening or attaching databases. The advantage of using a URI file name is that query parameters on the URI can be used to control details of the newly created database connection. **SQLite3 Multiple Ciphers** allows to configure the encryption cipher via URI query parameters.

Note that URI file names have to be enabled: for `sqlite3_open_v2()` the flag `SQLITE_OPEN_URI` has to be given, or SQLite has to be compiled with `SQLITE_USE_URI=1` (the default for **SQLite3 Multiple Ciphers**).

### Key parameters

| URI Parameter | Description |
| :--- | :--- |
| `key`=_passphrase_ | The `key` query parameter allows to specify the passphrase used to initialize the encryption extension for the database connection. If the query string does not contain a `cipher` parameter, the default cipher selected at compile time is used. The passphrase can also be given as [raw key material]({{ site.baseurl }}{% link docs/configuration/config_sql_pragmas.md %}#key-handling). |
| `hexkey`=_hex-passphrase_ | The `hexkey` query parameter allows to specify a hexadecimal encoded passphrase used to initialize the encryption extension for the database connection. If the query string does not contain a `cipher` parameter, the default cipher selected at compile time is used. The value must consist of an even number of hexadecimal digits. |
| `textkey`=_passphrase_ | The `textkey` query parameter specifies the passphrase as a zero-terminated text string. It is only evaluated, if neither `hexkey` nor `key` is given. |
| `cipher_salt`=_salt_ | The cipher salt (32 hexadecimal digits) for databases where the salt is not stored in the database header, see [Plaintext header]({{ site.baseurl }}{% link docs/ciphers/cipher_plaintext_header.md %}). |

If several key parameters are given, the precedence is `hexkey`, `key`, `textkey`. Empty `hexkey` values are ignored.

### Cipher selection and configuration parameters

| URI Parameter | Description |
| :--- | :--- |
| `cipher`=_cipher name_ | The `cipher` query parameter specifies which cipher should be used. It has to be the identifier name of one of the supported ciphers. |
| `hmac_check`=_0\|1_ | Flag whether the HMAC (or the authentication tag) of database pages is verified on read operations. |
| `encrypt_temp_db`=_1_ | Forces the encryption of temporary databases and temporary files. |
| _parameter_=_value_ | Any parameter of the selected cipher scheme, like `legacy`, `kdf_iter`, `algorithm`, and so on. All parameters as described for each supported cipher can be used. Values can be given as numbers or, where supported, as names. |
| `mc_chacha20_hwaccel`=_option_ | Selects the hardware acceleration option for the ChaCha20 algorithm (see [Hardware Acceleration]({{ site.baseurl }}{% link docs/features/feat_hwaccel.md %})). |

Depending on the cipher selected via the `cipher` parameter, additional query parameters can be used to configure the encryption extension. The order of the parameters does not matter. Parameters that act as _presets_ (the parameter `legacy` of the cipher scheme _SQLCipher_) are applied first, so that individual parameters given explicitly take precedence. Default values are used for all cipher parameters which are not explicitly added to the URI query string. Misspelled or unknown parameters are silently ignored.

The parameter names and the possible values are described on the pages of the individual [cipher schemes]({{ site.baseurl }}{% link docs/ciphers/cipher_overview.md %}) and in the [overview of cipher parameters]({{ site.baseurl }}{% link docs/ciphers/cipher_parameters.md %}).

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The URI query parameters `key` and `hexkey` were detected and applied by the SQLite3 library itself up to and including version 3.31.1; since version 3.32.0 these parameters are handled by the encryption extension.
- If a key parameter is used and if it is not intended to use the default cipher, then the `cipher` query parameter and optionally further cipher configuration parameters have to be given in the URI query string as well.
- For security reasons it is not recommended to use the URI query parameters `key`, `hexkey`, or `textkey`, because the passphrase is visible in memory for the whole duration of the database connection.
- The URI key parameters are respected on **opening** a database, and on **attaching** a database. If the keyword `KEY` of the SQL command `ATTACH` is used on attaching a database **and** a URI key parameter is given for the same database, attaching fails with an error. The key must be specified only once.
- If query parameters are used to configure the encryption extension, the `cipher` query parameter is mandatory for _all_ **non-default** ciphers; it is optional for the default cipher, but it is recommended to always specify the cipher.
- If the parameter `cipher` specifies an unknown cipher, opening the database fails. Invalid values of other parameters are ignored (a warning is written to the SQLite error log).
- Errors on setting up the key from URI parameters (for example, an invalid `hexkey` value or an out-of-memory condition) are passed up to the application: `sqlite3_open()` returns the error, and the returned connection handle can no longer be used for database access. In previous versions the database could silently be left unencrypted.
- A `cipher_salt` value allows to open a database whose first 16 bytes (salt) were damaged, see [Key derivation and salt]({{ site.baseurl }}{% link docs/features/feat_rekey.md %}#key-derivation-and-salt).
- On **opening** a database all cipher configuration parameters given in the URI query string are used to set the **default** cipher configuration of the database connection. On **attaching** a database the cipher configuration parameters given in the URI query string will be used for the attached database, but will not change the defaults of the main database connection.
- An attempt to attach a database that uses a VFS without encryption support with a key results in an error. The key can no longer be ignored silently.

<span class="label label-green">Example:</span> URI query string to select the _legacy_ SQLCipher Version 2 encryption scheme

```
file:databasefile?cipher=sqlcipher&legacy=2
```

<span class="label label-green">Example:</span> URI query string to select the _legacy_ SQLCipher Version 3 encryption scheme with a deviating number of KDF iterations

```
file:databasefile?cipher=sqlcipher&legacy=3&kdf_iter=32000
```

<span class="label label-green">Example:</span> URI query string to select the cipher scheme _AES-256-GCM_ with the algorithm `xaes-256-gcm`

```
file:databasefile?cipher=aes256gcm&algorithm=xaes-256-gcm
```
