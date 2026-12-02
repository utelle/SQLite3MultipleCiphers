---
layout: default
title: C Interface
parent: Cipher configuration
nav_order: 1
---
# <a name="config_capi" />C Interface

The C interface of **SQLite3 Multiple Ciphers** consists of the _official_ [SQLite C Interface](https://www.sqlite.org/c3ref/funclist.html) and several additional functions described in the following sections. Please click on the function name in below tables to jump to a detailed description of the respective function.

## Passphrase functions

| Function | Description |
| :--- | :--- |
| [`sqlite3_key()`](#config_key) and [`sqlite3_key_v2()`](#config_key) | Set the database key to use when accessing an encrypted database |
| [`sqlite3_rekey()`](#config_rekey) and [`sqlite3_rekey_v2()`](#config_rekey) | Change the database encryption key |

The functions `sqlite3_key()`, `sqlite3_key_v2()`, `sqlite3_rekey()`, and `sqlite3_rekey_v2()` belong to the C interface of the _official_ (commercial) SQLite Add-On [SQLite Encryption Extension (SEE)](https://www.hwaci.com/sw/sqlite/see.html). For compatibility with this add-on the names of these functions use the typical `sqlite3_` prefix. Functions that are specific for **SQLite3 Multiple Ciphers** use the name prefix `sqlite3mc_`.

## Configuration functions

| Function | Description |
| :--- | :--- |
| [`sqlite3mc_config()`](#config_general) | Configure database encryption parameters |
| [`sqlite3mc_config_cipher()`](#config_cipher) | Configure cipher encryption parameters |
| [`sqlite3mc_codec_data()`](#config_codec_data) | Retrieve cipher scheme data |

## Registration functions

| Function | Description | Remarks |
| :--- | :--- | :--- |
| [`sqlite3mc_register_cipher()`](#cipher_register) | Register a cipher scheme | |
| [`sqlite3mc_cipher_count()`](#cipher_count) | Retrieve number of registered cipher schemes | |
| [`sqlite3mc_cipher_index()`](#cipher_index) | Retrieve index of a cipher scheme | |
| [`sqlite3mc_cipher_name()`](#cipher_name) | Retrieve name of cipher at a given index | **Deprecated**, not thread-safe |
| [`sqlite3mc_cipher_name_copy()`](#cipher_name_copy) | Retrieve a copy of the cipher name at a given index | |

---

# Description of passphrase functions

## <a name="config_key" />Functions `sqlite3_key()` and `sqlite3_key_v2()`

`sqlite3_key()` and `sqlite3_key_v2()` set the database key to use when accessing an encrypted database, and should usually be called **_immediately_** after `sqlite3_open()`.

```c
SQLITE_API int sqlite3_key(
  sqlite3* db,                   /* Database to set the key on */
  const void* pKey,              /* The key */
  int nKey                       /* Number of bytes in the key */
);

SQLITE_API int sqlite3_key_v2(
  sqlite3* db,                   /* Database to set the key on */
  const char* zDbName,           /* Database schema name */
  const void* pKey,              /* The key */
  int nKey                       /* Number of bytes in the key */
);
```

`sqlite3_key()` is used to set the key for the main database, while `sqlite3_key_v2()` sets the key for the database with the schema name specified by `zDbName`. The schema name is `main` for the main database, `temp` for the temporary database, or the schema name specified in an [ATTACH](https://www.sqlite.org/lang_attach.html) statement for an attached database. If `sqlite3_key()` or `sqlite3_key_v2()` is called on an empty database, then the key will be initially set. The return value is `SQLITE_OK` on success, or a non-zero SQLite3 error code on failure.

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- For _plaintext_ passphrases (keys) it is strongly recommended to use UTF-8 encoding.
- If `nKey` is negative, the key is treated as a zero-terminated string.
- Instead of a passphrase the key can be given as _raw key material_, which bypasses the key derivation. The notations are described in the section [Key handling]({{ site.baseurl }}{% link docs/configuration/config_sql_pragmas.md %}#key-handling) of the `PRAGMA` chapter.
- The cipher scheme and the cipher parameters have to be configured **before** the key is set.
- These functions return `SQLITE_OK` even if the provided key isn't correct. This is because the key isn't actually used until a subsequent attempt to read or write the database is made. To check whether the provided key was actually correct, you must execute a simple query like e.g. `SELECT * FROM sqlite_master;` and check whether that succeeds.
- When setting a new key on an empty database (that is, a database with zero bytes length), you have to make a subsequent write access so that the database will actually be encrypted. You'd usually want to write to a new database anyway, but if not, you can execute the [VACUUM](https://www.sqlite.org/lang_vacuum.html) statement instead to force SQLite to write to the empty database.

---

## <a name="config_rekey" />Functions `sqlite3_rekey()` and `sqlite3_rekey_v2()`

`sqlite3_rekey()` and `sqlite3_rekey_v2()` change the database encryption key.

```c
SQLITE_API int sqlite3_rekey(
  sqlite3* db,                   /* Database to be rekeyed */
  const void* pKey,              /* The new key */
  int nKey                       /* Number of bytes in the new key  */
);

SQLITE_API int sqlite3_rekey_v2(
  sqlite3* db,                   /* Database to be rekeyed */
  const char* zDbName,           /* Database schema name */
  const void* pKey,              /* The new key */
  int nKey                       /* Number of bytes in the new key  */
);
```

`sqlite3_rekey()` is used to change the key for the main database, while `sqlite3_rekey_v2()` changes the key for the database with the schema name specified by `zDbName`. The schema name is `main` for the main database, `temp` for the temporary database, or the schema name specified in an [ATTACH](https://www.sqlite.org/lang_attach.html) statement for an attached database.

Changing the key includes encrypting the database for the first time, decrypting the database (if `pKey == NULL` or `nKey == 0`), as well as re-encrypting it with a new key. The return value is `SQLITE_OK` on success, or a non-zero SQLite3 error code on failure.

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- For _plaintext_ passphrases (keys) it is strongly recommended to use UTF-8 encoding.
- If the number of reserved bytes per database page differs between the current and the new encryption scheme, then `sqlite3_rekey()` performs a [VACUUM](https://www.sqlite.org/lang_vacuum.html) statement to encrypt/decrypt all pages of the database. Thus, the total disk space requirement for re-encrypting can be up to 3 times of the database size. If possible, re-encrypting is done in-place.
- On decrypting a database all reserved bytes per database page are released.
- Since version 2.7.0 the key salt is **not** changed on rekeying, unless a new salt was explicitly requested with `PRAGMA rekey_salt`. If the database is in WAL journal mode, the key salt can not be changed.
- If `nKey` is negative, the key is treated as a zero-terminated string.
- On changing the database encryption key it is **not** possible to _change the page size_ of the database at the same time. This affects mainly _legacy_ modes with a non-default page size (like legacy **SQLCipher**, which has a page size of 1024 bytes). In such cases it is necessary to adjust the legacy page size to the default page size or to adjust the page size in a separate step by executing the following SQL statements:

```sql
PRAGMA page_size=4096;
VACUUM;
```

However, please keep in mind that this works only on plain unencrypted databases.

---

# Description of configuration functions

## <a name="config_general" />Function `sqlite3mc_config()`

```c
SQLITE_API int sqlite3mc_config(
  sqlite3*    db,                /* Database instance */
  const char* paramName,         /* Parameter name */
  int         newValue           /* New value of the parameter */
);
```

`sqlite3mc_config()` gets or sets encryption parameters which are relevant for the entire database instance. `db` is the database instance to operate on, or `NULL` to query the compile-time default value of the parameter (the process wide parameter tables can be read, but not be changed). `paramName` is the name of the requested parameter. To set a parameter, pass the new parameter value as `newValue`. To get the current parameter value, pass **-1** as `newValue`.

Parameter names use the following prefixes:

| Prefix | Description|
| :--- | :--- |
| *no prefix* | Get or set the *transient* parameter value. Transient values are only used **once** for the next call to `sqlite3_key()` or `sqlite3_rekey()`. Afterwards, the *permanent* default values will be used again (see below). |
| `default:` | Get or set the *permanent* default parameter value. Permanent values will be used during the entire lifetime of the `db` database instance, unless explicitly overridden by a transient value. The initial values for the permanent default values are the compile-time default values. |
| `min:` | Get the lower bound of the valid parameter value range. This is read-only. |
| `max:` | Get the upper bound of the valid parameter value range. This is read-only. |

The following parameter names are supported for `paramName`:

| Parameter name | Description | Possible values |
| :--- | :--- | :--- |
| `cipher` | The cipher to be used for encrypting the database. | `1` .. `n`<br />(where&nbsp;`n`&nbsp;is&nbsp;the&nbsp;number&nbsp;of<br />registered&nbsp;cipher&nbsp;schemes;<br />see&nbsp;Cipher&nbsp;IDs&nbsp;below) |
| `hmac_check` | Boolean flag whether the HMAC (or the authentication tag) should be validated on read operations for encryption schemes using page authentication | `0` <br/> `1` |
| `encrypt_temp_db` | Boolean flag whether temporary databases and temporary files should be encrypted (can only be switched on) | `0` <br/> `1` |

The following table lists the builtin cipher schemes:

| Cipher Name | Preprocessor Symbol | Cipher |
| :--- | :---: | :--- | :--- |
| `aes128cbc` | `CODEC_TYPE_AES128`    | [wxSQLite3: AES 128 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_aes128cbc.md %}) |
| `aes256cbc` | `CODEC_TYPE_AES256`    | [wxSQLite3: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256cbc.md %}) |
| `chacha20`  | `CODEC_TYPE_CHACHA20`  | [sqleet: ChaCha20]({{ site.baseurl }}{% link docs/ciphers/cipher_chacha20.md %}) |
| `sqlcipher` | `CODEC_TYPE_SQLCIPHER` | [SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %}) |
| `rc4`       | `CODEC_TYPE_RC4`       | [System.Data.SQLite: RC4]({{ site.baseurl }}{% link docs/ciphers/cipher_sds_rc4.md %}) |
| `ascon128`  | `CODEC_TYPE_ASCON128`  | [Ascon: Ascon-128 v1.2]({{ site.baseurl }}{% link docs/ciphers/cipher_ascon.md %}) |
| `aegis`     | `CODEC_TYPE_AEGIS`     | [AEGIS: AEGIS family]({{ site.baseurl }}{% link docs/ciphers/cipher_aegis.md %}) |
| `aes256gcm` | `CODEC_TYPE_AES256GCM` | [AES-256-GCM]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %}) |

The return value is the content of the addressed parameter slot after the call. If a new value was rejected (for example, because it is out of range), the unchanged value is returned, and a warning is written to the SQLite error log. If the parameter does not exist, the return value is **-1**.

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- When configuring the `cipher` scheme with function `sqlite3mc_config()`, the **cipher ID** has to be used. However, the _cipher IDs_ depend on the order of cipher scheme registrations. Therefore it is strongly recommended to use function [`sqlite3mc_cipher_index()`](#cipher_index) to retrieve the _cipher ID_ of the requested cipher scheme via the _cipher name_, instead of using fixed _cipher IDs_.
- Checking the HMAC on read operations is enabled by default. With the parameter `hmac_check` the HMAC check can be disabled in case of trying to recover a corrupted database. It is not recommended to deactivate the HMAC check for regular database operation. Therefore the default can not be changed.
- The _legacy_ mode for WAL journal encryption (parameter `mc_legacy_wal`) is no longer supported since version 2.7.0.
- The _cipher IDs_ of the built-in cipher schemes are _not_ identical to the values of the preprocessor symbols `CODEC_TYPE_...`, which only select the default cipher scheme at compile time.
- Integer values passed as `newValue` are checked against the valid range of the parameter.

<span class="label label-green">Examples</span>

```c
/* Use AES-256 cipher for the next call to sqlite3_key() or sqlite3_rekey() for the given db */
sqlite3mc_config(db, "cipher", sqlite3mc_cipher_index("aes256cbc"));
```

```c
/* Use SQLCipher during the entire lifetime of database instance */
sqlite3mc_config(db, "default:cipher", sqlite3mc_cipher_index("sqlcipher"));
```

---

## <a name="config_cipher" />Function `sqlite3mc_config_cipher()`

```c
SQLITE_API int sqlite3mc_config_cipher(
  sqlite3*    db,                /* Database instance */
  const char* cipherName,        /* Cipher name */
  const char* paramName,         /* Parameter name */
  int         newValue           /* New value of the parameter */
);
```

`sqlite3mc_config_cipher()` gets or sets encryption parameters which are relevant for a specific encryption cipher only. See the [`sqlite3mc_config()` function](#config_general) for details about the `db`, `paramName` and `newValue` parameters. See the related [cipher descriptions]({{ site.baseurl }}{% link docs/ciphers/cipher_overview.md %}) and the [overview of cipher parameters]({{ site.baseurl }}{% link docs/ciphers/cipher_parameters.md %}) for the parameter names supported for `paramName`.

The following cipher names are used as the `cipherName` for the supported builtin cipher schemes:

| Cipher name | Description |
| :--- | :--- |
| `aes128cbc` | [AES 128 Bit CBC - No HMAC (wxSQLite3)]({{ site.baseurl }}{% link docs/ciphers/cipher_aes128cbc.md %}) |
| `aes256cbc` | [AES 256 Bit CBC - No HMAC (wxSQLite3)]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256cbc.md %}) |
| `chacha20`  | [ChaCha20 - Poly1305 HMAC (sqleet)]({{ site.baseurl }}{% link docs/ciphers/cipher_chacha20.md %}) |
| `sqlcipher` | [AES 256 Bit CBC - SHA1 HMAC (SQLCipher)]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %}) |
| `rc4`       | [RC4 (System.Data.SQLite)]({{ site.baseurl }}{% link docs/ciphers/cipher_sds_rc4.md %}) |
| `ascon128`  | [Ascon: Ascon-128 v1.2]({{ site.baseurl }}{% link docs/ciphers/cipher_ascon.md %}) |
| `aegis`     | [AEGIS: AEGIS family]({{ site.baseurl }}{% link docs/ciphers/cipher_aegis.md %}) |
| `aes256gcm` | [AES-256-GCM]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %}) |

The return value is the content of the addressed parameter slot after the call (the unchanged value, if a new value was rejected), or **-1**, if the cipher scheme or the parameter does not exist.

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- Only numerical values can be passed as `newValue`. Parameters with symbolic names (like `algorithm`) are set with their numerical values; the numbers are listed in the [overview of cipher parameters]({{ site.baseurl }}{% link docs/ciphers/cipher_parameters.md %}). For setting values by name use `PRAGMA` statements or the SQL function.

<span class="label label-green">Example</span>

```c
/* Activate SQLCipher version 1 encryption scheme for the next key or rekey operation */
sqlite3mc_config(db, "cipher", sqlite3mc_cipher_index("sqlcipher"));
sqlite3mc_config_cipher(db, "sqlcipher", "kdf_iter", 4000);
sqlite3mc_config_cipher(db, "sqlcipher", "fast_kdf_iter", 2);
sqlite3mc_config_cipher(db, "sqlcipher", "hmac_use", 0);
sqlite3mc_config_cipher(db, "sqlcipher", "legacy", 1);
sqlite3mc_config_cipher(db, "sqlcipher", "legacy_page_size", 1024);
```

<span class="label label-green">Example</span>

```c
/* Activate AES-256-GCM with the algorithm XAES-256-GCM (2) and PBKDF2 key derivation (2) */
sqlite3mc_config(db, "cipher", sqlite3mc_cipher_index("aes256gcm"));
sqlite3mc_config_cipher(db, "aes256gcm", "algorithm", 2);
sqlite3mc_config_cipher(db, "aes256gcm", "kdf", 2);
sqlite3_key(db, "passphrase", 10);
```

---

## <a name="config_codec_data" />Function `sqlite3mc_codec_data()`

```c
SQLITE_API unsigned char* sqlite3mc_codec_data(
  sqlite3*    db,                /* Database instance */
  const char* schemaName,        /* Cipher name */
  const char* paramName          /* Parameter name */
);
```

`sqlite3mc_codec_data()` retrieves the value of encryption parameters after an encrypted database has been opened. `db` is the database instance to operate on. `schemaName` optionally specifies the schema name of an attached database; for the main database the parameter can be specified as `NULL`. `paramName` specifies the parameter to be queried.

The following parameter names are currently supported for `paramName`:

| Cipher name | Description |
| :--- | :--- |
| `cipher_salt` | The random cipher salt used for key derivation and stored in the database header (as a hexadecimal encoded string, 32 bytes) |
| `raw:cipher_salt` | The random cipher salt used for key derivation and stored in the database header (as a raw binary string, 16 bytes) |

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- A NULL pointer is returned if the database is not encrypted or if the encryption scheme doesn't use a cipher salt. If a non-NULL pointer is returned, it is the application's responsibility to free the memory using function `sqlite3_free`.
- Some cipher schemes use a random cipher salt on database creation. If the database header gets corrupted for some reason, it is almost impossible to recover the database without knowing the cipher salt. For critical applications it is therefore recommended to retrieve the cipher salt after the initial creation of a database and keep it in a safe place.

---

# Description of cipher registration functions

## <a name="cipher_count" />Function `sqlite3mc_cipher_count()`

```c
SQLITE_API int sqlite3mc_cipher_count();
```

`sqlite3mc_cipher_count()` retrieves the number of currently registered cipher schemes.

## <a name="cipher_index" />Function `sqlite3mc_cipher_index()`

```c
SQLITE_API int sqlite3mc_cipher_index(
  const char* cipherName  /* Name of the cipher scheme */
);
```

`sqlite3mc_cipher_index()` retrieves the relative 1-based index of the named cipher scheme in the list of registered cipher schemes. This index can be used in function [`sqlite3mc_config_cipher()`](#config_general).

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The value **-1** is returned, if the given cipher scheme name could not be found.

## <a name="cipher_name" />Function `sqlite3mc_cipher_name()`

```c
SQLITE_API const char* sqlite3mc_cipher_name(
  int cipherIndex   /* Index of cipher scheme */
);
```

`sqlite3mc_cipher_name()` retrieves the name of the cipher scheme for the given relative 1-based index in the list of registered cipher schemes. This index can be used in function [`sqlite3mc_config()`](#config_general).

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- An empty string is returned if an invalid index was given.
- The returned string is valid until the next call to this function. That is, the string will be overwritten by the next call to this function.
- The function is **not thread-safe**, and was therefore **deprecated**. It should not be used in new code any longer. Instead use [`sqlite3mc_cipher_name_copy()`](#cipher_name_copy).

## <a name="cipher_name_copy" />Function `sqlite3mc_cipher_name_copy()`

```c
SQLITE_API int sqlite3mc_cipher_name_copy(
  int cipherIndex        /* Index of cipher scheme */
  char* cipherName       /* Buffer for name of cipher scheme */
  int maxCipherNameSize  /* Size of the cipher name buffer */
);
```

`sqlite3mc_cipher_name_copy()` retrieves a copy of the name of the cipher scheme for the given relative 1-based index in the list of registered cipher schemes in a caller-provided buffer.

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The function returns a status code:
  - `1` : The name of the cipher scheme was sucessfully retrieved
  - `0` : The index of the cipher scheme was invalid (out of range)
  - `-n`: The provided buffer was too small, the required buffer size is at least `n` characters
- Function added in version 2.3.2

## <a name="cipher_register" />Function `sqlite3mc_register_cipher()`

```c
SQLITE_API int sqlite3mc_register_cipher(
  const CipherDescriptor* desc, /* Cipher descriptor */
  const CipherParams* params,   /* List of cipher configuration parameters */
  int makeDefault               /* Flag, whether this cipher scheme should be made the default */
);
```

`sqlite3mc_register_cipher` allows to register cipher schemes dynamically. Further information can be found in the section about [Dynamic cipher schemes]({{ site.baseurl }}{% link docs/ciphers/cipher_dynamic.md %}).
