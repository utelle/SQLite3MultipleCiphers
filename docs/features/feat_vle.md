---
layout: default
title: Value Level Encryption
parent: Features
nav_order: 3
---
# Value Level Encryption (VLE)
{: .no_toc }

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## Overview

Although _SQLite3 Multiple Ciphers_ is primarily intended for the complete, transparent encryption of _SQLite_ databases, there are occasionally situations in which full encryption is unnecessary and it is sufficient to encrypt individual values holding confidential information. The feature _Value Level Encryption_ (VLE) was introduced in version 2.4.0 to allow partial encryption of data in such situations, where only a subset of the data needs to be kept confidential. Version 2.7.0 introduced a new, more secure format of the encrypted values (_format version 2_), in which the `scope` is cryptographically bound to the key used for encrypting a value.

The VLE feature uses the same cryptographic functions as used by _SQLite3 Multiple Ciphers_ for full database encryption. VLE provides a clean API via a small set of SQL functions. The VLE functions serve the following purposes:

- Set up a main encryption key
- Encrypt a single table column in a non-encrypted database on inserting or updating a table row
- Decrypt a single table column in a non-encrypted database on selecting a table row
- Determine the format version of an encrypted value (for migration and auditing)

Encrypted payloads have the type _BLOB_ which consists of a small header (specifying the algorithm used), nonce, ciphertext, and verifiable tag. This incurs an overhead of 36 bytes per encrypted value (4 bytes header, 16 bytes nonce, 16 bytes tag), plus one byte for the type information of the value.

Currently, the VLE feature supports only stream cipher algorithms, namely `chacha20` and `ascon128`, since block cipher algorithms would significantly increase the overhead because blocks would have to be added or padded on a regular basis. VLE can only use an algorithm, if the corresponding [cipher scheme]({{ site.baseurl }}{% link docs/ciphers/cipher_overview.md %}) is enabled in the build.

## Value Level Encryption API

All VLE functions take and return standard _SQLite_ values. An application can pass into or bind arbitrary values as appropriate.

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The VLE feature is enabled by the preprocessor symbol `SQLITE3MC_ENABLE_VLE=1`. It is enabled in the provided Visual C++ and GCC build files and the release binaries; see [Installation]({{ site.baseurl }}{% link docs/installation/install_overview.md %}#cryptography-related-options).
- The VLE functions are registered with the flag `SQLITE_DIRECTONLY`. They can be used in SQL statements issued by the application, but not in triggers or views.
- The key set with `sqlite3mc_vle_key()` is stored per database connection.

### sqlite3mc\_vle\_key()

This function is used to establish a key for use within a SQLite connection. It must be called before any of the other VLE functions can be used.

```sql
sqlite3mc_vle_key(password [, salt [, algorithm [, options] ] ]);
```
Parameters:

| Parameter | Description | Required/Optional |
| :--- | :--- | :--- |
| `password` | Passphrase to be used for deriving a key | required |
| `salt`     | Key salt as _TEXT_ or _BLOB_, can be `NULL` | optional |
| `algorithm` | Name of the algorithm to be used (`chacha20` or `ascon128`, case-insensitive) | optional <br/> default: `chacha20` |
| `options`  | String with a comma-separated list of `name=value` options  | optional |

The following options are supported for both algorithms. Unknown option names are ignored; a malformed option string leads to an error.

| Option | Description | Default |
| :--- | :--- | :--- |
| `kdf_iter` | Number of iterations of the key derivation function PBKDF2 (values below 1 select the default) | default of the algorithm (see the descriptions of the cipher schemes [ChaCha20]({{ site.baseurl }}{% link docs/ciphers/cipher_chacha20.md %}) and [Ascon]({{ site.baseurl }}{% link docs/ciphers/cipher_ascon.md %})) |
| `legacy` | `1` = values in the legacy format version 1 can still be decrypted, `0` = such values are rejected (see [Format versions and migration](#format-versions-and-migration)) | `1` (the default may change to `0` in a later release) |


After the key has been derived it is stored in the function context for future use via the VLE functions. The function returns a string beginning with `Ok` followed by the used option set, or an error message if something went wrong.

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- `sqlite3mc_vle_key()` does not enable full database encryption. The key derived by this function is completely separate from the key used for full database encryption.
- If no `salt` is specified a default `salt` value will be used. The given `salt` will always be passed through a hash function to generate a final salt with a fixed length as required by the used `algorithm` (typically 16 bytes).
- Currently, the only algorithms supported are `chacha20` and `ascon128`.
- `password` and `salt` of type _TEXT_ are always interpreted as UTF-8, independent of the text encoding of the database. Hence the derived key does not depend on the encoding of the database.
- If the function fails, the previously established key remains unchanged.
- The option `legacy` is ignored by releases that predate version 2.7.0. The option `kdf_iter` reported in the result shows the value actually used.

<span class="label label-green">Examples</span>

```sql
-- Specify just a passphrase for the key
SELECT sqlite3mc_vle_key('passphrase');
```

```sql
-- Specify a passphrase and a salt for the key
SELECT sqlite3mc_vle_key('passphrase', 'This is my own salt');
```

```sql
-- Select a non-default algorithm (using default salt)
SELECT sqlite3mc_vle_key('passphrase', NULL, 'ascon128');
```

```sql
-- Change the default key derivation option
SELECT sqlite3mc_vle_key('passphrase', NULL, 'ascon128', 'kdf_iter=12345');
```

```sql
-- Reject values in the legacy format version 1
SELECT sqlite3mc_vle_key('passphrase', NULL, 'chacha20', 'legacy=0');
```

---

### sqlite3mc\_vle\_encrypt()

This function is used to encrypt an input value and returns the encrypted ciphertext as a _BLOB_ result.

```sql
sqlite3mc_vle_encrypt(input [, scope]);
```

Parameters:

| Parameter | Description | Required/Optional |
| :--- | :--- | :--- |
| `input`   | Input to be encrypted | required |
| `scope`   | Scope identifier      | optional |

The encrypted value is returned as a _BLOB_. SQLite type information is preserved through the encryption and decryption process.

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The _SQLite_ type of the `input` value is preserved.
- The `scope` value can have the _SQLite_ type _TEXT_, _BLOB_, _INTEGER_, or can be `NULL`. A value of type _FLOAT_ is rejected with an error, because its text representation is not a stable encoding.
  - _TEXT_ is always used as UTF-8, independent of the text encoding of the database. The scope is therefore the same in UTF-8 and UTF-16 databases.
  - _INTEGER_ is used like its decimal text representation, i.e. the _INTEGER_ `42` and the _TEXT_ `'42'` denote the same scope. This allows to use a row id or a primary key directly as scope.
- If no `scope` is specified (or the scope is `NULL` or empty) a default `scope` value will be used.
- Starting with format version 2 the `scope` is bound to a key derived from the main key. A value can only be decrypted with the same `scope` it was encrypted with.

### sqlite3mc\_vle\_decrypt()

This function is used to decrypt an input value and returns the decrypted value as the original _SQLite_ type.

```sql
sqlite3mc_vle_decrypt(input [, scope]);
```

Parameters:

| Parameter | Description | Required/Optional |
| :--- | :--- | :--- |
| `input`   | Input to be decrypted | required |
| `scope`   | Scope identifier      | optional |

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The input value must be of type _BLOB_.
- For values in format version 2 the same rules for the `scope` apply as for `sqlite3mc_vle_encrypt()` (_TEXT_, _BLOB_, _INTEGER_, or `NULL`).
- If no `scope` is specified a default `scope` value will be used.
- Decryption fails with an error, if the key, the algorithm, or the `scope` do not match, or if the value was modified (authentication tag mismatch).
- Values in the legacy format version 1 are decrypted only if the option `legacy` is not `0` (see below).

### sqlite3mc\_vle\_version()

This function returns the format version of a VLE encrypted value. It does not need a key and does not verify the authentication tag.

```sql
sqlite3mc_vle_version(value);
```

The function returns the format version (`1` or `2`) as _INTEGER_, or `NULL`, if the argument is not a _BLOB_ that looks like a VLE value (wrong type, too short, or wrong magic byte). The result describes the stored format only and says nothing about the validity of the value.

### Example Usage

Following is a simple example demonstrating the use of the VLE functions to derive and establish a key, encrypting and then decrypting a table column value.

```sql
SELECT sqlite3mc_vle_key('passphrase');
CREATE TABLE user_tokens(id, name, token);
INSERT INTO user_tokens(id, name, token) values (1, 'anton', sqlite3mc_vle_encrypt('Token of Anton'));
-- show the raw storage
SELECT id, name, hex(token) FROM user_tokens;
-- decrypt the value
SELECT id, name, sqlite3mc_vle_decrypt(token) AS token FROM user_tokens;
```

The above SQL statements will produce the following output:

| sqlite3mc_vle_key...      |
| :---          |
| Ok. Options(kdf_iter=64007) |

| id   | name  | token          |
| :--- | :---  | :---           |
|  1   | anton | EC010300B1BEE87C54F35E9E73B94E986399ED62B138F629<br/>FFF1CDD583D2A6C59F891D48F08B11DBE856E6F5FD738D9228A1D0 |

| id   | name  | token          |
| :--- | :---  | :---           |
|  1   | anton | Token of Anton |

## Format versions and migration

| Format version | Used by | Description |
| :---: | :--- | :--- |
| 1 (legacy) | releases before 2.7.0 | The `scope` was only mixed into the encryption in a weak way (ignored completely for `ascon128`). The `scope` was read as _TEXT_ in the encoding of the database. |
| 2 | since 2.7.0 | The `scope` is bound to a subkey derived from the main key and the algorithm. Scopes of type _TEXT_ are always interpreted as UTF-8. |

New values are always written in format version 2. Values in format version 1 can still be read by default (option `legacy=1`), so that existing databases remain usable. Values in format version 1 should be migrated to the new format, because the legacy format does not provide the `scope` binding. The following example shows the migration of a table column. The same `scope` as used originally must be passed to the functions; here the _TEXT_ column `name` serves as scope. Note that in the legacy format only scopes of type _TEXT_ or _BLOB_ are recognized; any other type (including a missing, empty or NULL scope) selects the default scope.

```sql
-- Establish the key (legacy values can still be read)
SELECT sqlite3mc_vle_key('passphrase');

-- How many values need migration?
SELECT count(*) FROM user_tokens WHERE sqlite3mc_vle_version(token) = 1;

-- Re-encrypt: decrypt the legacy value and encrypt it again (format version 2)
UPDATE user_tokens
   SET token = sqlite3mc_vle_encrypt(sqlite3mc_vle_decrypt(token, name), name)
 WHERE sqlite3mc_vle_version(token) = 1;

-- Afterwards legacy values can be rejected explicitly
SELECT sqlite3mc_vle_key('passphrase', NULL, 'chacha20', 'legacy=0');
```

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }

Legacy values must be decrypted with the scope _TEXT_ in the original form. If scopes of type _TEXT_ were used in a database with UTF-16 encoding, the legacy format interprets them in the database encoding; migration should be tested on a copy of the database.
