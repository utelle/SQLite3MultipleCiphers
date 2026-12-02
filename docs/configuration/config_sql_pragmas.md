---
layout: default
title: SQL Pragmas
parent: SQL Interface
grand_parent: Cipher configuration
nav_order: 1
---
# SQL PRAGMA statements
{: .no_toc }

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## Usage of PRAGMA statements

The general syntax of `PRAGMA` statements is:

```sql
PRAGMA [schemaName.]pragmaName [ = newValue];
```

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- If the parameter `schemaName` is omitted or given as `main`, the `PRAGMA` statement affects the main database connection.
- If the equal sign and the parameter `newValue` are omitted, the current value of the parameter will be returned.
- The following notes are valid only in the context of configuring a cipher encryption scheme:
  - If the parameter `schemaName` is omitted or given as `main`, the `PRAGMA` statement affects the **_default_** values of the encryption parameters (and the current values as well).
  - If the parameter `schemaName` is given as `temp` (or the schema name of any attached database), the `PRAGMA` statement affects only the **_transient_** (current) values of the encryption parameters.
  - Using other schema names than `main` or `temp` has currently no effect on the encryption of attached databases.
  - For the concepts of _default_ and _transient_ values, the handling of invalid values, and a comparison with the other configuration methods see the [overview]({{ site.baseurl }}{% link docs/configuration/config_overview.md %}).

Important
{: .label .label-purple .ml-0 .mb-1 .mt-2 }
It is strongly recommended to **avoid executing** `PRAGMA` statements for the configuration of the encryption extension **_within_ a transaction**. The effect of these `PRAGMA` statements can't be rolled back. In some cases execution will even fail (for example, `PRAGMA rekey` can't be executed within a transaction, if the number of reserved bytes per database page changes).

---

## Key handling

Creating a new, encrypted database or accessing an already encrypted database is based on the use of an _encryption key_. Such a _key_ is usually a password or passphrase or is derived from a password or passphrase.

Most ciphers supported by **SQLite3 Multiple Ciphers** derive the key from a passphrase. The key and any cipher configuration option have to be set, before any SQL statements (e.g. `SELECT`, `INSERT`,`UPDATE`,`DELETE`,`CREATE TABLE`, etc.) are executed on the database. If the key is omitted or is an empty string no encryption is performed.

If the encryption scheme is configured via `PRAGMA` statements, the order of the `PRAGMA` statements matters. The configuration process consists of up to 3 steps:

1. _Optionally_ select the cipher scheme using [PRAGMA cipher](#pragma-cipher)
2. _Optionally_ set configuration parameters for the selected encryption scheme using [PRAGMA statements for cipher configuration](#pragma-statements-for-cipher-configuration)
3. Apply the encryption key using [PRAGMA key](#pragma-key)

Step 1 is only required, if a non-default encryption scheme should be used. Step 2 is only required, if the selected encryption scheme should be used with non-default configuration parameters. Step 3 is always required.

---

### PRAGMA *key* / *hexkey*
{: #pragma-key }

For creating a new, encrypted database or accessing an already encrypted database it is necessary to specify at least the _encryption key_. This can be done with the `PRAGMA key` resp `PRAGMA hexkey` statement, which has the following syntax:

```sql
PRAGMA key = { passphrase | 'passphrase' };
PRAGMA hexkey = { hex-passphrase | 'hex-passphrase' };
```
Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
The unquoted variant for the _passphrase_ is only valid, if the passphrase does not contain any whitespace characters. The _key_ pragma only works with string keys. The encoding of the passphrase should be UTF-8, unless a wrapper is used that implicitly performs conversion to UTF-8 internally. If you use a binary key, use the _hexkey_ pragma instead.

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- These pragmas return `ok` even if the provided key isn't correct. This is because the key isn't actually used until a subsequent attempt to read or write the database is made. To check whether the provided key was actually correct, you must execute a simple query like e.g. `SELECT * FROM sqlite_master;` and check whether that succeeds.
- When setting a new key on an empty database (that is, a database with zero bytes length), you have to make a subsequent write access so that the database will actually be encrypted. You'd usually want to write to a new database anyway, but if not, you can execute the [VACUUM](https://www.sqlite.org/lang_vacuum.html) statement instead to force SQLite to write to the empty database.

<span class="label label-green">Example 1:</span> _Passphrase with key derivation_

Typically the key value is a passphrase, from which the actual encryption key is derived.

```sql
PRAGMA key = 'My very secret passphrase';
PRAGMA hexkey='796f75722d7365637265742d6b6579';
```
<span class="label label-green">Example 2:</span> _Raw key data (without key derivation)_

Alternatively, it is possible to specify an exact byte sequence for the encryption key. In this case the key derivation is bypassed, and it is the responsibility of the application to provide key material of the correct length. For all cipher schemes using a 256 bit key this is 32 bytes. The key material can be given in 2 notations:

- the prefix `raw:` followed by the key material (**SQLite3 Multiple Ciphers** notation), or
- a hexadecimal string enclosed in `x'...'` (**SQLCipher** notation).

```sql
-- Raw key in SQLCipher notation (64 hex digits)
PRAGMA key = "x'54686973206973206D792076657279207365637265742070617373776F72642E'";
-- Raw key in SQLite3 Multiple Ciphers notation (64 hex digits)
PRAGMA key = 'raw:54686973206973206D792076657279207365637265742070617373776F72642E';
```

The notation with the prefix `raw:` can be made unambiguous with a secondary prefix:

| Notation | Meaning |
| :--- | :--- |
| `raw:hex:<hex digits>` | The key material is given as a hexadecimal string. |
| `raw:bin:<bytes>` | The key material is given as a binary string. |
| `raw:<key material>` | The key material is interpreted as a hexadecimal string, if it consists of hexadecimal digits only. If at least one character is not a hexadecimal digit, it is interpreted as a binary string. |

In all cases the length of the key material (without prefix) must match the expected length, otherwise an error is reported:

- hexadecimal: `2*keyLength` digits, or `2*(keyLength+saltLength)` digits, if a salt is included
- binary: `keyLength` bytes, or `keyLength+saltLength` bytes, if a salt is included

For the `x'...'` notation the behaviour is the same as in the original SQLCipher: any value that does not exactly match the raw key format is treated as an ordinary passphrase.

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
Raw key material is supported by the cipher schemes [sqleet: ChaCha20]({{ site.baseurl }}{% link docs/ciphers/cipher_chacha20.md %}), [SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %}), [Ascon128]({{ site.baseurl }}{% link docs/ciphers/cipher_ascon.md %}), [AEGIS]({{ site.baseurl }}{% link docs/ciphers/cipher_aegis.md %}), and [AES-256-GCM]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %}). Both notations are accepted by all of these cipher schemes. The notation `raw:` without a secondary prefix was ambiguous in versions before 2.7.0.

The cipher schemes [wxSQLite3: AES 128 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_aes128cbc.md %}), [wxSQLite3: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256cbc.md %}), and [System.Data.SQLite: RC4]({{ site.baseurl }}{% link docs/ciphers/cipher_sds_rc4.md %}) do not support raw key material.

<span class="label label-green">Example 3:</span> _Raw key data including salt (without key derivation)_

In addition to specifying an exact byte sequence for the encryption key it is possible to provide a specific key salt to use. Normally, for certain cipher schemes a key salt value is generated randomly and stored in the first 16 bytes of the database header. In this case an application would provide 96 hex digits (key and salt) as a specially formatted string literal. The first 64 hex digits (32 bytes) will be used as the raw encryption key, and the remaining 32 hex digits (16 bytes) will be used as the key salt.

```sql
-- Raw key and salt in SQLCipher notation
PRAGMA key = "x'54686973206973206D792076657279207365637265742070617373776F72642E2E73616C7479206B65792073616C742E'";
-- Raw key and salt in SQLite3 Multiple Ciphers notation
PRAGMA key = 'raw:54686973206973206D792076657279207365637265742070617373776F72642E2E73616C7479206B65792073616C742E';
```

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- A salt given in the raw key material takes precedence over the salt stored in the database header.
- When using the _plaintext header_ option together with raw key and salt material, the cipher scheme [SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %}) requires to specify raw _key_ **and** _salt_ material. All other cipher schemes only need the raw key material, because the salt is not used in this case.

---

### PRAGMA *rekey* / *hexrekey*
{: #pragma-rekey }

The `PRAGMA rekey` resp `PRAGMA hexrekey` statement has 3 use cases:

1. Encrypt an existing unencrypted database
2. Change the encryption key of an existing encrypted database
3. Remove encryption from an existing encrypted database

The `PRAGMA rekey` resp `PRAGMA hexrekey` statement has the following syntax:

```sql
PRAGMA rekey = { passphrase | 'passphrase' };
PRAGMA hexrekey = { hex-passphrase | 'hex-passphrase' };
```
Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The unquoted variant for the _passphrase_ is only valid, if the passphrase does not contain any whitespace characters. The _rekey_ pragma only works with string keys. The encoding of the passphrase should be UTF-8, unless a wrapper is used that implicitly performs conversion to UTF-8 internally. If you use a binary key, use the _hexrekey_ pragma instead.
- Up to version 2.3.6 the rekey operation was not supported, if the database was in _WAL_ journal mode. Since version 2.4.0 this restriction has been lifted for most use cases. Rekeying is now supported in WAL mode for already encrypted databases, or for decrypting an encrypted database. Only in case of encrypting a plain database the journal mode has to be changed to a nonWAL mode, before removing the encryption.
- Rekeying in WAL journal mode comes at a price: the key salt, stored in the database header, can't be changed and is therefore reused.

<span class="label label-green">Example 1:</span> _Change passphrase_

To change the passphrase of an encrypted database the `PRAGMA rekey` statement is executed with a non-empty passphrase.

```sql
PRAGMA rekey = 'My changed secret passphrase';
PRAGMA hexrekey='796f75722d7365637265742d6b6579';
```

<span class="label label-green">Example 2:</span> _Remove encryption_

To remove the encryption from a database the `PRAGMA rekey` statement is executed with an empty passphrase.

```sql
PRAGMA rekey = '';
```

---

## General PRAGMA statements

General `PRAGMA` statements are used to specify the general behaviour of the encryption extension:

- which cipher should be used,
- whether the HMAC (or the authentication tag) of database pages should be verified or not, or
- whether temporary databases should be encrypted.

---

### PRAGMA *cipher*
{: #pragma-cipher }

The `PRAGMA cipher` allows to select the cipher to be used for encrypting the database, and has the following syntax:

```sql
PRAGMA cipher = { ciphername | 'ciphername' | "ciphername" };
```
where `ciphername` is one of the following strings:
- **_aes128cbc_** = [wxSQLite3: AES 128 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_aes128cbc.md %}),
- **_aes256cbc_** = [wxSQLite3: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256cbc.md %}),
- **_chacha20_** = [sqleet: ChaCha20]({{ site.baseurl }}{% link docs/ciphers/cipher_chacha20.md %}),
- **_sqlcipher_** = [SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %}),
- **_rc4_** = [System.Data.SQLite: RC4]({{ site.baseurl }}{% link docs/ciphers/cipher_sds_rc4.md %})
- **_ascon128_** = [Ascon: Ascon-128 v1.2]({{ site.baseurl }}{% link docs/ciphers/cipher_ascon.md %})
- **_aegis_** = [Aegis: AEGIS family]({{ site.baseurl }}{% link docs/ciphers/cipher_aegis.md %})
- **_aes256gcm_** = [AES-256-GCM]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %})

<span class="label label-green">Example:</span> _Select cipher wxSQLite3: AES 256 Bit_

```sql
PRAGMA cipher = 'aes256cbc';
```

#### Selecting a cipher scheme and its parameters at once

Instead of selecting the cipher scheme and configuring its parameters with separate `PRAGMA` statements, it is possible to give a list of parameter values together with the cipher name:

```sql
PRAGMA cipher = 'ciphername{param1=value1,param2=value2,...}';
```

The following rules apply:

- The list is enclosed in curly braces directly behind the cipher name. Blanks are ignored.
- A value is either given unquoted (it must not contain commas or braces), or enclosed in single quotes (a single quote within the value is doubled).
- Values can be given as numbers or as names (aliases), where the parameter supports names.
- Only parameters of the specified cipher scheme are accepted. General parameters (like `hmac_check`) and the parameter `cipher` itself can not be given in the list.
- Presets (the parameter `legacy` of the cipher scheme _SQLCipher_) are applied first, so that the other values given in the list take precedence.
- The whole list is checked **before** anything is changed. Errors in the structure of the list, an unknown cipher name, an unknown parameter name or an invalid value are reported as errors. In this case nothing is changed.
- As with other `PRAGMA` statements the main database addresses the default and current values, while other schemas address only the current values.

<span class="label label-green">Example:</span> _Select the cipher scheme SQLCipher with legacy version 3_

```sql
PRAGMA cipher = 'sqlcipher{legacy=3}';
PRAGMA key = '<passphrase>';
```

<span class="label label-green">Example:</span> _Select AEGIS with the variant AEGIS-256X2 and a higher memory cost_

```sql
PRAGMA cipher = 'aegis{algorithm=aegis-256x2, mcost=65536}';
PRAGMA key = '<passphrase>';
```

---

### PRAGMA *cipher_salt*

The `PRAGMA cipher_salt` allows to set or retrieve the _cipher salt_ used by the cipher scheme, and has the following syntax:

```sql
PRAGMA cipher_salt = { ciphersalt | 'ciphersalt' | "ciphersalt" };
```

where the value for `ciphersalt` has to be given as a string consisting of 32 hex digits representing the 16 bytes cipher salt.

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- **Setting** the cipher salt is only possible, _before_ `PRAGMA key` is executed.
- **Retrieving** the cipher salt is only possible, _after_ `PRAGMA key` was executed.
- The cipher salt of an existing encrypted database can not be changed this way. An attempt to do so results in an error.
- If the database is not encrypted, retrieving the cipher salt results in an error.

---

### PRAGMA *hmac_check*

The `PRAGMA hmac_check` sets a boolean flag whether the HMAC should be validated on read operations for encryption schemes using HMACs. It has the following syntax:

```sql
PRAGMA hmac_check = { 0 | 1 };
```
where the value `0` stands for `false` or `disabled`, and the value `1` stands for `true` or `enabled`.

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- Checking the HMAC (or the authentication tag) on read operations is active by default. With the parameter `hmac_check` the check can be disabled in case of trying to recover a corrupted database. It is not recommended to deactivate the check for regular database operation. Therefore the default can not be changed; setting the value on the main database changes only the current value.
- The parameter has no effect on cipher schemes without page authentication (`aes128cbc`, `aes256cbc`, `rc4`).
- `hmac_check=0` is meant for **recovery only**. Without verification a wrong key can not be detected, and writing through a connection that was opened with a wrong key (for example by a WAL checkpoint) can destroy the database. Always work on a copy. A database whose first 16 bytes (salt) were damaged can be opened by providing `cipher_salt`; `hmac_check=0` is not required for that. The schemes `aes128cbc` and `aes256cbc` store no salt.
- With the check disabled, the reserved size of the database header is not verified either.

---

### PRAGMA *encrypt_temp_db*

The `PRAGMA encrypt_temp_db` forces the encryption of temporary databases and temporary files, regardless of the encryption status of the main database. It has the following syntax:

```sql
PRAGMA encrypt_temp_db [ = { 1 | on | yes | true } ];
```

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- By default this feature is disabled. The pragma can only be used to **enable** the feature; once enabled, it stays active until the connection is closed. Calling the pragma without a value returns the current state.
- Only temporary files created after the feature was enabled are encrypted. Therefore the pragma has to be executed before temporary files are created. See [Temporary Files]({{ site.baseurl }}{% link docs/architecture/arch_temp_files.md %}) for details.

---

### PRAGMA *rekey\_salt*

The `PRAGMA rekey_salt` requests a new random key salt for the next `PRAGMA rekey` (or `sqlite3_rekey()`) operation. It has the following syntax:

```sql
PRAGMA rekey_salt = { 1 | on | yes | true | 0 | off | no | false };
PRAGMA rekey_salt;
```

Using the value `1` (or `on`, `yes`, `true`) generates a new random salt, and returns it as a string of 32 hex digits. Using the value `0` (or `off`, `no`, `false`) removes a previously generated salt. Without a value the pragma returns the pending salt, if one exists.

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- Since version 2.7.0 the key salt is **not** changed on rekeying, unless a new salt is explicitly requested with this pragma.
- If the database is in WAL journal mode, the key salt can't be changed on rekeying (see [PRAGMA rekey](#pragma-rekey)).

---

### PRAGMA *mc\_aes\_info*, *mc\_aes\_backend\_info*, *mc\_aes\_backend*, *mc\_cpu\_info*, and *mc\_chacha20\_hwaccel*

These pragmas query or influence the use of hardware acceleration for the encryption algorithms. They are described in the section [Hardware Acceleration]({{ site.baseurl }}{% link docs/features/feat_hwaccel.md %}).

| PRAGMA | Description |
| :--- | :--- |
| `mc_aes_info` | Returns `hardware` or `software`, depending on whether the AES algorithms use hardware acceleration. |
| `mc_aes_backend_info` | Returns a comma-separated list of the AES backends that are available on the current system. The list is empty, if no cipher scheme using AES is part of the build. |
| `mc_aes_backend = { name \| auto }` | Selects the AES backend to be used; `auto` restores the automatic selection. Returns the name of the selected backend, or an error, if the backend is unknown or not available. |
| `mc_cpu_info` | Returns information about the capabilities of the CPU. |
| `mc_chacha20_hwaccel` | Selects the hardware acceleration option for the ChaCha20 algorithm. |

The option for ChaCha20 can also be given as URI parameter `mc_chacha20_hwaccel`.

---

### PRAGMA *memory_security*

The `PRAGMA memory_security` enables additional security measures by clearing memory allocations, before they are freed. This prevents leaking possibly sensitive information via unallocated memory.

```sql
PRAGMA memory_security = { 0 | NONE | 1 | FILL | 2 | LOCK };
```
where the value `0` or `NONE` stands for `false` or `disabled`, the value `1` or `FILL` stands for `true` or `enabled`, and the value `2` or `LOCK` additionally locks memory allocations (see below).

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The pragma is only available, if the feature was compiled in (compile time option `SQLITE3MC_SECURE_MEMORY=1`). Otherwise the pragma is simply a no-op.
- The value `LOCK` is only accepted, if the build was compiled with the symbol `SQLITE3MC_ENABLE_MEMLOCK`.
- Depending on the compile time option `SQLITE3MC_USE_RANDOM_FILL_MEMORY` the memory is cleared with zeros or random data.
- Other SQLite libraries like the **SQLCipher** library additionally lock memory allocations, so that they are not swapped from main memory to disk by the operating system. The idea is to prevent leaking possibly sensitive information via swap files. **SQLite3 Multiple Ciphers** does not offer this feature, because it would feign security that is actually not there. Typically an operating system does not track locking for memory chunks smaller than a page, but SQLite's memory allocations are often significantly smaller than a page. Therefore it is not guaranteed that several memory allocations within a page are really locked. Even locked memory is tpically written to disk if the operating system switches to hibernate state. This can't be prevented, unless hibernate state is disabled.

---

## PRAGMA statements for cipher configuration

Each cipher scheme has certain parameters which can be configured. Usually, just selecting a cipher scheme for database encryption should be enough, but if compatibility with other applications matters, it may be necessary to adjust some or all of the cipher parameters.

For each `PRAGMA` in the following sections it is noted to which cipher schemes it is applicable.

---

### PRAGMA *legacy*

**Applicable to:** [wxSQLite3: AES 128 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_aes128cbc.md %}),
[wxSQLite3: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256cbc.md %}),
[sqleet: ChaCha20]({{ site.baseurl }}{% link docs/ciphers/cipher_chacha20.md %}),
[SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %}),
[System.Data.SQLite: RC4]({{ site.baseurl }}{% link docs/ciphers/cipher_sds_rc4.md %})

The `PRAGMA legacy` defines the [_legacy_ mode]({{ site.baseurl }}{% link docs/ciphers/cipher_legacy_mode.md %}) for a cipher scheme. It has the following syntax:

```sql
PRAGMA legacy = { 0 | 1 ... };
```

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The value range of parameter `legacy` depends on the cipher scheme, although it is typically just a 0 / 1 decision. For the cipher scheme _SQLCipher_ the value is the SQLCipher version (1 to 4; 5 only in builds with `SQLITE3MC_ENABLE_SQLCIPHER5=1`, preliminary).
- This `PRAGMA` usually changes the default parameters according to the selected `legacy` version. If deviating parameter settings are required, they must be set **after** setting the `legacy` value.

---

### PRAGMA *legacy\_page\_size*

**Applicable to:**
[wxSQLite3: AES 128 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_aes128cbc.md %}),
[wxSQLite3: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256cbc.md %}),
[sqleet: ChaCha20]({{ site.baseurl }}{% link docs/ciphers/cipher_chacha20.md %}),
[SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %}),
[System.Data.SQLite: RC4]({{ site.baseurl }}{% link docs/ciphers/cipher_sds_rc4.md %})

The `PRAGMA legacy_page_size` specifies the database page size to be used in [_legacy_ mode]({{ site.baseurl }}{% link docs/ciphers/cipher_legacy_mode.md %}) for a cipher scheme. It has the following syntax:

```sql
PRAGMA legacy_page_size = { 0 | 512 | 1024 | ... 65536 };
```

In non-legacy mode the page size is detected automatically, but in _legacy_ mode it is necessary to specify the page size, if it deviates from the default page size. The default page size is 4096 bytes, but it can be desirable for some applications to use a larger page size for increased performance.

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- To adjust the page size, the pragma has to be executed before setting the encryption key.
- The value for `legacy_page_size` must be a power of two between 512 and 65536 inclusive.
- The value 0 corresponds to the default SQLite page size.
- With a non-default page size the pragma has to be given on **every** open, because SQLite starts with the default page size. This also applies to databases in WAL mode: the page size of encrypted WAL frames is taken from the WAL header.

---

### PRAGMA *kdf\_iter*

**Applicable to:**
[wxSQLite3: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256cbc.md %}),
[sqleet: ChaCha20]({{ site.baseurl }}{% link docs/ciphers/cipher_chacha20.md %}),
[SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %}),
[Ascon: Ascon-128 v1.2]({{ site.baseurl }}{% link docs/ciphers/cipher_ascon.md %}),
[AES-256-GCM]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %})

Most key derivation functions perform a certain number of iterations to strengthen the key and make it resistent to brute force and dictionary attacks. The `PRAGMA kdf_iter` statement can be used to increase or decrease the number of iterations used. It has the following syntax:

```sql
PRAGMA kdf_iter = { number-of-iterations };
```

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- If a non-default value is used on creating a database, the value must be set every time the database is opened.
- Reducing the number of iterations is strongly discouraged.
- For the cipher scheme [AES-256-GCM]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %}) the parameter is only used, if the key derivation function `pbkdf2-hmac-sha512` is selected.
- Up to version 2.6.1 the cipher scheme _aes256cbc_ accepted this parameter, but always used 4001 iterations. Since version 2.7.0 the given value is used.

---

### PRAGMA *fast\_kdf\_iter*

**Applicable to:**
[SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %})

The cipher scheme **SQLCipher** also performs a certain number of iterations for HMAC key derivation. The `PRAGMA fast_kdf_iter` statement can be used to increase or decrease the number of iterations used. It has the following syntax:

```sql
PRAGMA fast_kdf_iter = { number-of-iterations };
```

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- It is not recommended to modify this value.

---

### PRAGMA *hmac\_use*

**Applicable to:**
[SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %})

The cipher scheme **SQLCipher** allows to enable or disable the use of per-page HMACs. The `PRAGMA hmac_use` statement can be used to enable or disable the use of HMACs. It has the following syntax:

```sql
PRAGMA hmac_use = { 0 | 1 };
```

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- It is not recommended to modify this value.

---

### PRAGMA *hmac\_pgno*

**Applicable to:**
[SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %})

The cipher scheme **SQLCipher** uses the number of the current page to calculate the HMAC of that page. The `PRAGMA hmac_pgno` statement allows to modify in which endianess the page number should be used. It has the following syntax:

```sql
PRAGMA hmac_pgno = { 0 | 1 | 2 };
```
where the storage type is defined as
- 0 = native
- 1 = little endian
- 2 = big endian

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- It is not recommended to modify this value.

---

### PRAGMA *hmac\_salt\_mask*

**Applicable to:**
[SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %})

The cipher scheme **SQLCipher** uses a certain mask byte in calculating the HMAC salt. The `PRAGMA hmac_salt_mask` statement allows to modify the mask byte. It has the following syntax:

```sql
PRAGMA hmac_salt_mask = { 0 .. 255 };
```

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The mask byte can be specified as a hex value, e.g. `0x3a`).
- It is not recommended to modify this value.

---

### PRAGMA *kdf\_algorithm*

**Applicable to:**
[SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %})

The `PRAGMA kdf_algorithm` statement allows to modify hash algorithm used for key derivation. It has the following syntax:

```sql
PRAGMA kdf_algorithm = { 0 | 1 | 2 | sha1 | sha256 | sha512 };
```
where the value corresponds to the hash algorithm for key derivation function:
- 0 = SHA1
- 1 = SHA256
- 2 = SHA512

---

### PRAGMA *hmac\_algorithm*

**Applicable to:**
[SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %})

The `PRAGMA hmac_algorithm` statement allows to modify hash algorithm used for HMAC calculation. It has the following syntax:

```sql
PRAGMA hmac_algorithm = { 0 | 1 | 2 | sha1 | sha256 | sha512 };
```
where the value corresponds to the hash algorithm for HMAC calculation:
- 0 = SHA1
- 1 = SHA256
- 2 = SHA512

---

### PRAGMA *hmac\_algorithm\_compat*

**Applicable to:**
[SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %})

The original **SQLCipher** library derives the HMAC key with the hash algorithm of the key derivation function (see `kdf_algorithm`), independent of the algorithm used for the HMAC calculation. The `PRAGMA hmac_algorithm_compat` statement controls whether this behaviour is applied. It has the following syntax:

```sql
PRAGMA hmac_algorithm_compat = { 0 | 1 };
```

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The default is `1`, which is compatible with the original SQLCipher library. The value `0` restores the behaviour of **SQLite3 Multiple Ciphers** before version 1.9.0 (the HMAC key is derived using `hmac_algorithm`), which leads to databases that are incompatible with the original SQLCipher library, if `kdf_algorithm` and `hmac_algorithm` differ.
- It is not recommended to modify this value.
---

### PRAGMA *plaintext\_header\_size*

**Applicable to:**
[sqleet: ChaCha20]({{ site.baseurl }}{% link docs/ciphers/cipher_chacha20.md %}),
[SQLCipher: AES 256 Bit]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %}),
[Ascon]({{ site.baseurl }}{% link docs/ciphers/cipher_ascon.md %}),
[AEGIS]({{ site.baseurl }}{% link docs/ciphers/cipher_aegis.md %}),
[AES-256-GCM]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %})

The cipher scheme **SQLCipher** introduced a `PRAGMA` statement to keep the database header partially unencrypted in version 4. In the first place, it allows to overcome an issue with shared encrypted databases under _iOS_, when a database is operated in WAL mode. Such a database will be stored in a [shared container](https://developer.apple.com/library/archive/documentation/General/Conceptual/ExtensibilityPG/ExtensionScenarios.html). In this special case _iOS_ actually examines a database file to determine whether it is an SQLite database in WAL mode. If the database is in WAL mode, then _iOS_ extends [special privileges](https://developer.apple.com/library/content/technotes/tn2408/_index.html), allowing the application to maintain a file lock on the main database while it is in the background. However, if iOS can’t determine the file type from the database header, then iOS will kill the application process when it attempts to background with a file lock.

The `PRAGMA plaintext_header_size` allows to configure the cipher scheme to keep the database header partially unencrypted. It has the following syntax:

```sql
PRAGMA plaintext_header_size = { offset };
```
where the following restrictions apply to the offset (where encryption starts) depending on the cipher scheme:
- for _SQLCipher_ the value must be multiple of 16, i.e. 32
- for _sqleet_ (_ChaCha20_ in _legacy_ mode) any value within the allowed range can be used
- for _ChaCha20_ in _non-legacy_ mode as well as for _Ascon_, _AEGIS_, and _AES-256-GCM_ values in the range 1 to 23 will be interpreted as 24.

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The offset recommended by **SQLCipher** is currently 32. This value ensures that the important [SQLite header](https://www.sqlite.org/fileformat.html) segments are readable by iOS, i.e. the magic string "SQLite Format 3\0" and the database read/write version numbers indicating a database is operating in WAL journal mode (bytes at offsets 18 and 19). This will allow iOS to identify the file and will permit an application to background correctly without being killed.
- The drawback of this approach is that the cipher salt used for the key derivation can't be stored in the database header any longer. Therefore it is necessary to retrieve the cipher salt on creating a new database, and to specify the salt on opening an existing database. The cipher salt can be retrieved with the function `sqlite3mc_codec_data` using parameter `cipher_salt`, and has to be supplied on opening a database via the database URI parameter `cipher_salt`.

---

### PRAGMA *tcost*

**Applicable to:**
[AEGIS]({{ site.baseurl }}{% link docs/ciphers/cipher_aegis.md %}),
[AES-256-GCM]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %})

The `PRAGMA tcost` statement allows to specify the _number of iterations_ used to derive the key material with the _Argon2id_ function. It has the following syntax:

```sql
PRAGMA tcost = { 1 | 2 ... };
```

---

### PRAGMA *mcost*

**Applicable to:**
[AEGIS]({{ site.baseurl }}{% link docs/ciphers/cipher_aegis.md %}),
[AES-256-GCM]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %})

The `PRAGMA mcost` statement allows to specify the _amount of memory_ used to derive the key material with the _Argon2id_ function. The amount is specified as the _number of **kB** memory blocks_. It has the following syntax:

```sql
PRAGMA mcost = { 8 | 9 ... };
```
The minimum value is 8. Additionally, _Argon2_ requires `mcost >= 8 * pcost`; this combined constraint is checked when the key is derived, not when the individual parameter is set. For example, specifying a value of `1024x1024` = `1048576` requests _1 GB_ of memory to be used for deriving the key material.

---

### PRAGMA *pcost*

**Applicable to:**
[AEGIS]({{ site.baseurl }}{% link docs/ciphers/cipher_aegis.md %}),
[AES-256-GCM]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %})

The `PRAGMA pcost` statement allows to modify the _parallelism_ aka _the number of threads_ used to derive the key material with the _Argon2id_ function. It has the following syntax:

```sql
PRAGMA pcost = { 1 | 2 ... };
```

---

### PRAGMA *revision*

**Applicable to:**
[Ascon]({{ site.baseurl }}{% link docs/ciphers/cipher_ascon.md %}),
[AEGIS]({{ site.baseurl }}{% link docs/ciphers/cipher_aegis.md %})

The `PRAGMA revision` statement selects the format revision of page 1. With revision 1 the unencrypted header bytes of page 1 are covered by the authentication tag. It has the following syntax:

```sql
PRAGMA revision = { 0 | 1 };
```

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The default is 0. The revision is not stored in the database file and is not detected automatically; it has to be given each time the database is opened (before the key is set). With a wrong setting the database can't be opened ("file is not a database").
- An existing database can be converted in both directions by setting the new revision after the key and executing `PRAGMA rekey`. See [AEGIS]({{ site.baseurl }}{% link docs/ciphers/cipher_aegis.md %}#authentication-of-the-unencrypted-header-bytes-parameter-revision) for details.

---

### PRAGMA *algorithm*

**Applicable to:**
[AEGIS]({{ site.baseurl }}{% link docs/ciphers/cipher_aegis.md %}),
[AES-256-GCM]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %})

The `PRAGMA algorithm` statement allows to modify the algorithm variant used for encryption. The possible values depend on the cipher scheme.

For the cipher scheme _AEGIS_ it has the following syntax:

```sql
PRAGMA algorithm = { 1 | 'aegis-128l' | 2 | 'aegis-128x2' | 3 | 'aegis-128x4' |
                     4 | 'aegis-256'  | 5 | 'aegis-256x2' | 6 | 'aegis-256x4' };
```
where the value corresponds to the _AEGIS_ algorithm:
- 1 = `aegis-128l`
- 2 = `aegis-128x2`
- 3 = `aegis-128x4`
- 4 = `aegis-256`
- 5 = `aegis-256x2`
- 6 = `aegis-256x4`

For the cipher scheme _AES-256-GCM_ it has the following syntax:

```sql
PRAGMA algorithm = { 1 | 'aes-256-gcm-siv' | 2 | 'xaes-256-gcm' };
```
where the value corresponds to the _AES-256-GCM_ algorithm:
- 1 = `aes-256-gcm-siv`
- 2 = `xaes-256-gcm`

Note
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The `PRAGMA algorithm` applies to the cipher scheme that is currently selected (see [PRAGMA cipher](#pragma-cipher)). Querying the value returns the name of the algorithm.

---

### PRAGMA *kdf*

**Applicable to:**
[AES-256-GCM]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %})

The `PRAGMA kdf` statement allows to select the key derivation function. It has the following syntax:

```sql
PRAGMA kdf = { 1 | 'argon2id' | 2 | 'pbkdf2-hmac-sha512' };
```
where the value corresponds to the key derivation function:
- 1 = `argon2id` (parameters `tcost`, `mcost`, `pcost`)
- 2 = `pbkdf2-hmac-sha512` (parameter `kdf_iter`)
