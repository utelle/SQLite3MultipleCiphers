---
layout: default
title: Cipher configuration
nav_order: 6
has_children: true
---
# Cipher configuration
{: .no_toc }

This chapter describes the options how database encryption can be enabled and configured.

Depending on the programming environment different methods can be used to access the _SQLite encryption extension_:

- From applications via a **C Interface**,
- From SQL scripts via an **SQL Interface**, which consists of
  - **`PRAGMA` statements** (the preferred way), and
  - **SQL functions** (mainly kept for compatibility with older versions), or
- On opening a database file via **URI parameters**

The following sections describe the available methods in detail. This page gives an overview, and describes the concepts shared by all methods.

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## Configuration methods at a glance

| Task | C interface | `PRAGMA` | SQL function | URI parameter |
| :--- | :--- | :--- | :--- | :--- |
| Set the passphrase or the raw key | [`sqlite3_key()`]({{ site.baseurl }}{% link docs/configuration/config_capi.md %}#config_key), [`sqlite3_key_v2()`]({{ site.baseurl }}{% link docs/configuration/config_capi.md %}#config_key) | [`key`]({{ site.baseurl }}{% link docs/configuration/config_sql_pragmas.md %}#pragma-key), `hexkey` | – (but `ATTACH ... KEY`) | `key`, `hexkey`, `textkey` |
| Change or remove the key | [`sqlite3_rekey()`]({{ site.baseurl }}{% link docs/configuration/config_capi.md %}#config_rekey), `sqlite3_rekey_v2()` | [`rekey`]({{ site.baseurl }}{% link docs/configuration/config_sql_pragmas.md %}#pragma-rekey), `hexrekey` | – | – |
| Select the cipher scheme | [`sqlite3mc_config()`]({{ site.baseurl }}{% link docs/configuration/config_capi.md %}#config_general) (parameter `cipher`) | [`cipher`]({{ site.baseurl }}{% link docs/configuration/config_sql_pragmas.md %}#pragma-cipher) | [`sqlite3mc_config('cipher', ...)`]({{ site.baseurl }}{% link docs/configuration/config_sql_functions.md %}) | `cipher` |
| Set cipher parameters | [`sqlite3mc_config_cipher()`]({{ site.baseurl }}{% link docs/configuration/config_capi.md %}#config_cipher) | one `PRAGMA` per parameter, or a [parameter list]({{ site.baseurl }}{% link docs/configuration/config_sql_pragmas.md %}#pragma-cipher) in `PRAGMA cipher` | [`sqlite3mc_config(cipher, param, value)`]({{ site.baseurl }}{% link docs/configuration/config_sql_functions.md %}) | `<parameter name>=<value>` |
| Set general parameters (`hmac_check`, `encrypt_temp_db`) | `sqlite3mc_config()` | `PRAGMA <parameter>` | `sqlite3mc_config(param, value)` | `<parameter name>=<value>` |
| Retrieve the cipher salt | [`sqlite3mc_codec_data()`]({{ site.baseurl }}{% link docs/configuration/config_capi.md %}#config_codec_data) | `cipher_salt` | [`sqlite3mc_codec_data()`]({{ site.baseurl }}{% link docs/configuration/config_sql_functions.md %}#sql_codec_data) | – (the salt can be _given_ via `cipher_salt`) |
| Register a cipher scheme | [`sqlite3mc_register_cipher()`]({{ site.baseurl }}{% link docs/configuration/config_capi.md %}#cipher_register) | – | – | – |

The parameters of the individual cipher schemes (names, default values, value ranges) are described in the [overview of cipher parameters]({{ site.baseurl }}{% link docs/ciphers/cipher_parameters.md %}) and on the pages of the individual [cipher schemes]({{ site.baseurl }}{% link docs/ciphers/cipher_overview.md %}).

---

## Configuration sequence

Independent of the method used, encryption is configured in up to 3 steps. The order matters:

1. _Optionally_ select the cipher scheme (only required, if a non-default cipher scheme should be used).
2. _Optionally_ set cipher parameters (only required, if the cipher scheme should be used with non-default parameter values, for example, to access a database created by another application).
3. Set the key. This step activates the encryption. It is always required.

The key and all cipher configuration parameters have to be set before any SQL statement is executed on the database. Setting a key does not verify it: the key is only used on the next access to the database. To check whether the key was correct, execute a simple query like `SELECT * FROM sqlite_master;`.

<span class="label label-green">Example</span> The same configuration with the different methods

```c
/* C API */
sqlite3_open("file.db", &db);
sqlite3mc_config(db, "cipher", sqlite3mc_cipher_index("sqlcipher"));
sqlite3mc_config_cipher(db, "sqlcipher", "legacy", 4);
sqlite3_key(db, "passphrase", 10);
```

```sql
-- PRAGMA statements
PRAGMA cipher = 'sqlcipher';
PRAGMA legacy = 4;
PRAGMA key = 'passphrase';

-- PRAGMA statements, with cipher parameters given in a list
PRAGMA cipher = 'sqlcipher{legacy=4}';
PRAGMA key = 'passphrase';
```

```
-- URI file name
file:file.db?cipher=sqlcipher&legacy=4&key=passphrase
```

---

## Parameter values

Every parameter exists in 4 variants, which are called _slots_:

| Slot | Description |
| :--- | :--- |
| _current_ (also called _transient_) | The value that is used for the **next** key setup (`key`, `rekey`). After the key was set, the current values are replaced by the default values again. |
| _default_ | The value that is used for the entire lifetime of the database connection, unless it is overridden by a current value. The initial default values are the compile-time defaults. Setting the default value also sets the current value. |
| _min_ | The lower bound of the valid value range. Read only. |
| _max_ | The upper bound of the valid value range. Read only. |

The configuration is stored per database connection. A change of a parameter never affects other connections. The tables of the built-in default values of the process can be read (with `db` set to `NULL` in the C interface), but not changed.

How the methods address the slots:

| Method | Slot |
| :--- | :--- |
| C interface and SQL functions | Without prefix: _current_. With the prefix `default:`, `min:` or `max:` in front of the parameter name: _default_, _min_ or _max_. |
| `PRAGMA` | On the main database (no schema name, or `main`): _default_ and _current_ value are set. On any other schema (`temp`, or the name of an attached database): only the _current_ value is set. |
| URI parameter | On opening the main database: _default_ and _current_ value are set. On attaching a database: only the _current_ value is set. |

Some parameters have additional restrictions:

- `hmac_check`: The default value can not be changed; a change of the default value changes the current value only.
- `encrypt_temp_db`: The value can only be switched **on**.

Notes
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- Several values can be given as a name instead of a number, for example, `algorithm='aegis-256x2'` for the cipher scheme [AEGIS]({{ site.baseurl }}{% link docs/ciphers/cipher_aegis.md %}), or `kdf_algorithm=sha512` for [SQLCipher]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %}). The names are listed in the [cipher parameter overview]({{ site.baseurl }}{% link docs/ciphers/cipher_parameters.md %}). Integer values can be given as decimal numbers or as hexadecimal numbers prefixed with `0x` in all textual interfaces (`PRAGMA`, SQL function, URI).
- Integer values are checked against the valid range of the parameter (as 64-bit values, so that oversized values are rejected instead of wrapping around).
- Configuration changes can not be rolled back. It is strongly recommended to **avoid** executing statements for the configuration of the encryption extension within a transaction.

---

## Handling of invalid configuration requests

The behaviour in case of an invalid configuration request depends on the method:

| Method | Unknown cipher scheme | Unknown parameter | Invalid or rejected value |
| :--- | :--- | :--- | :--- |
| C interface | `-1` is returned | `-1` is returned | The unchanged value is returned. A warning is written to the SQLite error log (`SQLITE_WARNING`). |
| `PRAGMA` | Error | The `PRAGMA` is unknown, and therefore ignored by SQLite | Out-of-range values: the unchanged value is returned, and a warning is logged. Malformed values: error. Exception: for parameters with names (like `algorithm`) a malformed value is treated like an out-of-range value. |
| SQL function | Error `Cipher name not found` | Error | Error with a message describing the problem. NULL arguments yield NULL. |
| URI parameter | – (an unknown cipher in the parameter `cipher` makes opening the database fail) | Ignored | A warning is logged, and the value is ignored. Exception: an invalid value of the parameter `cipher` makes opening the database fail. |

The list syntax of `PRAGMA cipher` checks the whole list **before** anything is changed. Either all values are applied, or none.

---

## Raw key material

Normally the key is derived from a passphrase. If the application already has a key (and optionally a salt), the key derivation can be bypassed by specifying _raw key material_. The notation is described in the section [Key handling]({{ site.baseurl }}{% link docs/configuration/config_sql_pragmas.md %}#key-handling) of the `PRAGMA` chapter, but it can be used with the key functions of the C interface and with the URI key parameters in the same way.
