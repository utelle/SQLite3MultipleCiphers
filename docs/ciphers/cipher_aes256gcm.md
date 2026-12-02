---
layout: default
title: "AES-256-GCM"
parent: Supported Ciphers
nav_order: 8
---
## <a name="cipher_aes256gcm"/>AES-256-GCM: AES 256 Bit with Galois/Counter Mode

The cipher scheme `aes256gcm` encrypts database pages with [AES](https://en.wikipedia.org/wiki/Advanced_Encryption_Standard) (256 bit key) in an _authenticated encryption with associated data_ ([AEAD](https://en.wikipedia.org/wiki/Authenticated_encryption)) mode based on the [Galois/Counter Mode](https://en.wikipedia.org/wiki/Galois/Counter_Mode) (GCM). In contrast to the cipher schemes `aes128cbc`, `aes256cbc`, and `sqlcipher` (versions 1 to 4), which use the AES block cipher in CBC mode, the integrity of every page is protected by an authentication tag that is a direct part of the AEAD algorithm; no separate HMAC calculation is required.

Two AEAD algorithms are available and can be selected via the parameter `algorithm`:

| Index | Name | Standard | Nonce | Description |
| :---: | :--- | :--- | :---: | :--- |
| 1 | `aes-256-gcm-siv` | [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452) | 12 bytes | AES-GCM-SIV is a _nonce misuse-resistant_ AEAD algorithm (**default**). Even if a nonce were used twice with the same key, an attacker would only learn whether the two plaintexts are identical. |
| 2 | `xaes-256-gcm` | [XAES-256-GCM](https://c2sp.org/XAES-256-GCM) | 24 bytes | Extension of AES-256-GCM to a 192 bit nonce. This is the algorithm used by SQLCipher version 5. |

The encryption key is derived from the passphrase using a random salt (stored in the first 16 bytes of the database file) and one of the following _key derivation functions_, selected via the parameter `kdf`:

| Index | Name | Parameters | Description |
| :---: | :--- | :--- | :--- |
| 1 | `argon2id` | `tcost`, `mcost`, `pcost` | [Argon2id](https://en.wikipedia.org/wiki/Argon2) (**default**) |
| 2 | `pbkdf2-hmac-sha512` | `kdf_iter` | [PBKDF2](https://en.wikipedia.org/wiki/PBKDF2) with an SHA512 hash function |

The page-specific data is protected in the following way:

- A random nonce is generated for every write of a database page.
- The page number (4 bytes, big endian) is used as _additional authenticated data_. Therefore pages can not be swapped unnoticed.
- For page 1 the unencrypted header bytes behind the key salt (file bytes 16 up to the beginning of the encrypted area; with a [plaintext header]({{ site.baseurl }}{% link docs/ciphers/cipher_plaintext_header.md %}) this is a larger range) are part of the _additional authenticated data_, too. A modification of these bytes is detected when page 1 is read. The cipher schemes _AEGIS_ and _Ascon_ offer the same protection with the parameter `revision`.
- The nonce and the 16 bytes authentication tag are stored in the reserved area at the end of the page. Therefore this cipher requires **28 reserved bytes** per database page for `aes-256-gcm-siv`, and **40 reserved bytes** for `xaes-256-gcm`.
- As with the other cipher schemes of _SQLite3 Multiple Ciphers_, bytes 16 to 23 of the first page are not encrypted, unless a [plaintext header]({{ site.baseurl }}{% link docs/ciphers/cipher_plaintext_header.md %}) of a larger size is configured.

The following table lists all parameters related to this cipher that can be set before activating database encryption.

| Parameter | Default | Min | Max | Description |
| :--- | :---: | :---: | :---: | :--- |
| `kdf` | 1 | 1 | 2 | Key derivation function<br/>1 = `argon2id`, 2 = `pbkdf2-hmac-sha512` |
| `tcost` | 2 | 1 | | Number of iterations for the key derivation with Argon2id |
| `mcost` | 19456 | 8 | | Amount of memory in kB for the key derivation with Argon2id |
| `pcost` | 1 | 1 | | Parallelism, number of lanes for the key derivation with Argon2id |
| `kdf_iter` | 256000 | 1 | | Number of iterations for the key derivation with PBKDF2 |
| `algorithm` | 1 | 1 | 2 | AEAD algorithm used for page encryption<br/>1 = `aes-256-gcm-siv`, 2 = `xaes-256-gcm` |
| `plaintext_header_size` | 0 | 0 | 100 | Size of plaintext database header<br/>(see note) |

**Notes**
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The parameters `tcost`, `mcost`, and `pcost` are only used if `kdf` is set to `argon2id`; the parameter `kdf_iter` is only used if `kdf` is set to `pbkdf2-hmac-sha512`.
- _Argon2_ requires `mcost >= 8 * pcost`. This combined constraint is checked when the key is derived. If _Argon2_ rejects the parameters, setting the key fails with an error.
- Each combination of parameter values leads to different encryption and authentication tag values. If databases need to be compatible across different platforms and devices, the parameter values should be chosen with care. In particular, a high value of `mcost` can lead to problems on devices with limited memory.
- When specifying the parameters `kdf` and `algorithm` via `PRAGMA`, as an URI parameter, or in a cipher specification list, the value can be given as a _number_ or as a _string_ according to the above tables.
- The cipher scheme has no _legacy_ mode.
- If the _plaintext_header_size_ is > 0, then values between 1 and 23 will be interpreted as 24.
- Before decrypting the first page, the reserved size stored in the database header (offset 20) is compared with the number of reserved bytes required by the cipher scheme. If they differ, the database is rejected with the error code `SQLITE_NOTADB`, unless the recovery mode (`hmac_check=0`) is active.
- All AES operations make use of hardware acceleration, if the CPU supports it (see [Hardware Acceleration]({{ site.baseurl }}{% link docs/features/feat_hwaccel.md %})); otherwise a software implementation is used. The result of the encryption is identical in both cases.

<span class="label label-green">Example:</span> Setup for the _AES-256-GCM_ cipher scheme with the algorithm `xaes-256-gcm` and a PBKDF2 key derivation

```sql
PRAGMA cipher = 'aes256gcm';
PRAGMA algorithm = 'xaes-256-gcm';
PRAGMA kdf = 'pbkdf2-hmac-sha512';
PRAGMA key = '<passphrase>';
```

Or, in a single statement, specifying the parameters as part of the cipher name:

```sql
PRAGMA cipher = 'aes256gcm{algorithm=xaes-256-gcm,kdf=pbkdf2-hmac-sha512}';
PRAGMA key = '<passphrase>';
```

<span class="label label-green">Example:</span> Selecting the cipher scheme via URI parameters

```
file:databasefile?cipher=aes256gcm&algorithm=xaes-256-gcm&key=<passphrase>
```

### Build options

The preprocessor symbol `CODEC_TYPE` can be set to `CODEC_TYPE_AES256GCM` (value `8`) to make `aes256gcm` the default cipher scheme. The cipher scheme can be excluded from a build by defining `HAVE_CIPHER_AES256GCM=0`.
