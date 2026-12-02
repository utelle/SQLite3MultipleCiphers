---
layout: default
title: "Ascon: Ascon-128 v1.2"
parent: Supported Ciphers
nav_order: 6
---
## <a name="cipher_ascon128"/>Ascon: Ascon-128 v1.2

[**Ascon**](https://ascon.iaik.tugraz.at/) is a family of [authenticated encryption](https://en.wikipedia.org/wiki/Authenticated_encryption) and [hashing](https://en.wikipedia.org/wiki/Cryptographic_hash_function) algorithms designed to be lightweight and easy to implement, even with added countermeasures against side-channel attacks. _Ascon_ has been [selected as new standard](https://csrc.nist.gov/News/2023/lightweight-cryptography-nist-selects-ascon) for [lightweight cryptography](https://csrc.nist.gov/projects/lightweight-cryptography) in the [NIST Lightweight Cryptography competition (2019–2023)](https://csrc.nist.gov/projects/lightweight-cryptography/finalists).

The _Ascon-128_ implementation used in _SQLite3 Multiple Ciphers_ is based on the [Ascon reference implementation](https://github.com/ascon/ascon-c) and its variants optimized for 32- resp. 64-bit architectures - with minor modifications of the API for the use in this project.

The encryption key is derived from the passphrase using a random salt (stored in the first 16 bytes of the database file) and the (not yet) standardized PBKDF2 algorithm with an Ascon-derived hash function. The implementation of this PBKDF2 function is based on the information contained in the paper [_Additional Modes for Ascon, Version 1.1_](https://eprint.iacr.org/2023/391) by _Rhys Weatherley_.

One-time keys per database page are derived from the encryption key, the page number, and a 16 bytes nonce. Additionally, the _Ascon_ cipher provides a 16 bytes authentication tag per database page. Therefore this cipher requires 32 reserved bytes per database page.

The following table lists all parameters related to this cipher that can be set before activating database encryption.

| Parameter | Default | Min   | Max   | Description |
| :---      | :---:   | :---: | :---: | :---        |
| `kdf_iter` | 64007 | 1 | | Number of iterations for the key derivation function |
| `plaintext_header_size` | 0 | 0 | 100 | Size of plaintext database header<br/>(see note) |
| `revision` | 0 | 0 | 1 | Format revision of page 1 (see below) |

**Note**
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- If the _plaintext_header_size_ is > 0, then values between 1 and 23 will be interpreted as 24.

### Authentication of the unencrypted header bytes (parameter `revision`)

The database header bytes 16 to 23 (page size, file format version numbers, number of reserved bytes per page, ...) are not encrypted - and with `plaintext_header_size` > 0 a larger part of the header isn't encrypted either - because SQLite needs them before the encryption extension gets a chance to decrypt anything. The parameter `revision` selects, whether these bytes are protected against modification by the authentication tag of page 1:

| Revision | Description |
| :---: | :--- |
| 0 | Original format (**default**). The additional data of the authentication tag is empty for all pages. The unencrypted header bytes of page 1 are **not** authenticated; a modification of these bytes (for example the file format version numbers that select the journal mode, or - with a larger plaintext header - the `user_version`) is not detected. |
| 1 | The unencrypted header bytes of page 1 (file bytes 16 up to the beginning of the encrypted area) are authenticated as _additional data_, in the same way as for the cipher scheme [AES-256-GCM]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %}). A modification is detected on reading page 1, and the database is rejected as _"file is not a database"_. All other pages are not affected. |

**Notes**
{: .label .label-red .ml-0 .mb-1 .mt-2 }
- The revision is **not** stored in the database file. A database that was written with `revision=1` must be opened with `revision=1`; with the wrong setting page 1 can't be authenticated, and the database can't be opened. For this reason the revision is not detected automatically: accepting both variants would defeat the protection. The situation is the same as for the parameter `legacy` of the cipher scheme _SQLCipher_.
- The revision can be set with `PRAGMA revision`, as URI parameter `revision`, in the cipher specification list of `PRAGMA cipher`, or with the functions `sqlite3mc_config()`.
- An existing database is converted to another revision by rekeying it. The key can stay the same, but the _new_ revision has to be set after the key was applied and before `PRAGMA rekey` is executed; the conversion works in both directions.

<span class="label label-green">Example:</span> Convert an existing database to revision 1

```sql
PRAGMA cipher = 'ascon128';
PRAGMA key = '<passphrase>';
PRAGMA revision = 1;
PRAGMA rekey = '<passphrase>';
```

Afterwards the database is opened like this:

```sql
PRAGMA cipher = 'ascon128';
PRAGMA revision = 1;
PRAGMA key = '<passphrase>';
```
