---
layout: default
title: Supported Ciphers
nav_order: 5
has_children: true
---
# Supported Ciphers

**SQLite3 Multiple Ciphers** currently supports **8** cipher schemes. The cipher schemes of 4 _Open Source_ projects that provide SQLite database encryption are supported:

- [wxSQLite3](https://github.com/utelle/wxsqlite3)
- [sqleet](https://github.com/resilar/sqleet)
- [SQLCipher](https://www.zetetic.net/sqlcipher/)
- [System.Data.SQLite](http://system.data.sqlite.org)

Additionally, the following cipher schemes based on modern _authenticated encryption with associated data_ ([AEAD](https://www.ietf.org/archive/id/draft-irtf-cfrg-aead-properties-03.html)) algorithms are supported:

- [Ascon](https://ascon.iaik.tugraz.at/) (Lightweight Authenticated Encryption & Hashing)
- [AEGIS](https://cfrg.github.io/draft-irtf-cfrg-aegis-aead/draft-irtf-cfrg-aegis-aead.html) (Family of Authenticated Encryption Algorithms)
- [AES-256-GCM](https://en.wikipedia.org/wiki/Galois/Counter_Mode) (AES 256 Bit in Galois/Counter Mode, with the algorithms AES-GCM-SIV and XAES-256-GCM)

The implementation of the cipher schemes of **wxSQLite3**, **SQLCipher**, and **System.Data.SQLite** is based on code from project [wxSQLite3](https://github.com/utelle/wxsqlite3); the implementation of the cipher scheme **sqleet** uses (slightly modified) code from the project [sqleet](https://github.com/resilar/sqleet). There is no direct dependency on external projects. The project [wxSQLite3](https://github.com/utelle/wxsqlite3) will use the **SQLite3 Multiple Ciphers** implementation in future versions (starting with version 5).

## Cipher schemes at a glance

| Cipher name | Description | Page integrity | Key derivation | Reserved bytes per page | Remarks |
| :--- | :--- | :--- | :--- | :---: | :--- |
| [`aes128cbc`]({{ site.baseurl }}{% link docs/ciphers/cipher_aes128cbc.md %}) | wxSQLite3: AES 128 Bit CBC | none | MD5/RC4 (PDF specification) | 0 | for compatibility with older applications only |
| [`aes256cbc`]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256cbc.md %}) | wxSQLite3: AES 256 Bit CBC | none | SHA256 | 0 | for compatibility with older applications only |
| [`chacha20`]({{ site.baseurl }}{% link docs/ciphers/cipher_chacha20.md %}) | sqleet: ChaCha20-Poly1305 | Poly1305 tag | PBKDF2 (SHA256) | 32 | **default** |
| [`sqlcipher`]({{ site.baseurl }}{% link docs/ciphers/cipher_sqlcipher.md %}) | SQLCipher: AES 256 Bit CBC | HMAC (SHA1/SHA256/SHA512)<br/>version 5: GCM tag | PBKDF2 (SHA1/SHA256/SHA512) | 16 to 80<br/>version 5: 48 | for compatibility with SQLCipher; version 5 support is optional (build symbol) and preliminary |
| [`rc4`]({{ site.baseurl }}{% link docs/ciphers/cipher_sds_rc4.md %}) | System.Data.SQLite: RC4 | none | SHA1 | 0 | for compatibility only; use for new applications is **strongly discouraged** |
| [`ascon128`]({{ site.baseurl }}{% link docs/ciphers/cipher_ascon.md %}) | Ascon-128 v1.2 | Ascon tag | PBKDF2 (Ascon hash) | 32 | |
| [`aegis`]({{ site.baseurl }}{% link docs/ciphers/cipher_aegis.md %}) | AEGIS family | AEGIS tag | Argon2id | 48 or 64, depending on the variant | |
| [`aes256gcm`]({{ site.baseurl }}{% link docs/ciphers/cipher_aes256gcm.md %}) | AES-256-GCM (AES-GCM-SIV or XAES-256-GCM) | GCM tag | Argon2id or PBKDF2 (SHA512) | 28 or 40, depending on the algorithm | new in the next release |

The cipher names in the second column are the identifiers that have to be used to select a cipher scheme, for example in `PRAGMA cipher` or in the URI parameter `cipher`. The default cipher scheme can be changed at compile time (see [Default settings]({{ site.baseurl }}{% link docs/installation/install_overview.md %}#default-settings)).

The cipher schemes `aes128cbc`, `aes256cbc`, and `rc4` do not authenticate the database pages. Therefore they can neither detect tampering nor reliably detect a wrong key.

## Further topics

The following sections describe the supported cipher schemes in a bit more detail. Besides the individual schemes the following topics are covered:

- [Cipher parameters]({{ site.baseurl }}{% link docs/ciphers/cipher_parameters.md %}): Overview of all configuration parameters of all cipher schemes.
- [Legacy cipher modes]({{ site.baseurl }}{% link docs/ciphers/cipher_legacy_mode.md %}): Special attention should be payed to the section about _legacy_ modes. While _legacy_ encryption modes from the above mentioned projects is supported, the default of **SQLite3 Multiple Ciphers** is to use _non-legacy_ modes, which increase compatibility with SQLite itself.
- [Plaintext header]({{ site.baseurl }}{% link docs/ciphers/cipher_plaintext_header.md %}): Leaving the database header unencrypted (for example for iOS shared containers).
- [Dynamic cipher schemes]({{ site.baseurl }}{% link docs/ciphers/cipher_dynamic.md %}): Registering additional cipher schemes at runtime.
