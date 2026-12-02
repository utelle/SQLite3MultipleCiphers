# SQLite3MultipleCiphers

The project **SQLite3 Multiple Ciphers** implements an encryption extension for [SQLite](https://www.sqlite.org) with support for multiple ciphers. In the past the encryption extension was bundled with the project [wxSQLite3](https://github.com/utelle/wxsqlite3), which provides a thin SQLite3 database wrapper for [wxWidgets](https://www.wxwidgets.org/).

In the course of time several developers had asked for a stand-alone version of the _wxSQLite3 encryption extension_. Originally it was planned to undertake the separation process already in 2019, but due to personal matters it had to be postponed for several months. However, maybe that wasn't that bad after all, because there were changes to the public SQLite code on Feb 7, 2020: [“Simplify the code by removing the unsupported and undocumented SQLITE_HAS_CODEC compile-time option”](https://www.sqlite.org/src/timeline?c=5a877221ce90e752). These changes took effect with the release of SQLite version 3.32.0 on May 22, 2020. As a consequence, all SQLite encryption extensions out there will not be able to easily support SQLite version 3.32.0 and later.

In late February 2020 work started on a new implementation of a SQLite encryption extension that will be able to support SQLite 3.32.0 and later. The new approach is based on [SQLite's VFS feature](https://www.sqlite.org/vfs.html). This approach has its pros and cons. On the one hand, the code is less closely coupled with SQLite itself; on the other hand, access to SQLite's internal data structures is more complex.

The code was mainly developed under Windows, but was tested under Linux as well. At the moment no major issues are known.

## Version information

- 2.8.0 - *Upcoming (planned for first half of December 2026)*
  > **Note:** Version 2.8.0 has not been released yet. The current repository trunk is a development snapshot and is **not recommended for production use**. For production, please use the latest official release, [2.7.1](https://github.com/utelle/SQLite3MultipleCiphers/releases/tag/v2.7.1).

  - Added convenience method to specify cipher configuration parameters in `PRAGMA cipher`
  - Added new modern AEAD cipher scheme `aes256gcm`
  - Added preliminary support for SQLCipher 5 (currently in [beta phase](https://www.zetetic.net/blog/2026/10/22/sqlcipher-5.0.0-beta.1/)) - **DO NOT USE FOR PRODUCTION!**
  - Revised AES implementations with improved performance
  - Updated `libaegis` code to version 0.10.7 (improved performance on machines without AES hardware support)

For details and further version information please consult the [CHANGELOG](CHANGELOG.md).

## How to participate and/or contribute

**Help in testing and discussing further development will be _highly_ appreciated**. Please use the [issue tracker](https://github.com/utelle/SQLite3MultipleCiphers/issues) to give feedback, report problems, or to discuss ideas.

Before opening a pull request, please read our [Contributing Guidelines](CONTRIBUTING.md).

PRs that do not include a verifiable problem statement or human-validated changes may be closed without review.

## Documentation

Documentation of the currently supported cipher schemes and the C and SQL interfaces is provided on the [SQLite3 Multiple Ciphers website](https://utelle.github.io/SQLite3MultipleCiphers/).

Documentation on how to build the extension can be found on the page [SQLite3 Multiple Ciphers Installation](https://utelle.github.io/SQLite3MultipleCiphers/docs/installation/install_overview/).

## License

**SQLite3 Multiple Ciphers** is distributed under the [MIT License](LICENSE).
The package contains code of third-party projects (among others _libsodium_, _libaegis_, _ascon-c_, _Argon2_, _BearSSL_, _miniz_); their copyright notices and licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), the license texts are collected in the directory [licenses](licenses).

## Sponsors/Supporters

<a href="https://signpath.io" title="SignPath"><img src="signpath-logo.svg" width="200"></a>

**Free code signing on Windows provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org)**

---

[![JetBrains logo.](https://resources.jetbrains.com/storage/products/company/brand/logos/jetbrains.svg)](https://jb.gg/OpenSourceSupport) supports this project (and directly dependent projects like [wxSQLite3](https://github.com/utelle/wxsqlite3), [apsw-sqlite3mc](https://github.com/utelle/apsw-sqlite3mc), and [SQLite3MultipleCiphers-NuGet](https://github.com/utelle/SQLite3MultipleCiphers-NuGet)) by providing free [CLion](https://www.jetbrains.com/clion/) licenses. This helps to better maintain the project for different platforms.

## Support further development

[![Donate for SQLite3 Multiple Ciphers via PayPal](https://www.paypalobjects.com/de_DE/i/btn/x-click-but04.gif)](https://www.paypal.com/donate/?hosted_button_id=3JC9PMMH8X7UN) If you find **SQLite3 Multiple Ciphers** useful and would like to support the further development of this project, you may make a **donation** by clicking on the button on the left.
