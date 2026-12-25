# Changelog

## 0.1.0 (2026-12-25)


### ⚠ BREAKING CHANGES

* **cli:** ReaderLimits gains max_plugin_stream (from_values and values take 8), Error gains Plugin, and ArchiveReader's Debug output changes.
* **plugin:** lysis_spawn::command takes a working folder, and on Windows lysis_spawn::Child and Command replace the standard library's.
* **plugin:** PluginLimits has a new field, sandbox; plugins must be statically linked on Linux; a plugin runs only with the sandbox off on systems without one.
* **trust:** check plugin timestamps and CRLs (step 4c2) ([#26](https://github.com/blytkerchan/rs-lysis/issues/26))
* **plugin:** accept plugins by their signed manifests, and run only accepted ones ([#25](https://github.com/blytkerchan/rs-lysis/issues/25))
* **format:** each manifest names the digest of the manifest before it ([#22](https://github.com/blytkerchan/rs-lysis/issues/22))
* **format:** name plugin steps by their index in the manifest's table ([#21](https://github.com/blytkerchan/rs-lysis/issues/21))

### Features

* bind the header, check the manifest chain and allow a hash per digest ([1372e16](https://github.com/blytkerchan/rs-lysis/commit/1372e169ac9fdbfba87c2017ce649701c3771d11))
* bind the header, check the manifest chain and allow a hash per digest ([24ea79e](https://github.com/blytkerchan/rs-lysis/commit/24ea79e6b481e251c3471ef573b71f30df0cbc37))
* **cli:** plugin settings, and reading archives with installed plugins (4e1) ([#30](https://github.com/blytkerchan/rs-lysis/issues/30)) ([ccbc8ca](https://github.com/blytkerchan/rs-lysis/commit/ccbc8ca427e67e5f434e3e7f883bfcb353863d3e))
* compress each content with zstd, xz or stored and keep the smallest ([47b0d23](https://github.com/blytkerchan/rs-lysis/commit/47b0d23082eb0ea64615cb470afe903df8c87926))
* compress each file with zstd, xz or stored and keep the smallest ([#15](https://github.com/blytkerchan/rs-lysis/issues/15)) ([43da480](https://github.com/blytkerchan/rs-lysis/commit/43da480dd4c92c98cb38574cd2fa919677e4278b))
* find the trailer from the file's last two octets ([87ea897](https://github.com/blytkerchan/rs-lysis/commit/87ea897539fee1d076d983490c8ef05de8b475ac))
* **format:** each manifest names the digest of the manifest before it ([#22](https://github.com/blytkerchan/rs-lysis/issues/22)) ([da581b3](https://github.com/blytkerchan/rs-lysis/commit/da581b3c66e2f0549c3f5341396085ef2da098ce))
* **format:** name plugin steps by their index in the manifest's table ([#21](https://github.com/blytkerchan/rs-lysis/issues/21)) ([ff4ec97](https://github.com/blytkerchan/rs-lysis/commit/ff4ec970207c3cbfe9004464a252c1c9c9c82177))
* **plugin:** accept plugins by their signed manifests, and run only accepted ones ([#25](https://github.com/blytkerchan/rs-lysis/issues/25)) ([a5ae4f2](https://github.com/blytkerchan/rs-lysis/commit/a5ae4f240f14bbb7fd1d1649733a525d26fe3871))
* **plugin:** the Linux plugin sandbox, and running only the checked copy ([#28](https://github.com/blytkerchan/rs-lysis/issues/28)) ([062372f](https://github.com/blytkerchan/rs-lysis/commit/062372fd9874984ec5f2321fa7adc1e50941e926))
* **plugin:** the plugin protocol and a host that runs plugins under limits ([#23](https://github.com/blytkerchan/rs-lysis/issues/23)) ([b5b7052](https://github.com/blytkerchan/rs-lysis/commit/b5b70529dcc732e9bea257fbf8bb618b5b5b3c61))
* **plugin:** the Windows plugin sandbox: an AppContainer and a job object ([#29](https://github.com/blytkerchan/rs-lysis/issues/29)) ([eea2a58](https://github.com/blytkerchan/rs-lysis/commit/eea2a58f4083a4b5f10454652d6d8856105704d9))
* the create, list, extract and verify commands, and the config file ([770ee25](https://github.com/blytkerchan/rs-lysis/commit/770ee2541ef12271de780cc668e95c1d294149c9))
* the create, list, extract and verify commands, and the config file ([#16](https://github.com/blytkerchan/rs-lysis/issues/16)) ([bcb3f42](https://github.com/blytkerchan/rs-lysis/commit/bcb3f42e448e55550c750f5899c911a025d9eb16))
* **trust:** check plugin timestamps and CRLs (step 4c2) ([#26](https://github.com/blytkerchan/rs-lysis/issues/26)) ([d44e133](https://github.com/blytkerchan/rs-lysis/commit/d44e133cdd81bf21606c24640de16e9e25a0da27))
* **trust:** developer roots for development builds only ([#27](https://github.com/blytkerchan/rs-lysis/issues/27)) ([5c806b5](https://github.com/blytkerchan/rs-lysis/commit/5c806b5f127c7b8028e0efde6d933d8d4f2721d7))
* use id-lysis-archive as the archive's format id ([b7d514b](https://github.com/blytkerchan/rs-lysis/commit/b7d514bc8d9aefe9f427574faf53d4962a1addd2))
* write and read the DER record layer ([676b048](https://github.com/blytkerchan/rs-lysis/commit/676b04812fa6a7a41668e961a787d839c9af229b))


### Bug Fixes

* bound decoding by the content's size, and other review findings ([2282eb5](https://github.com/blytkerchan/rs-lysis/commit/2282eb557f192d1f211598a12baf0416d62b5a50))
* drop the coverage attribute the merge from dev duplicated ([45d5b7c](https://github.com/blytkerchan/rs-lysis/commit/45d5b7c780cd94542e0280c31af1f004b9d95d2b))
* extract and the config file after review ([604779c](https://github.com/blytkerchan/rs-lysis/commit/604779c7ab331559fb67ecda4bd53c46bc9498c8))
* refuse hostile archives without panicking or over-allocating ([8950f74](https://github.com/blytkerchan/rs-lysis/commit/8950f7478e1bab9e8e268da210fd694baa6fa42e))
* tighten the previous check and the chain walk after review ([1954baf](https://github.com/blytkerchan/rs-lysis/commit/1954baf3d589a5b22d57357dd327d92d9ef79cd9))


### Miscellaneous Chores

* scaffold the lysis workspace ([d2878c4](https://github.com/blytkerchan/rs-lysis/commit/d2878c45b45aee151c989ec52fcbd4285a71b196))
