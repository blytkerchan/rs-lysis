# Changelog

## 0.1.0 (2027-01-02)


### ⚠ BREAKING CHANGES

* **lysis:** delta manifests and list --history (step 9a) ([#56](https://github.com/blytkerchan/rs-lysis/issues/56))
* **lysis-cli:** Report gains chunk_sizes and stored_whole, and Settings gains chunking.
* **lysis:** Options gains `chunking`, Outcome::Written gains `chunks`, and Outcome gains `ChunksFound`. A large file is now stored as several blobs, which a reader already joins.
* **preflate:** the plugin's hello now offers two steps, so its signed manifest must list both.
* **lysis,cli:** write with prep plugins (step 4e3) ([#34](https://github.com/blytkerchan/rs-lysis/issues/34))
* **trust:** AcceptedPlugin gains warnings; a timestamp authority revoked after the signing time no longer refuses the plugin.
* **preflate:** the preflate prep plugin, format 1 (step 4e2) ([#32](https://github.com/blytkerchan/rs-lysis/issues/32))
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
* **cli:** password-encrypted archives ([#53](https://github.com/blytkerchan/rs-lysis/issues/53)) ([a8aacfa](https://github.com/blytkerchan/rs-lysis/commit/a8aacfa5543ccbf1be46f79660f80b9662e0e1fd))
* **cli:** plugin settings, and reading archives with installed plugins (4e1) ([#30](https://github.com/blytkerchan/rs-lysis/issues/30)) ([ccbc8ca](https://github.com/blytkerchan/rs-lysis/commit/ccbc8ca427e67e5f434e3e7f883bfcb353863d3e))
* compress each content with zstd, xz or stored and keep the smallest ([47b0d23](https://github.com/blytkerchan/rs-lysis/commit/47b0d23082eb0ea64615cb470afe903df8c87926))
* compress each file with zstd, xz or stored and keep the smallest ([#15](https://github.com/blytkerchan/rs-lysis/issues/15)) ([43da480](https://github.com/blytkerchan/rs-lysis/commit/43da480dd4c92c98cb38574cd2fa919677e4278b))
* compress every manifest with zstd ([#66](https://github.com/blytkerchan/rs-lysis/issues/66)) ([24dad0e](https://github.com/blytkerchan/rs-lysis/commit/24dad0e3f82ae8be85da86196adda622fede552e))
* every folder is an entry, with its metadata (step 9f2) ([#64](https://github.com/blytkerchan/rs-lysis/issues/64)) ([aaf0540](https://github.com/blytkerchan/rs-lysis/commit/aaf05402e004ea9b36bf9d15296396d1a78d0e2e))
* extended attributes, ACLs and security descriptors (step 9f) ([#63](https://github.com/blytkerchan/rs-lysis/issues/63)) ([e8d52da](https://github.com/blytkerchan/rs-lysis/commit/e8d52da1b51ae778867553abd65fb976877d159a))
* find the trailer from the file's last two octets ([87ea897](https://github.com/blytkerchan/rs-lysis/commit/87ea897539fee1d076d983490c8ef05de8b475ac))
* **format:** each manifest names the digest of the manifest before it ([#22](https://github.com/blytkerchan/rs-lysis/issues/22)) ([da581b3](https://github.com/blytkerchan/rs-lysis/commit/da581b3c66e2f0549c3f5341396085ef2da098ce))
* **format:** name plugin steps by their index in the manifest's table ([#21](https://github.com/blytkerchan/rs-lysis/issues/21)) ([ff4ec97](https://github.com/blytkerchan/rs-lysis/commit/ff4ec970207c3cbfe9004464a252c1c9c9c82177))
* keep empty folders (step 9c) ([#58](https://github.com/blytkerchan/rs-lysis/issues/58)) ([6b43454](https://github.com/blytkerchan/rs-lysis/commit/6b434548f1fca67b43465c344f733ac207f2f48a))
* keep symbolic links inside the archive (step 9d) ([#61](https://github.com/blytkerchan/rs-lysis/issues/61)) ([b554bee](https://github.com/blytkerchan/rs-lysis/commit/b554bee26c52e42a71eb5d54b664774ad9c885d1))
* **lysis-cli:** chunk settings and flags, and appends that report their chunk sizes ([#40](https://github.com/blytkerchan/rs-lysis/issues/40)) ([e48a8d9](https://github.com/blytkerchan/rs-lysis/commit/e48a8d922f3d472fec32333d92fb7fabc5317b60))
* **lysis,cli:** write with prep plugins (step 4e3) ([#34](https://github.com/blytkerchan/rs-lysis/issues/34)) ([8ca74e0](https://github.com/blytkerchan/rs-lysis/commit/8ca74e0093234995cc65cc529a9b0bb016d06b9f))
* **lysis:** block-level dedup with content-defined chunks ([#39](https://github.com/blytkerchan/rs-lysis/issues/39)) ([3d339c2](https://github.com/blytkerchan/rs-lysis/commit/3d339c2d7a3e2a782693c16b2c5ec1b733fd4a65))
* **lysis:** delta manifests and list --history (step 9a) ([#56](https://github.com/blytkerchan/rs-lysis/issues/56)) ([55505ac](https://github.com/blytkerchan/rs-lysis/commit/55505ac004e5ec498ef65a0fff3f5229390c802f))
* **lysis:** encrypt archives with a symmetric master key (step 6d) ([#54](https://github.com/blytkerchan/rs-lysis/issues/54)) ([414af46](https://github.com/blytkerchan/rs-lysis/commit/414af4693c81de1275df087b3bbafd41029006a6))
* **lysis:** keyed chunking and encrypted appends ([#52](https://github.com/blytkerchan/rs-lysis/issues/52)) ([eb31164](https://github.com/blytkerchan/rs-lysis/commit/eb31164bbf8b7399365c76e9d172ca757b2331f0))
* **lysis:** password-encrypted archives (step 6b1) ([#51](https://github.com/blytkerchan/rs-lysis/issues/51)) ([bd44c01](https://github.com/blytkerchan/rs-lysis/commit/bd44c0193f66bf0f39abd073b464dced8c28f281))
* **lysis:** the crypto layer for password encryption (step 6a) ([#42](https://github.com/blytkerchan/rs-lysis/issues/42)) ([8288207](https://github.com/blytkerchan/rs-lysis/commit/82882078f25501a3ea8ec554ece72f5c28c1474e))
* **plugin:** accept plugins by their signed manifests, and run only accepted ones ([#25](https://github.com/blytkerchan/rs-lysis/issues/25)) ([a5ae4f2](https://github.com/blytkerchan/rs-lysis/commit/a5ae4f240f14bbb7fd1d1649733a525d26fe3871))
* **plugin:** the Linux plugin sandbox, and running only the checked copy ([#28](https://github.com/blytkerchan/rs-lysis/issues/28)) ([062372f](https://github.com/blytkerchan/rs-lysis/commit/062372fd9874984ec5f2321fa7adc1e50941e926))
* **plugin:** the plugin protocol and a host that runs plugins under limits ([#23](https://github.com/blytkerchan/rs-lysis/issues/23)) ([b5b7052](https://github.com/blytkerchan/rs-lysis/commit/b5b70529dcc732e9bea257fbf8bb618b5b5b3c61))
* **plugin:** the Windows plugin sandbox: an AppContainer and a job object ([#29](https://github.com/blytkerchan/rs-lysis/issues/29)) ([eea2a58](https://github.com/blytkerchan/rs-lysis/commit/eea2a58f4083a4b5f10454652d6d8856105704d9))
* **preflate:** the PDF prep step, format 1 ([#35](https://github.com/blytkerchan/rs-lysis/issues/35)) ([a078d2c](https://github.com/blytkerchan/rs-lysis/commit/a078d2c985ffd947aceca56c161b582da0d37e14))
* **preflate:** the preflate prep plugin, format 1 (step 4e2) ([#32](https://github.com/blytkerchan/rs-lysis/issues/32)) ([706746c](https://github.com/blytkerchan/rs-lysis/commit/706746c88ff955bae0aae9f349fb8d9788a7faec))
* record and make hard links (step 9g), onto dev ([#68](https://github.com/blytkerchan/rs-lysis/issues/68)) ([13c1ab2](https://github.com/blytkerchan/rs-lysis/commit/13c1ab258abddb916a1d8abf5c7d986c39717625))
* record and restore entry times, owners and modes (step 9e) ([#62](https://github.com/blytkerchan/rs-lysis/issues/62)) ([bb769fb](https://github.com/blytkerchan/rs-lysis/commit/bb769fb13f543a6af7e426018aa7712098bddf5b))
* rename, remove, append and extract --as (step 9b) ([#57](https://github.com/blytkerchan/rs-lysis/issues/57)) ([0f84a2c](https://github.com/blytkerchan/rs-lysis/commit/0f84a2c780324cab2cbec2eb2b9305f3b90cdc14))
* the create, list, extract and verify commands, and the config file ([770ee25](https://github.com/blytkerchan/rs-lysis/commit/770ee2541ef12271de780cc668e95c1d294149c9))
* the create, list, extract and verify commands, and the config file ([#16](https://github.com/blytkerchan/rs-lysis/issues/16)) ([bcb3f42](https://github.com/blytkerchan/rs-lysis/commit/bcb3f42e448e55550c750f5899c911a025d9eb16))
* **trust:** an authority CRL counts when issued after the signing time; stale CRLs warn ([#33](https://github.com/blytkerchan/rs-lysis/issues/33)) ([ae1af65](https://github.com/blytkerchan/rs-lysis/commit/ae1af6559a6eac9e1d013f23e625f5c3a6c31aa1))
* **trust:** check plugin timestamps and CRLs (step 4c2) ([#26](https://github.com/blytkerchan/rs-lysis/issues/26)) ([d44e133](https://github.com/blytkerchan/rs-lysis/commit/d44e133cdd81bf21606c24640de16e9e25a0da27))
* **trust:** developer roots for development builds only ([#27](https://github.com/blytkerchan/rs-lysis/issues/27)) ([5c806b5](https://github.com/blytkerchan/rs-lysis/commit/5c806b5f127c7b8028e0efde6d933d8d4f2721d7))
* use id-lysis-archive as the archive's format id ([b7d514b](https://github.com/blytkerchan/rs-lysis/commit/b7d514bc8d9aefe9f427574faf53d4962a1addd2))
* write and read the DER record layer ([676b048](https://github.com/blytkerchan/rs-lysis/commit/676b04812fa6a7a41668e961a787d839c9af229b))


### Bug Fixes

* bound decoding by the content's size, and other review findings ([2282eb5](https://github.com/blytkerchan/rs-lysis/commit/2282eb557f192d1f211598a12baf0416d62b5a50))
* drop the coverage attribute the merge from dev duplicated ([45d5b7c](https://github.com/blytkerchan/rs-lysis/commit/45d5b7c780cd94542e0280c31af1f004b9d95d2b))
* extract and the config file after review ([604779c](https://github.com/blytkerchan/rs-lysis/commit/604779c7ab331559fb67ecda4bd53c46bc9498c8))
* **lysis-trust:** accept NULL parameters on SHA-2 digests in timestamps (RFC 5754) ([#55](https://github.com/blytkerchan/rs-lysis/issues/55)) ([84a5296](https://github.com/blytkerchan/rs-lysis/commit/84a5296260ba17f9859b183ab2b405c4ef8e67c1))
* refuse hostile archives without panicking or over-allocating ([8950f74](https://github.com/blytkerchan/rs-lysis/commit/8950f7478e1bab9e8e268da210fd694baa6fa42e))
* tighten the previous check and the chain walk after review ([1954baf](https://github.com/blytkerchan/rs-lysis/commit/1954baf3d589a5b22d57357dd327d92d9ef79cd9))


### Miscellaneous Chores

* scaffold the lysis workspace ([d2878c4](https://github.com/blytkerchan/rs-lysis/commit/d2878c45b45aee151c989ec52fcbd4285a71b196))
