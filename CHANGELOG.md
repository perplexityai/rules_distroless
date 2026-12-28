# Changelog

## [2.0.1](https://github.com/perplexityai/rules_distroless/compare/v2.0.0...v2.0.1) (2026-12-28)


### Bug Fixes

* remove compatibility_level from the module ([#8](https://github.com/perplexityai/rules_distroless/issues/8)) ([c076b90](https://github.com/perplexityai/rules_distroless/commit/c076b905e3558c0f52151d2e99af315e7e3c315d))

## 2.0.0 (2026-12-26)


### ⚠ BREAKING CHANGES

* The Bazel module is now `perplexity_rules_distroless`, since the Bazel Central Registry has `rules_distroless` from another project. Use `repo_name = "rules_distroless"` in `bazel_dep` to keep existing labels.
* Bazel 7 and 8 are no longer supported.
* run distroless-tool in all rules and split up the apt extension

### Features

* add distroless-tool, a static Go binary ([b4a80f5](https://github.com/perplexityai/rules_distroless/commit/b4a80f508c29f1090e9486773a81e09ef8bb546f))
* **apt:** add apt.override and apt.require_overrides tags to replace packages with targets ([16821e0](https://github.com/perplexityai/rules_distroless/commit/16821e094918084e6e7a4c52c98c5428462e839b))
* **apt:** add apt.package_override to replace the archives of a package ([b3db6c5](https://github.com/perplexityai/rules_distroless/commit/b3db6c5f1b3630cb069f9f8c940eb8f797951995))
* **apt:** export resolved package archives ([2c29e0d](https://github.com/perplexityai/rules_distroless/commit/2c29e0dc2fd03d3594492ef8c468b435929ea5e7))
* **apt:** let other modules define apt extensions ([4bdf10a](https://github.com/perplexityai/rules_distroless/commit/4bdf10a8a37cd192212d49cde1d15796324a9eef))
* **apt:** skip the Release signature check for pinned snapshot indices ([96c1965](https://github.com/perplexityai/rules_distroless/commit/96c19651c71354224985e3ac8163837e72337d16))
* build distroless-tool with Bazel ([81aef9c](https://github.com/perplexityai/rules_distroless/commit/81aef9cc5c77600d035071707401734f18881663))
* rename the module to perplexity_rules_distroless ([220a3f7](https://github.com/perplexityai/rules_distroless/commit/220a3f73d35b50ccb72884dd4fb7826995b550f6))
* require Bazel 9 ([5c4635f](https://github.com/perplexityai/rules_distroless/commit/5c4635f084c894825c6aabc071fc3bc7f7e144b9))
* rewrite distroless-tool in Rust ([c413c61](https://github.com/perplexityai/rules_distroless/commit/c413c6147081ccc6576418d4206f1aa017b7b216))
* run distroless-tool in all rules and split up the apt extension ([f91d821](https://github.com/perplexityai/rules_distroless/commit/f91d82132bf866452549b6b0f1c712b3d3567b40))
* select awk with a toolchain ([feeba15](https://github.com/perplexityai/rules_distroless/commit/feeba15bde6892772a4581fecdab826c6c42b6ca))
* support Bazel 9 ([845324f](https://github.com/perplexityai/rules_distroless/commit/845324fb14adcb56f321bd723586bdfde1c8e622))
* use distroless-tool 2.0.0-alpha.2 ([14382e0](https://github.com/perplexityai/rules_distroless/commit/14382e0b51014b74a060368446ed1a988d7430e4))
* use distroless-tool 2.0.0-alpha.3 ([bcaa362](https://github.com/perplexityai/rules_distroless/commit/bcaa362b2f309d9e1b025449145ca6b790603764))


### Bug Fixes

* accept spaces and top-level files in tar entry paths ([fa2b246](https://github.com/perplexityai/rules_distroless/commit/fa2b246ce4d6a8b7ac8b31fcdedb3ef12b292770))
* **apt:** copy data.tar.gz instead of moving it ([8b2bd1e](https://github.com/perplexityai/rules_distroless/commit/8b2bd1e6c7af8655644c442386ec40183a5c91bb))
* **apt:** handle package indexes that omit optional data ([2a760a9](https://github.com/perplexityai/rules_distroless/commit/2a760a9057fba898007945f6cbc986e7fe99cbf6))
* **apt:** match the whole host when detecting snapshot archives ([02327ee](https://github.com/perplexityai/rules_distroless/commit/02327ee66d8ac4fb61798b68b8f398e5ec55a84f))
* **apt:** pick the newest build of a required virtual package provider ([314b552](https://github.com/perplexityai/rules_distroless/commit/314b5528fa6bd0f24075f4f3b346df4b039442b1))
* **apt:** read hardlinks and unprefixed paths in package archives ([3b343c9](https://github.com/perplexityai/rules_distroless/commit/3b343c9edb2a87e6e3d13d75f3a579084dc44412))
* **apt:** send netrc credentials for Release files and packages ([4ea2343](https://github.com/perplexityai/rules_distroless/commit/4ea23437016fbb74394976df9fdc80f14266e8e9))
* **cacerts:** keep the last line of certificates without a newline ([47529f8](https://github.com/perplexityai/rules_distroless/commit/47529f8c1823f9fcf0f8196b73b3c6fc97fa4c4d))
* fail when awk fails instead of dropping entries ([94e918f](https://github.com/perplexityai/rules_distroless/commit/94e918ffaf4855753cbfd3ccdfcadbe76c7077fb))
* **flatten:** compare whole paths when deduplicating ([ba0ba9a](https://github.com/perplexityai/rules_distroless/commit/ba0ba9a52c6d8aa6452da8e2db8b5a552c3b41ed))
* honor include_transitive on apt.install ([0ca1ebd](https://github.com/perplexityai/rules_distroless/commit/0ca1ebd1a3e699d085d22d3f7505f849e1d611b3))
* parse pkg-config files with any valid spacing ([a94f8fc](https://github.com/perplexityai/rules_distroless/commit/a94f8fc15f136a08ebd7b1a519727688718949be))
* pass deb_export members in a parameter file ([276b3b5](https://github.com/perplexityai/rules_distroless/commit/276b3b5e8a0878938c570f0d1f8aa94f8389bea3))
* **passwd:** do not modify the entries passed by the caller ([2f5704a](https://github.com/perplexityai/rules_distroless/commit/2f5704ac515f36115a1164bd9c7a33257a89b2bb))
* prefer a package over others that provide its name ([21721ce](https://github.com/perplexityai/rules_distroless/commit/21721ce086f19ca17f2a5e9eea525930099d1b11))
* prefer uncompressed package indices over bzip2 ([afba2d6](https://github.com/perplexityai/rules_distroless/commit/afba2d6029be3bba78a79410e5eb2a6f609c6205))
* read only the signed part of InRelease ([793c85e](https://github.com/perplexityai/rules_distroless/commit/793c85e1a3dd4ea3a81223522d5ccb39577d05d9))
* read the signed text from the output of gpgv ([20a7824](https://github.com/perplexityai/rules_distroless/commit/20a78240d0bcad85bf13adb36ed32797f0853c4d))
* record every source of a suite in the lockfile ([de255c3](https://github.com/perplexityai/rules_distroless/commit/de255c3e88275654189540ca5a041d823bfe52f3))
* remove host tools from package import ([45cb26b](https://github.com/perplexityai/rules_distroless/commit/45cb26ba3041ce079c5f027f04943a995bd09e96))
* remove temporary files when an action fails ([01d132a](https://github.com/perplexityai/rules_distroless/commit/01d132ad492120e71feb7359263798944ab6a344))
* resolve packages without an architecture for every source ([a588069](https://github.com/perplexityai/rules_distroless/commit/a58806916f94c8341cb577bfebfe3b829648994a))
* support Windows in the lock target and the tests ([22be11e](https://github.com/perplexityai/rules_distroless/commit/22be11ea5d2137be4575b6ef5985202ca4121ad2))
* use the passwd time for /etc as well ([434ce73](https://github.com/perplexityai/rules_distroless/commit/434ce73009c8f017679c583afd67f69a9e32100d))
* write the lockfile with the pinned coreutils ([55e0db1](https://github.com/perplexityai/rules_distroless/commit/55e0db16f2decc714c7476b638db4e2ebc44213d))


### Performance Improvements

* **apt:** parse package index stanzas on first use ([e5955a1](https://github.com/perplexityai/rules_distroless/commit/e5955a1c7780c018525f549ca74e51a95f533119))
