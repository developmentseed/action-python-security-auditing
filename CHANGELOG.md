# Changelog

## [1.1.1](https://github.com/developmentseed/action-python-security-auditing/compare/v1.1.0...v1.1.1) (2026-12-14)


### Documentation

* use uv run pytest in the CLAUDE.md test rule ([#108](https://github.com/developmentseed/action-python-security-auditing/issues/108)) ([e814559](https://github.com/developmentseed/action-python-security-auditing/commit/e814559cd7c042d153faf80fcaf4fd7215ba1620))

## [1.1.0](https://github.com/developmentseed/action-python-security-auditing/compare/v1.0.2...v1.1.0) (2026-10-28)


### Features

* skip dependency releases younger than 7 days and drop the unused lock ([#101](https://github.com/developmentseed/action-python-security-auditing/issues/101)) ([498fbf0](https://github.com/developmentseed/action-python-security-auditing/commit/498fbf0593fecfd3382ca7031d73faf3e95d3c4d))

## [1.0.2](https://github.com/developmentseed/action-python-security-auditing/compare/v1.0.1...v1.0.2) (2026-10-28)


### Bug Fixes

* merge duplicate pip-audit advisories and shorten their descriptions ([#96](https://github.com/developmentseed/action-python-security-auditing/issues/96)) ([2e2b478](https://github.com/developmentseed/action-python-security-auditing/commit/2e2b478e588686d55040c882f2f14ce3fc2aa37e))

## [1.0.1](https://github.com/developmentseed/action-python-security-auditing/compare/v1.0.0...v1.0.1) (2026-10-07)


### Bug Fixes

* stop setting UV_PYTHON for the caller's job ([#89](https://github.com/developmentseed/action-python-security-auditing/issues/89)) ([9639cfe](https://github.com/developmentseed/action-python-security-auditing/commit/9639cfe8d45c0a58b45d55eb68d1f8e6080629d4))

## [1.0.0](https://github.com/developmentseed/action-python-security-auditing/compare/v0.6.1...v1.0.0) (2026-10-06)


### ⚠ BREAKING CHANGES

* run bandit in the action's Python module instead of the bandit-action fork ([#87](https://github.com/developmentseed/action-python-security-auditing/issues/87))
* fail closed when pip-audit cannot run; reject package_manager pip ([#85](https://github.com/developmentseed/action-python-security-auditing/issues/85))

### Bug Fixes

* fail closed when pip-audit cannot run; reject package_manager pip ([#85](https://github.com/developmentseed/action-python-security-auditing/issues/85)) ([3f6afd3](https://github.com/developmentseed/action-python-security-auditing/commit/3f6afd31bde894437e03b12bcc567a2addd09362))
* run bandit in the action's Python module instead of the bandit-action fork ([#87](https://github.com/developmentseed/action-python-security-auditing/issues/87)) ([4242e5a](https://github.com/developmentseed/action-python-security-auditing/commit/4242e5a92ff6dd31bec4cfc10a788fe7ed5a9052))

## [0.6.1](https://github.com/developmentseed/action-python-security-auditing/compare/v0.6.0...v0.6.1) (2026-10-06)


### Dependencies

* refresh locks and fixtures, group Dependabot updates, audit runtime deps ([#77](https://github.com/developmentseed/action-python-security-auditing/issues/77)) ([473d58c](https://github.com/developmentseed/action-python-security-auditing/commit/473d58cd7f3941ae3a8c7f54cd7030aeb305e630))

## [0.6.0](https://github.com/developmentseed/action-python-security-auditing/compare/v0.5.0...v0.6.0) (2026-03-30)


### Features

* transfer ownership ([#51](https://github.com/developmentseed/action-python-security-auditing/issues/51)) ([09a3ca2](https://github.com/developmentseed/action-python-security-auditing/commit/09a3ca285135806e0a854628d15ba93344fa82d9))


### Bug Fixes

* use annotation instead of pr comments ([#53](https://github.com/developmentseed/action-python-security-auditing/issues/53)) ([9c59cb4](https://github.com/developmentseed/action-python-security-auditing/commit/9c59cb4bedaaa892d7a90b56916f9b61f7d59fe4))

## [0.5.0](https://github.com/developmentseed/action-python-security-auditing/compare/v0.4.3...v0.5.0) (2026-03-30)


### Features

* add integration tests ([#42](https://github.com/developmentseed/action-python-security-auditing/issues/42)) ([437ac46](https://github.com/developmentseed/action-python-security-auditing/commit/437ac46491009a5784e6defab2a933901fe2dfe0))

## [0.4.3](https://github.com/developmentseed/action-python-security-auditing/compare/v0.4.2...v0.4.3) (2026-03-28)


### Bug Fixes

* add debug logging and fix bandit multi-target separator ([#36](https://github.com/developmentseed/action-python-security-auditing/issues/36)) ([b0d01ab](https://github.com/developmentseed/action-python-security-auditing/commit/b0d01ab5838a99fe9b2a25503dbb3b01e9c6b5b2))

## [0.4.2](https://github.com/developmentseed/action-python-security-auditing/compare/v0.4.1...v0.4.2) (2026-03-28)


### Bug Fixes

* fix inconsistencies ([#33](https://github.com/developmentseed/action-python-security-auditing/issues/33)) ([3c796ff](https://github.com/developmentseed/action-python-security-auditing/commit/3c796ff9399a22215ac0da94f0dc05d8f92e66a2))

## [0.4.1](https://github.com/developmentseed/action-python-security-auditing/compare/v0.4.0...v0.4.1) (2026-03-28)


### Bug Fixes

* add bandit report to artifacts ([#27](https://github.com/developmentseed/action-python-security-auditing/issues/27)) ([8180cd7](https://github.com/developmentseed/action-python-security-auditing/commit/8180cd7e7731f985b1a9c8095b5a38bb867ae915))

## [0.4.0](https://github.com/developmentseed/action-python-security-auditing/compare/v0.3.2...v0.4.0) (2026-03-27)


### Features

* notify test repo to update action pin ([#24](https://github.com/developmentseed/action-python-security-auditing/issues/24)) ([0168484](https://github.com/developmentseed/action-python-security-auditing/commit/0168484da35bb129ded7f8184144483930ceedaa))

## [0.3.2](https://github.com/developmentseed/action-python-security-auditing/compare/v0.3.1...v0.3.2) (2026-03-27)


### Bug Fixes

* add working directory ([#22](https://github.com/developmentseed/action-python-security-auditing/issues/22)) ([e73b876](https://github.com/developmentseed/action-python-security-auditing/commit/e73b876852e010f5bd4c659c2164d454d0410aff))
* fix small issues with uv and poetry ([#20](https://github.com/developmentseed/action-python-security-auditing/issues/20)) ([0a4c0e9](https://github.com/developmentseed/action-python-security-auditing/commit/0a4c0e9993d082f1e29ecccb06a4fcdcbec9cbfc))

## [0.3.1](https://github.com/developmentseed/action-python-security-auditing/compare/v0.3.0...v0.3.1) (2026-03-27)


### Bug Fixes

* fix ci to pin update in readme ([#16](https://github.com/developmentseed/action-python-security-auditing/issues/16)) ([a97a516](https://github.com/developmentseed/action-python-security-auditing/commit/a97a51680c9e269100dc9b18f7d098bac878b4c0))

## [0.3.0](https://github.com/developmentseed/action-python-security-auditing/compare/v0.2.0...v0.3.0) (2026-03-27)


### Features

* add ossf scorecard ([#13](https://github.com/developmentseed/action-python-security-auditing/issues/13)) ([b29d0ef](https://github.com/developmentseed/action-python-security-auditing/commit/b29d0ef3d8514d04240a3bce759dd783ffa40001))


### Bug Fixes

* bug on push events ([31e0fa0](https://github.com/developmentseed/action-python-security-auditing/commit/31e0fa0e20fadd3fc8b89bbb26efc6b5ca3557ef))
* fix warning ([#15](https://github.com/developmentseed/action-python-security-auditing/issues/15)) ([2d95cbc](https://github.com/developmentseed/action-python-security-auditing/commit/2d95cbc2fed7ee39258437927fb78a89f84e4db2))

## [0.2.0](https://github.com/developmentseed/action-python-security-auditing/compare/v0.1.0...v0.2.0) (2026-03-27)


### Features

* add bandit action ([#5](https://github.com/developmentseed/action-python-security-auditing/issues/5)) ([bbde8aa](https://github.com/developmentseed/action-python-security-auditing/commit/bbde8aa5584f4aa65a173c526d2d3902ecc3a976))


### Bug Fixes

* formatting table ([#10](https://github.com/developmentseed/action-python-security-auditing/issues/10)) ([191bf3c](https://github.com/developmentseed/action-python-security-auditing/commit/191bf3ca1b8da0fe78c086dc297279f5fe572a4f))
