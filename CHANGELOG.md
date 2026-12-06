# Changelog

## [0.9.0](https://github.com/mileszim/seekrit/compare/sdk-go-v0.8.1...sdk-go-v0.9.0) (2026-12-06)


### Features

* **vault:** upgrade executor wrapping keys to ML-KEM-1024 ([#727](https://github.com/mileszim/seekrit/issues/727)) ([9687b14](https://github.com/mileszim/seekrit/commit/9687b14401e053d35fe62b093b3d0c1631a6f143))

## [0.8.1](https://github.com/mileszim/seekrit/compare/sdk-go-v0.8.0...sdk-go-v0.8.1) (2026-12-06)


### Dependencies

* **deps:** bump golang.org/x/crypto from 0.41.0 to 0.52.0 in /sdks/go ([#713](https://github.com/mileszim/seekrit/issues/713)) ([faee553](https://github.com/mileszim/seekrit/commit/faee553c693e386e97be2ed7785956487bf3aeb7))

## [0.8.0](https://github.com/mileszim/seekrit/compare/sdk-go-v0.7.0...sdk-go-v0.8.0) (2026-12-05)


### Features

* **clients:** resolve ML-KEM-1024 with existing workload credentials ([#710](https://github.com/mileszim/seekrit/issues/710)) ([9f677cb](https://github.com/mileszim/seekrit/commit/9f677cb2bb737c001150ef0192f1a3c98a9e21c5))

## [0.7.0](https://github.com/mileszim/seekrit/compare/sdk-go-v0.6.0...sdk-go-v0.7.0) (2026-11-12)


### Features

* substitute placeholders inside Authorization: Basic credentials ([#593](https://github.com/mileszim/seekrit/issues/593)) ([b0cf4b6](https://github.com/mileszim/seekrit/commit/b0cf4b66dc23d365667a591664c5307088a1954a))

## [0.6.0](https://github.com/mileszim/seekrit/compare/sdk-go-v0.5.0...sdk-go-v0.6.0) (2026-11-11)


### Features

* **site:** one category sentence across site, llms.txt and package descriptions ([#580](https://github.com/mileszim/seekrit/issues/580)) ([7a3eb05](https://github.com/mileszim/seekrit/commit/7a3eb055806625b225f3f86491b54969a8c9fdda))

## [0.5.0](https://github.com/mileszim/seekrit/compare/sdk-go-v0.4.0...sdk-go-v0.5.0) (2026-10-27)


### ⚠ BREAKING CHANGES

* **auth:** keep service-token private keys off the wire ([#542](https://github.com/mileszim/seekrit/issues/542))

### Bug Fixes

* **auth:** keep service-token private keys off the wire ([#542](https://github.com/mileszim/seekrit/issues/542)) ([109d2fa](https://github.com/mileszim/seekrit/commit/109d2fa9a5acbde593d5a96690a2613f1d9d1388))

## [0.4.0](https://github.com/mileszim/seekrit/compare/sdk-go-v0.3.0...sdk-go-v0.4.0) (2026-08-20)


### Features

* **sdks:** in-process placeholder injection, and LangChain middleware ([#253](https://github.com/mileszim/seekrit/issues/253)) ([c56f13f](https://github.com/mileszim/seekrit/commit/c56f13f4e786491bff80f2bd25cfe3a5ba70d49f))

## [0.3.0](https://github.com/mileszim/seekrit/compare/sdk-go-v0.2.0...sdk-go-v0.3.0) (2026-07-25)


### Features

* secret references — expand ${OTHER_SECRET} at read time ([#156](https://github.com/mileszim/seekrit/issues/156)) ([d17adab](https://github.com/mileszim/seekrit/commit/d17adab6198da3b155083a607e974317bcd54b91))

## [0.2.0](https://github.com/mileszim/seekrit/compare/sdk-go-v0.1.0...sdk-go-v0.2.0) (2026-07-19)


### Features

* **sdks:** add read-path language SDKs (Python, Go, JS/TS, Ruby) ([#116](https://github.com/mileszim/seekrit/issues/116)) ([94a8403](https://github.com/mileszim/seekrit/commit/94a840312a2d8804a5deb775c84e32ff65be7e54))
