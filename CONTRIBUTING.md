# Contributing to Knish.IO Crypto Core for PHP

Thank you for helping. Security problems are not reported through issues or pull requests: follow [SECURITY.md](SECURITY.md).

## Build and test

```bash
composer install
bash scripts/fetch-kcore.sh --write      # sha256-pinned kcore release packages -> kcore/<target>/, licences -> kcore/
vendor/bin/phpunit
vendor/bin/phpstan analyse
```

CI (`.github/workflows/ci.yml` and `kcore-platforms.yml`) also runs `bash scripts/check-version.sh`, which checks that the declared versions agree and that no bundled library is unpinned, `bash scripts/fetch-kcore.sh --check`, which checks the bundled libraries against the pinned release packages, and the test suite on every supported platform.

## Commits and changelog

- Commit subjects follow [Conventional Commits](https://www.conventionalcommits.org/): `type(scope): subject`, for example `fix(mlkem): reject a short sealed message`.
- Any change a consumer can see (API, behaviour, packaging, platforms, toolchain floors) gets an entry under `## [Unreleased]` in `CHANGELOG.md`.
- Every change must keep the test suite (`vendor/bin/phpunit`) and `vendor/bin/phpstan analyse` green.

## Licensing and the Contributor Licence Agreement

This project is dual-licensed: under GPL-3.0-or-later (see `LICENSE`), or under a commercial licence from WishKnish Corp. (see `NOTICE`).

To keep that possible, every contributor signs the WishKnish Contributor Licence Agreement before we merge a pull request. If you contribute as part of your job, your employer signs too. Open an issue or a draft pull request and we will send you the agreement. You keep the copyright in your contribution; the agreement gives WishKnish a licence to it.
