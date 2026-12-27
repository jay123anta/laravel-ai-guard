# Contributing

Thanks for considering contributing to Laravel AI Guard!

## Reporting Issues

- **Security vulnerabilities**: see [SECURITY.md](SECURITY.md) — do not open a public issue.
- **Detection gaps** (a bot or injection payload that slips through): open an issue with the user-agent string or payload. New signatures are the most valuable contribution this package gets.
- **False positives** (legitimate traffic being flagged): open an issue with the user-agent / payload and which detector flagged it.
- **Bugs**: use the bug report template and include your PHP, Laravel, and package versions.

## Development Setup

```bash
git clone https://github.com/jay123anta/laravel-ai-guard.git
cd laravel-ai-guard
composer install
```

## Before Submitting a PR

Run the full check suite locally:

```bash
composer test        # PHPUnit test suite
composer analyse     # PHPStan static analysis
composer format      # Laravel Pint code style (auto-fixes)
```

All three must pass in CI before a PR is merged.

The suite runs on SQLite in memory and never makes real network calls (`Http::preventStrayRequests()`). To run it on MySQL or PostgreSQL, as CI does for the Feature and Regression suites, set `AI_GUARD_TEST_DB_DRIVER` (`mysql` or `pgsql`) and `AI_GUARD_TEST_DB_HOST`, `_PORT`, `_DATABASE`, `_USERNAME` and `_PASSWORD`. Use a database of its own: every test wipes it first.

The tests in the `redis` group run budgets in parallel PHP processes on a Redis server, and skip without one. To run them, as CI does, install the phpredis extension and set `AI_GUARD_TEST_REDIS_HOST` (and `AI_GUARD_TEST_REDIS_PORT`, 6379 by default), then run `vendor/bin/phpunit --group redis`. They use database 15 of that server and empty it first.

## Guidelines

- **Add tests** for any new detector, signature category, config option, or bug fix.
- **New bot signatures** go in `src/Services/BotSignatures.php` in the correct category — include a comment linking the bot's documentation or observed user-agent if it's obscure.
- **New prompt injection patterns** go in `src/Services/PromptInjectionDetector.php` with a test case in `tests/Unit/PromptInjectionDetectorTest.php` covering both a match and a near-miss (to guard against false positives).
- **Add no runtime dependencies** beyond those in `composer.json` (`illuminate/*`, `guzzlehttp/guzzle`, `paragonie/sodium_compat`). ML integrations must stay optional and HTTP-based.
- **Update the CHANGELOG** under an `Unreleased` heading, following [Keep a Changelog](https://keepachangelog.com/).
- **One feature or fix per PR** — small PRs get reviewed faster.

## Style

Code style is enforced by [Laravel Pint](https://laravel.com/docs/pint) with the config in `pint.json`. Run `composer format` before committing; CI will fail on style violations.
