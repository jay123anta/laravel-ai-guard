<?php

namespace JayAnta\AiGuard\Tests;

use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Http;
use JayAnta\AiGuard\AiGuardServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    protected function getPackageProviders($app): array
    {
        return [AiGuardServiceProvider::class];
    }

    protected function getEnvironmentSetUp($app): void
    {
        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', self::databaseConnection());

        // Web routes (dashboard) encrypt cookies; canary tokens are HMAC'd with the app key
        $app['config']->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));

        // Counters, taint, and verification verdicts live in the cache: give every test its own,
        // instead of a file store shared by the whole suite (and by previous runs)
        $app['config']->set('cache.default', 'array');

        $app['config']->set('ai-guard.enabled', true);
        $app['config']->set('ai-guard.mode', 'log_only');
    }

    /**
     * SQLite in memory, unless AI_GUARD_TEST_DB_DRIVER names another database: CI runs the suite
     * on MySQL and PostgreSQL that way. The variables are the package's own, not DB_CONNECTION,
     * because the suite wipes that database before every test.
     *
     * @return array<string, mixed>
     */
    private static function databaseConnection(): array
    {
        $env = fn (string $name, ?string $default = null): ?string => ($value = getenv('AI_GUARD_TEST_DB_'.$name)) === false || $value === '' ? $default : $value;

        return match ($driver = $env('DRIVER', 'sqlite')) {
            'sqlite' => ['driver' => 'sqlite', 'database' => $env('DATABASE', ':memory:'), 'prefix' => ''],
            'mysql', 'mariadb' => [
                'driver' => $driver, 'host' => $env('HOST', '127.0.0.1'), 'port' => $env('PORT', '3306'),
                'database' => $env('DATABASE', 'ai_guard_test'), 'username' => $env('USERNAME', 'root'), 'password' => $env('PASSWORD', ''),
                'charset' => 'utf8mb4', 'collation' => 'utf8mb4_unicode_ci', 'prefix' => '', 'strict' => true, 'engine' => null,
            ],
            'pgsql' => [
                'driver' => 'pgsql', 'host' => $env('HOST', '127.0.0.1'), 'port' => $env('PORT', '5432'),
                'database' => $env('DATABASE', 'ai_guard_test'), 'username' => $env('USERNAME', 'postgres'), 'password' => $env('PASSWORD', ''),
                'charset' => 'utf8', 'prefix' => '', 'search_path' => 'public', 'sslmode' => 'prefer',
            ],
            default => throw new \InvalidArgumentException("AI_GUARD_TEST_DB_DRIVER must be sqlite, mysql, mariadb or pgsql, not '{$driver}'."),
        };
    }

    protected function defineDatabaseMigrations(): void
    {
        // Run the package's own migrations so tests always match the shipped schema
        $this->migrateTestDatabase(__DIR__.'/../database/migrations');
    }

    /**
     * The in-memory database is new for every test, so a plain migrate (no rollback on teardown)
     * is enough. A database that outlives the test (MySQL, PostgreSQL, a SQLite file) still
     * holds the previous test's tables and rows: it is wiped first, with migrate:fresh.
     */
    protected function migrateTestDatabase(string $path): void
    {
        $command = config('database.connections.testing.database') === ':memory:' ? 'migrate' : 'migrate:fresh';

        $this->artisan($command, [
            '--path' => realpath($path),
            '--realpath' => true,
        ])->run();
    }

    protected function setUp(): void
    {
        parent::setUp();

        // No test may reach a real ML provider, key directory, or webhook
        Http::preventStrayRequests();
    }

    /**
     * The dashboard and API are deny-by-default: allow all three AI Guard gates and sign a user
     * in, so a test can exercise the authorised path.
     */
    protected function allowAiGuardAdmin(?Authenticatable $user = null, ?string $guard = null): Authenticatable
    {
        config()->set('ai-guard.authorization', [
            'view' => fn () => true,
            'manage' => fn () => true,
            'flush' => fn () => true,
        ]);

        $user ??= new GenericUser(['id' => 1]);
        $this->actingAs($user, $guard);

        return $user;
    }

    /**
     * Drop resolved AI Guard singletons so the next resolution reads the current config.
     */
    protected function refreshAiGuard(): void
    {
        foreach (AiGuardServiceProvider::SINGLETONS as $abstract) {
            $this->app->forgetInstance($abstract);
        }

        Facade::clearResolvedInstance('ai-guard');
    }
}
