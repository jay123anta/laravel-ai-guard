<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Database\MySqlConnection;
use Illuminate\Database\PostgresConnection;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Services\SqlGuard;
use JayAnta\AiGuard\Tests\TestCase;
use Mockery;
use PDO;
use PDOStatement;

/**
 * AI-13: runReadOnlySql() set no statement timeout, so one expensive model-written query could
 * hold a database connection for as long as it ran. llm_guard.sql.statement_timeout_ms (default
 * 5000) now reaches the driver: MySQL's max_execution_time, MariaDB's max_statement_time, and
 * PostgreSQL's statement_timeout (SET LOCAL, inside the runner's transaction). SQLite has no way
 * to limit a statement through PDO, so the query runs unlimited there and one warning is logged.
 */
class SqlStatementTimeoutTest extends TestCase
{
    private const QUERY = 'SELECT name FROM orders';

    protected function setUp(): void
    {
        parent::setUp();

        $this->forgetWarnings();
    }

    protected function tearDown(): void
    {
        $this->forgetWarnings();

        parent::tearDown();
    }

    public function test_the_option_defaults_to_five_seconds(): void
    {
        $this->assertSame(5000, config('ai-guard.llm_guard.sql.statement_timeout_ms'));

        // A config published from 3.x has no such key: the limit still reaches the driver
        config()->set('ai-guard.llm_guard.sql', array_diff_key((array) config('ai-guard.llm_guard.sql'), ['statement_timeout_ms' => true]));
        $this->refreshAiGuard();
        $this->assertFalse(array_key_exists('statement_timeout_ms', (array) config('ai-guard.llm_guard.sql')));

        $pdo = $this->spyConnection('mysql');
        $this->assertSame([['name' => 'order-1']], AiGuard::runReadOnlySql(self::QUERY, [], 'spy-mysql'));
        $this->assertContains('SET SESSION max_execution_time = 5000', $pdo->sent);
    }

    public function test_mysql_gets_max_execution_time_and_null_turns_it_off(): void
    {
        $pdo = $this->spyConnection('mysql');

        $this->assertSame([['name' => 'order-1']], AiGuard::runReadOnlySql(self::QUERY, [], 'spy-mysql'));
        $this->assertSame([
            'SELECT @@SESSION.max_execution_time AS previous',
            'SET SESSION max_execution_time = 5000',
            'SET TRANSACTION READ ONLY',
            self::QUERY,
            'SET SESSION max_execution_time = 0',
        ], $pdo->sent);

        // An explicit option wins over the config
        $pdo->sent = [];
        AiGuard::runReadOnlySql(self::QUERY, [], 'spy-mysql', ['statement_timeout_ms' => 250]);
        $this->assertContains('SET SESSION max_execution_time = 250', $pdo->sent);

        $pdo->sent = [];
        config()->set('ai-guard.llm_guard.sql.statement_timeout_ms', null);
        $this->refreshAiGuard();
        $this->assertSame([['name' => 'order-1']], AiGuard::runReadOnlySql(self::QUERY, [], 'spy-mysql'));
        $this->assertSame(['SET TRANSACTION READ ONLY', self::QUERY], $pdo->sent);
    }

    public function test_mariadb_gets_max_statement_time_in_seconds(): void
    {
        // Laravel 10 connects to MariaDB with the mysql driver; the server version says which it is
        $pdo = $this->spyConnection('mysql', '5.5.5-10.11.6-MariaDB');

        AiGuard::runReadOnlySql(self::QUERY, [], 'spy-mysql');
        $this->assertSame([
            'SELECT @@SESSION.max_statement_time AS previous',
            'SET SESSION max_statement_time = 5.000',
            'SET TRANSACTION READ ONLY',
            self::QUERY,
            'SET SESSION max_statement_time = 0',
        ], $pdo->sent);

        // Laravel 11 and later have a driver of its own for MariaDB
        if (class_exists(\Illuminate\Database\MariaDbConnection::class)) {
            $pdo = $this->spyConnection('mariadb');
            AiGuard::runReadOnlySql(self::QUERY, [], 'spy-mariadb');
            $this->assertContains('SET SESSION max_statement_time = 5.000', $pdo->sent);
        }
    }

    public function test_postgresql_gets_a_local_statement_timeout_and_null_turns_it_off(): void
    {
        $pdo = $this->spyConnection('pgsql');

        $this->assertSame([['name' => 'order-1']], AiGuard::runReadOnlySql(self::QUERY, [], 'spy-pgsql'));
        $this->assertSame(['SET TRANSACTION READ ONLY', 'SET LOCAL statement_timeout = 5000', self::QUERY], $pdo->sent);

        $pdo->sent = [];
        AiGuard::runReadOnlySql(self::QUERY, [], 'spy-pgsql', ['statement_timeout_ms' => null]);
        $this->assertSame(['SET TRANSACTION READ ONLY', self::QUERY], $pdo->sent);
    }

    public function test_sqlite_is_not_limited_and_says_so_once(): void
    {
        config()->set('database.connections.timeout-sqlite', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
        DB::connection('timeout-sqlite')->statement('CREATE TABLE orders (name TEXT)');
        DB::connection('timeout-sqlite')->insert('INSERT INTO orders VALUES (?)', ['order-1']);
        Log::spy();

        // The query still runs: a driver that cannot be limited is reported, not refused
        $this->assertSame([['name' => 'order-1']], AiGuard::runReadOnlySql(self::QUERY, [], 'timeout-sqlite'));
        AiGuard::runReadOnlySql(self::QUERY, [], 'timeout-sqlite');

        $warning = Mockery::on(fn ($message) => is_string($message) && str_contains($message, 'sqlite') && str_contains($message, 'statement_timeout_ms'));
        Log::shouldHaveReceived('warning')->once()->with($warning);

        // With the limit off there is nothing to warn about, even once the process forgets it warned
        $this->forgetWarnings();
        AiGuard::runReadOnlySql(self::QUERY, [], 'timeout-sqlite', ['statement_timeout_ms' => null]);
        Log::shouldHaveReceived('warning')->once()->with($warning);
    }

    public function test_mysql_stops_a_query_that_runs_past_the_limit(): void
    {
        $this->requireDriver(['mysql', 'mariadb']);

        $maria = str_contains((string) DB::connection()->getPdo()->getAttribute(PDO::ATTR_SERVER_VERSION), 'MariaDB')
            || DB::connection()->getDriverName() === 'mariadb';
        $variable = $maria ? 'max_statement_time' : 'max_execution_time';
        $before = DB::selectOne("SELECT @@SESSION.{$variable} AS v")->v;

        $this->assertStopped('/maximum statement execution time exceeded|max_statement_time exceeded/i');

        // The session limit the app had is back once the query is over
        $this->assertEquals($before, DB::selectOne("SELECT @@SESSION.{$variable} AS v")->v);
    }

    public function test_postgresql_stops_a_query_that_runs_past_the_limit(): void
    {
        $this->requireDriver(['pgsql']);

        $before = DB::selectOne('SHOW statement_timeout')->statement_timeout;

        $this->assertStopped('/canceling statement due to statement timeout/i');

        // SET LOCAL ended with the runner's transaction
        $this->assertSame($before, DB::selectOne('SHOW statement_timeout')->statement_timeout);
    }

    private function assertStopped(string $error): void
    {
        // A billion-row count: far longer than the 200 ms limit on any database
        $sql = 'WITH RECURSIVE n (x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 1000) SELECT COUNT(*) AS c FROM n a, n b, n d';
        $started = microtime(true);

        try {
            AiGuard::runReadOnlySql($sql, [], null, ['statement_timeout_ms' => 200]);
            $this->fail('The query ran to the end');
        } catch (QueryException $e) {
            $this->assertMatchesRegularExpression($error, $e->getMessage());
        }

        $this->assertLessThan(30, microtime(true) - $started);
        $this->assertSame(0, DB::transactionLevel());
    }

    /**
     * A connection of the given driver whose PDO is SQLite in memory: it records every statement
     * it is asked to prepare, and answers the driver's SET and SELECT @@ statements itself.
     */
    private function spyConnection(string $driver, string $serverVersion = ''): object
    {
        $pdo = new class('sqlite::memory:') extends PDO
        {
            /** @var array<int, string> */
            public array $sent = [];

            public string $version = '';

            public function prepare(string $query, array $options = []): PDOStatement|false
            {
                $this->sent[] = $query;

                if (preg_match('/^\s*SET\s/i', $query) === 1) {
                    return parent::prepare('SELECT 1');
                }

                if (preg_match('/^\s*SELECT\s+@@/i', $query) === 1) {
                    return parent::prepare('SELECT 0 AS previous');
                }

                return parent::prepare($query, $options);
            }

            public function getAttribute(int $attribute): mixed
            {
                return $attribute === PDO::ATTR_SERVER_VERSION && $this->version !== '' ? $this->version : parent::getAttribute($attribute);
            }
        };

        $pdo->version = $serverVersion;
        $pdo->exec('CREATE TABLE orders (name TEXT)');
        $pdo->exec("INSERT INTO orders VALUES ('order-1')");

        $name = 'spy-'.$driver;
        $config = ['driver' => $driver, 'database' => 'spy', 'prefix' => '', 'name' => $name];
        $class = match ($driver) {
            'pgsql' => PostgresConnection::class,
            'mariadb' => \Illuminate\Database\MariaDbConnection::class,
            default => MySqlConnection::class,
        };

        config()->set("database.connections.{$name}", $config);
        DB::purge($name);
        DB::extend($name, fn () => new $class($pdo, 'spy', '', $config));

        return $pdo;
    }

    /**
     * @param  array<int, string>  $drivers
     */
    private function requireDriver(array $drivers): void
    {
        $driver = DB::connection()->getDriverName();

        if (! in_array($driver, $drivers, true)) {
            $reason = 'Runs only on '.implode(' or ', $drivers).' (CI sets AI_GUARD_TEST_DB_DRIVER); this run uses '.$driver.'.';

            // The testdox printer does not show skip reasons, so say it where it is always seen
            fwrite(STDERR, 'Skipped '.static::class.'::'.$this->name().': '.$reason.PHP_EOL);
            $this->markTestSkipped($reason);
        }
    }

    private function forgetWarnings(): void
    {
        if (property_exists(SqlGuard::class, 'unlimitedDrivers')) {
            (new \ReflectionProperty(SqlGuard::class, 'unlimitedDrivers'))->setValue(null, []);
        }
    }
}
