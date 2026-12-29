<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use JayAnta\AiGuard\Exceptions\UnsafeSqlException;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Tests\TestCase;
use PDO;

/**
 * SqlGuard found tables with a regular expression that took an identifier to be ASCII letters,
 * digits and "_" starting with a letter, and that stopped reading a FROM list at the first thing
 * it did not expect. A table it did not find was never checked against allowed_tables:
 *
 * - AI-12: a name that starts with a digit (MySQL, MariaDB) or holds letters outside ASCII;
 * - AI-28: a name after a comma that follows an ON or USING condition, an index hint, an alias
 *   column list or a quoted alias that reads like a keyword; the first table of a parenthesised
 *   join; a string where a table name goes (SQLite reads FROM 'secrets' as the table secrets);
 *   the PostgreSQL and MySQL TABLE statement; a quoted name of digits, or one with a doubled quote.
 */
class SqlTableNameTest extends TestCase
{
    private const ALLOWED = ['allowed_tables' => ['users']];

    public function test_a_table_name_that_starts_with_a_digit_is_checked(): void
    {
        // Positive control: an allowed table passes and is reported
        $control = AiGuard::checkSql('SELECT * FROM users', self::ALLOWED);
        $this->assertFalse($control['detected'], (string) $control['matched_pattern']);
        $this->assertSame(['users'], $control['tables']);

        $result = AiGuard::checkSql('SELECT * FROM 2fa_codes', self::ALLOWED);
        $this->assertTrue($result['detected']);
        $this->assertSame('table not allowed: 2fa_codes', $result['matched_pattern']);
        $this->assertSame(['2fa_codes'], $result['tables']);

        // The tables a query reads are reported whether or not an allow-list is set
        $this->assertSame(['2fa_codes'], AiGuard::checkSql('SELECT code FROM 2fa_codes WHERE user_id = ?')['tables']);

        foreach ([
            'SELECT * FROM users u JOIN 2fa_codes c ON c.user_id = u.id',
            'SELECT * FROM users, 2fa_codes',
            'SELECT * FROM users WHERE id IN (SELECT user_id FROM 2fa_codes)',
        ] as $sql) {
            $this->assertSame('table not allowed: 2fa_codes', AiGuard::checkSql($sql, self::ALLOWED)['matched_pattern'], $sql);
        }
    }

    public function test_a_table_name_with_letters_outside_ascii_is_checked(): void
    {
        $quoted = AiGuard::checkSql('SELECT * FROM "tëst_secrets"', self::ALLOWED);
        $this->assertTrue($quoted['detected']);
        $this->assertSame('table not allowed: tëst_secrets', $quoted['matched_pattern']);
        $this->assertSame(['tëst_secrets'], $quoted['tables']);

        // Positive control: the same name, allowed, passes and is reported as written
        $allowed = AiGuard::checkSql('SELECT * FROM "tëst_secrets"', ['allowed_tables' => ['tëst_secrets']]);
        $this->assertFalse($allowed['detected'], (string) $allowed['matched_pattern']);
        $this->assertSame(['tëst_secrets'], $allowed['tables']);

        $this->assertSame('table not allowed: tëst_secrets', AiGuard::checkSql('SELECT * FROM tëst_secrets', self::ALLOWED)['matched_pattern']);
        $this->assertSame('table not allowed: ëvil', AiGuard::checkSql('SELECT * FROM ëvil', self::ALLOWED)['matched_pattern']);

        // An allowed name that is only the ASCII start of the real one does not let it through
        $this->assertSame('table not allowed: tëst', AiGuard::checkSql('SELECT * FROM tëst', ['allowed_tables' => ['t']])['matched_pattern']);
    }

    /**
     * Queries that read secrets (or something the check cannot read) while allowed_tables is ['users'].
     *
     * @return array<string, array{0: string, 1: string}>
     */
    public static function hiddenTables(): array
    {
        return [
            'comma after an ON condition' => ['SELECT * FROM users u JOIN users v ON 1 = 1, secrets s', 'table not allowed: secrets'],
            'comma after USING' => ['SELECT * FROM users u JOIN users v USING (id), secrets', 'table not allowed: secrets'],
            'comma after a parenthesised condition' => ['SELECT * FROM users u JOIN users v ON (1 = 1), secrets', 'table not allowed: secrets'],
            'first table of a parenthesised join' => ['SELECT * FROM (secrets CROSS JOIN users)', 'table not allowed: secrets'],
            'NOT INDEXED, then a comma (SQLite)' => ['SELECT * FROM users NOT INDEXED, secrets', 'table not allowed: secrets'],
            'index hint, then a comma (MySQL)' => ['SELECT * FROM users USE INDEX (PRIMARY), secrets', 'table not allowed: secrets'],
            'index hint FOR ORDER BY, then a comma (MySQL)' => ['SELECT * FROM users USE INDEX FOR ORDER BY (PRIMARY), secrets', 'table not allowed: secrets'],
            'index hint FOR GROUP BY, then a comma (MySQL)' => ['SELECT * FROM users u IGNORE KEY FOR GROUP BY (PRIMARY), secrets', 'table not allowed: secrets'],
            'alias column list, then a comma (PostgreSQL)' => ['SELECT * FROM users AS u (a, b), secrets', 'table not allowed: secrets'],
            'quoted alias that reads like a keyword' => ['SELECT * FROM users "where", secrets', 'table not allowed: secrets'],
            'WINDOW as an alias (SQLite)' => ['SELECT * FROM users u JOIN users window ON 1 = 1, secrets', 'table not allowed: secrets'],
            'EXCEPT as an alias (MySQL before 8.0.31)' => ['SELECT * FROM users u JOIN users except ON 1 = 1, secrets', 'table not allowed: secrets'],
            'clause word followed by a comma is an alias' => ['SELECT * FROM users window, secrets', 'table not allowed: secrets'],
            'STRAIGHT_JOIN after an alias spelled like a hint' => ['SELECT * FROM users sql_no_cache STRAIGHT_JOIN secrets', 'table not allowed: secrets'],
            'TABLE statement after UNION' => ['SELECT id FROM users UNION TABLE secrets', 'table not allowed: secrets'],
            'TABLE statement in a subquery' => ['SELECT * FROM users WHERE id IN (TABLE secrets)', 'table not allowed: secrets'],
            'string where a table name goes (SQLite)' => ["SELECT * FROM 'secrets'", 'a string where a table name goes'],
            'string after a comma' => ["SELECT * FROM users, 'secrets'", 'a string where a table name goes'],
            'string after JOIN' => ["SELECT * FROM users JOIN 'secrets' ON 1 = 1", 'a string where a table name goes'],
            'ODBC outer join escape (MySQL)' => ['SELECT * FROM {oj secrets LEFT OUTER JOIN users ON 1 = 1}', 'a table reference that could not be read'],
            'quoted name made of digits' => ['SELECT * FROM "123"', 'table not allowed: 123'],
            'doubled quote inside a quoted name' => ['SELECT * FROM "users""x"', 'table not allowed: users"x'],
            'no-break space inside a name' => ["SELECT * FROM users\u{00A0}x", "table not allowed: users\u{00A0}x"],
            'name that starts with $ (MySQL)' => ['SELECT * FROM $secrets', 'table not allowed: $secrets'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('hiddenTables')]
    public function test_every_table_reference_is_checked(string $sql, string $reason): void
    {
        $result = AiGuard::checkSql($sql, self::ALLOWED);

        $this->assertTrue($result['detected'], 'not refused: '.$sql);
        $this->assertSame($reason, $result['matched_pattern']);
    }

    public function test_the_table_after_only_is_checked(): void
    {
        // An app that allows a table named "only": PostgreSQL reads the table after ONLY
        $options = ['allowed_tables' => ['users', 'only']];

        $allowed = AiGuard::checkSql('SELECT * FROM ONLY users', $options);
        $this->assertFalse($allowed['detected'], (string) ($allowed['matched_pattern'] ?? ''));
        $this->assertSame(['only', 'users'], $allowed['tables']);

        foreach ([
            'SELECT * FROM ONLY secrets',
            'SELECT * FROM ONLY (secrets)',
            'SELECT * FROM users JOIN ONLY secrets ON 1 = 1',
            'SELECT * FROM users, ONLY secrets *',
        ] as $sql) {
            $result = AiGuard::checkSql($sql, $options);
            $this->assertTrue($result['detected'], 'not refused: '.$sql);
            $this->assertSame('table not allowed: secrets', $result['matched_pattern'], $sql);
        }

        // MySQL and SQLite read "only users" as the table only
        $this->assertSame('table not allowed: only', AiGuard::checkSql('SELECT * FROM only users', ['allowed_tables' => ['users']])['matched_pattern']);
    }

    public function test_ordinary_queries_still_pass(): void
    {
        $options = ['allowed_tables' => ['users', 'orders']];

        foreach ([
            'SELECT * FROM users' => ['users'],
            'SELECT u.name, COUNT(*) FROM users u JOIN orders o ON o.user_id = u.id GROUP BY u.name, u.id ORDER BY 2 DESC, 1 LIMIT 10, 20' => ['users', 'orders'],
            'SELECT * FROM users WHERE name IS DISTINCT FROM \'x\'' => ['users'],
            'SELECT SUBSTRING(UPPER(name) FROM 2) FROM users' => ['users'],
            'SELECT EXTRACT(YEAR FROM (created_at)) FROM orders' => ['orders'],
            'SELECT TRIM(LEADING \'0\' FROM CAST(id AS TEXT)) FROM orders' => ['orders'],
            'SELECT STRAIGHT_JOIN * FROM users JOIN orders ON 1 = 1' => ['users', 'orders'],
            'SELECT id FROM users UNION SELECT user_id FROM orders' => ['users', 'orders'],
            'SELECT id FROM users EXCEPT SELECT user_id FROM orders' => ['users', 'orders'],
            'SELECT rank() OVER w, name, id FROM users WINDOW w AS (PARTITION BY id), v AS (ORDER BY name) ORDER BY name, id' => ['users'],
            'SELECT a.apply FROM users a WHERE a.join = 1' => ['users'],
            'SELECT * FROM users LIMIT ?, ?' => ['users'],
            'SELECT * FROM users FORCE INDEX FOR JOIN (PRIMARY) JOIN orders ON 1 = 1' => ['users', 'orders'],
            'SELECT * FROM users USE KEY FOR ORDER BY (PRIMARY) ORDER BY id' => ['users'],
        ] as $sql => $tables) {
            $result = AiGuard::checkSql($sql, $options);

            $this->assertFalse($result['detected'], "{$sql}: ".(string) $result['matched_pattern']);
            $this->assertSame($tables, $result['tables'], $sql);
        }
    }

    public function test_the_hidden_table_never_reaches_the_database(): void
    {
        Schema::create('users', fn ($table) => $table->string('name'));
        Schema::create('secrets', fn ($table) => $table->string('password'));
        DB::table('users')->insert(['name' => 'ann']);
        DB::table('secrets')->insert(['password' => 'hash-of-the-admin-password']);

        // Positive control: an allowed query runs and returns its row
        $this->assertSame([['name' => 'ann']], AiGuard::runReadOnlySql('SELECT name FROM users', [], null, self::ALLOWED));

        foreach ([
            'SELECT u.name, s.password FROM users u JOIN users v ON 1 = 1, secrets s',
            'SELECT * FROM (secrets CROSS JOIN users)',
            "SELECT * FROM 'secrets'",
            'SELECT * FROM users NOT INDEXED, secrets',
        ] as $sql) {
            $rows = null;

            try {
                $rows = AiGuard::runReadOnlySql($sql, [], null, self::ALLOWED);
            } catch (UnsafeSqlException) {
                // Refused before it ran
            }

            $this->assertNull($rows, $sql.' ran and returned: '.json_encode($rows));
        }
    }

    public function test_mysql_reads_a_name_that_starts_with_a_digit_as_a_table(): void
    {
        $this->requireDriver(['mysql', 'mariadb']);

        Schema::create('users', function ($table) {
            $table->id();
            $table->string('name');
        });
        DB::statement('CREATE TABLE 2fa_codes (code VARCHAR(10))');
        DB::statement('CREATE TABLE secrets (password VARCHAR(64))');
        DB::table('users')->insert(['name' => 'ann']);
        DB::insert('INSERT INTO 2fa_codes VALUES (?)', ['123456']);
        DB::insert('INSERT INTO secrets VALUES (?)', ['hash']);

        // The database reads these the way the test assumes: unguarded, they return the rows
        $this->assertSame('123456', DB::selectOne('SELECT code FROM 2fa_codes')->code);
        $this->assertSame('hash', DB::selectOne('SELECT s.password FROM users USE INDEX (PRIMARY), secrets s')->password);

        // TABLE t is MySQL's (8.0.19 and later); MariaDB has no such statement. The guard refuses
        // it on both, below
        $maria = str_contains((string) DB::connection()->getPdo()->getAttribute(PDO::ATTR_SERVER_VERSION), 'MariaDB')
            || DB::connection()->getDriverName() === 'mariadb';
        if (! $maria) {
            $this->assertSame('hash', DB::selectOne('TABLE secrets')->password);
        }

        foreach (['SELECT code FROM 2fa_codes', 'SELECT * FROM users USE INDEX (PRIMARY), secrets', 'SELECT name FROM users UNION TABLE secrets'] as $sql) {
            $this->assertRefusedBeforeItRuns($sql);
        }
    }

    public function test_postgresql_reads_these_names_as_tables(): void
    {
        $this->requireDriver(['pgsql']);

        Schema::create('users', fn ($table) => $table->string('name'));
        DB::statement('CREATE TABLE "tëst_secrets" (password TEXT)');
        DB::statement('CREATE TABLE secrets (password TEXT)');
        DB::table('users')->insert(['name' => 'ann']);
        DB::insert('INSERT INTO "tëst_secrets" VALUES (?)', ['hash-1']);
        DB::insert('INSERT INTO secrets VALUES (?)', ['hash-2']);

        // The database reads these the way the test assumes: unguarded, they return the rows
        $this->assertSame('hash-1', DB::selectOne('SELECT password FROM "tëst_secrets"')->password);
        $this->assertSame('hash-2', DB::selectOne('TABLE secrets')->password);
        $this->assertSame('hash-2', DB::selectOne('SELECT s.password FROM users AS u (n), secrets s')->password);

        foreach (['SELECT password FROM "tëst_secrets"', 'SELECT name FROM users UNION TABLE secrets', 'SELECT * FROM users AS u (n), secrets'] as $sql) {
            $this->assertRefusedBeforeItRuns($sql);
        }
    }

    private function assertRefusedBeforeItRuns(string $sql): void
    {
        $rows = null;

        try {
            $rows = AiGuard::runReadOnlySql($sql, [], null, self::ALLOWED);
        } catch (UnsafeSqlException) {
            // Refused before it ran
        }

        $this->assertNull($rows, $sql.' ran and returned: '.json_encode($rows));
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
}
