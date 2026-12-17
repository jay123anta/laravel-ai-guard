<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use JayAnta\AiGuard\Exceptions\UnsafeSqlException;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * SqlGuard read every query one way: "--" as a comment only before whitespace (MySQL), "[...]" as
 * a quoted name (SQLite, SQL Server), "$tag$...$tag$" as a string (PostgreSQL), and MariaDB's
 * executable "/*M! ... *\/" as a plain comment. Each database that reads one of those differently
 * ran code the check never saw: a UNION over a table outside allowed_tables, a subquery inside a
 * PostgreSQL ARRAY[...], or a second statement.
 */
class SqlGuardDialectTest extends TestCase
{
    private const OPTIONS = ['allowed_tables' => ['orders']];

    /**
     * Queries that some database reads as touching users (or a catalog, or a second statement).
     *
     * @return array<string, array{0: string, 1: string}>
     */
    public static function hiddenCode(): array
    {
        return [
            // PostgreSQL, SQLite and SQL Server end the line at "--x"; MySQL reads "- -x" and a string
            'dash comment hides a union' => ["SELECT name FROM orders --x'\nUNION SELECT password FROM users --'", 'table not allowed: users'],
            'dash comment hides a statement' => ["SELECT name FROM orders --x'\n; DELETE FROM users; --'", 'more than one statement'],
            // MySQL also ends the line when a control character follows "--"
            'dash and control character' => ["SELECT name FROM orders --\x01'\nUNION SELECT password FROM users --'", 'table not allowed: users'],
            // PostgreSQL reads [ ] as an array subscript or constructor, not as a quoted name
            'array hides a subquery' => ['SELECT ARRAY[(SELECT password FROM users LIMIT 1)] AS a FROM orders', 'table not allowed: users'],
            'array hides a catalog' => ["SELECT ARRAY[(SELECT string_agg(tablename, ',') FROM pg_tables)] AS a FROM orders", 'system table: pg_tables'],
            'array hides a function' => ["SELECT ARRAY[(SELECT pg_read_file('/etc/passwd'))] AS a FROM orders", 'dangerous function: pg_read_file'],
            // MySQL reads $a$ as a name, not as a PostgreSQL dollar-quoted string
            'dollar names hide a subquery' => ['SELECT 1 AS $a$, (SELECT password FROM users LIMIT 1) AS $a$ FROM orders', 'table not allowed: users'],
            // MariaDB runs the contents of /*M! ... */
            'mariadb executable comment' => ['SELECT name /*M! , (SELECT password FROM users LIMIT 1) */ FROM orders', 'executable comment'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('hiddenCode')]
    public function test_code_one_database_would_run_is_checked(string $sql, string $reason): void
    {
        $result = AiGuard::checkSql($sql, self::OPTIONS);

        $this->assertTrue($result['detected'], 'not refused: '.$sql);
        $this->assertSame($reason, $result['matched_pattern']);
    }

    public function test_queries_every_database_reads_alike_still_pass(): void
    {
        $safe = [
            'SELECT name FROM orders',
            "SELECT name FROM orders -- a note\nWHERE id > 1",
            'SELECT ARRAY[1, 2] AS a, tags[1] AS first_tag FROM orders',
            'SELECT [name] FROM [orders]',
            'SELECT 5 - -3 AS n FROM orders',
            'SELECT name FROM orders WHERE id = $1',
            "SELECT name FROM orders /* note */ WHERE name <> 'it''s'",
        ];

        foreach ($safe as $sql) {
            $result = AiGuard::checkSql($sql, self::OPTIONS);

            $this->assertFalse($result['detected'], "{$sql}: ".(string) $result['matched_pattern']);
            $this->assertSame(['orders'], $result['tables'], $sql);
        }

        // The MySQL reading of "1--1" is still reported as the statement boundary it hides
        $this->assertSame('more than one statement', AiGuard::checkSql('SELECT 1--1; DROP TABLE users')['matched_pattern']);
    }

    public function test_the_hidden_union_never_reaches_the_database(): void
    {
        Schema::create('orders', fn ($table) => $table->string('name'));
        Schema::create('users', fn ($table) => $table->string('password'));
        DB::table('orders')->insert(['name' => 'order-1']);
        DB::table('users')->insert(['password' => 'hash-of-the-admin-password']);

        // Positive control: an allowed query runs and returns its row
        $this->assertSame([['name' => 'order-1']], AiGuard::runReadOnlySql('SELECT name FROM orders', [], null, self::OPTIONS));

        $rows = null;

        try {
            $rows = AiGuard::runReadOnlySql("SELECT name FROM orders --x'\nUNION SELECT password FROM users --'", [], null, self::OPTIONS);
        } catch (UnsafeSqlException) {
            // Refused before it ran
        }

        $this->assertNull($rows, 'the query ran and returned: '.json_encode($rows));
    }
}
