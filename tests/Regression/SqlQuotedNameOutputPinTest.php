<?php

namespace JayAnta\AiGuard\Tests\Regression;

use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Services\SqlGuard;
use JayAnta\AiGuard\Tests\TestCase;
use ReflectionMethod;

/**
 * The AI-29 fix decides whether a quoted name needs a space before it from the last two bytes of
 * the code built so far, not from all of it. Two bytes, not one: PCRE's $ also matches before a
 * final newline, so after "FROM\n" the check still sees a word and adds the space, as the code did
 * before the fix. Reading one byte would drop that space. checkSql() reports the same verdict and
 * tables either way, so these cases pin the code and names stripLiterals() builds, in every
 * dialect, as literals recorded from the code before the fix (the fixed code builds the same).
 */
class SqlQuotedNameOutputPinTest extends TestCase
{
    /**
     * @return array<string, array{0: string, 1: string, 2: string, 3: array{detected: bool, matched_pattern: string|null, tables: array<int, string>}}>
     */
    public static function pinned(): array
    {
        return [
            'newline before a quoted name' => [
                "SELECT id FROM\n\"users\"",
                "SELECT id FROM\n users",
                "SELECT id FROM\n \x017573657273\x02 ",
                ['detected' => false, 'matched_pattern' => null, 'tables' => ['users']],
            ],
            'newline before an unquoted name' => [
                "SELECT id FROM\nusers",
                "SELECT id FROM\nusers",
                "SELECT id FROM\nusers",
                ['detected' => false, 'matched_pattern' => null, 'tables' => ['users']],
            ],
            'quoted name at the very start' => [
                '"users"',
                'users',
                " \x017573657273\x02 ",
                ['detected' => true, 'matched_pattern' => 'only SELECT queries are allowed', 'tables' => []],
            ],
        ];
    }

    /**
     * @param  array{detected: bool, matched_pattern: string|null, tables: array<int, string>}  $check
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('pinned')]
    public function test_the_code_built_around_quoted_names_is_pinned(string $sql, string $code, string $names, array $check): void
    {
        $guard = app(SqlGuard::class);
        $strip = new ReflectionMethod($guard, 'stripLiterals');

        foreach (['default', 'postgresql', 'mysql', 'sqlite'] as $dialect) {
            $problem = null;
            $seen = null;
            $built = $strip->invokeArgs($guard, [$sql, &$problem, $dialect, &$seen]);

            $this->assertSame($code, $built, $dialect);
            $this->assertSame($names, $seen, $dialect);
            $this->assertNull($problem, $dialect);
        }

        $result = AiGuard::checkSql($sql, ['allowed_tables' => ['users']]);

        $this->assertSame($check, array_intersect_key($result, $check));
    }
}
