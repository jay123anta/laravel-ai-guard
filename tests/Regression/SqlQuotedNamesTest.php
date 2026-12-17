<?php

namespace JayAnta\AiGuard\Tests\Regression;

use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * AI-29: for every quoted name, the SQL check ran a regular expression over all the code read so
 * far, so its time grew with the square of the number of quoted names: 20,000 of them took about
 * 15 seconds on the machine that found it, on any route that checks model-written SQL. It now
 * looks at the end of that code only, and reads the query exactly as before.
 */
class SqlQuotedNamesTest extends TestCase
{
    private const NAMES = 20000;

    /** Generous: the check takes under 0.2 s on the machine that found it once the time is linear */
    private const SECONDS = 5.0;

    public function test_twenty_thousand_quoted_names_are_checked_in_linear_time(): void
    {
        $columns = implode(', ', array_map(fn (int $i) => '"c'.$i.'"', range(1, self::NAMES)));

        $started = microtime(true);
        $result = AiGuard::checkSql("SELECT {$columns} FROM \"users\"", ['allowed_tables' => ['users']]);
        $seconds = microtime(true) - $started;

        // The check ran to the end: it read the table after the names, and allowed it
        $this->assertFalse($result['detected'], (string) ($result['matched_pattern'] ?? ''));
        $this->assertSame(['users'], $result['tables']);

        $this->assertLessThan(self::SECONDS, $seconds, sprintf('%d quoted names took %.1f s', self::NAMES, $seconds));

        // Control: the same query naming a table that is not allowed is still refused
        $refused = AiGuard::checkSql("SELECT {$columns} FROM \"secrets\"", ['allowed_tables' => ['users']]);
        $this->assertSame('table not allowed: secrets', $refused['matched_pattern']);
    }
}
