<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Closure;
use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Support\UrlHost;
use JayAnta\AiGuard\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresFunction;

/**
 * The egress check reads every string in a tool call's arguments, and nothing caps their size.
 * The scan for URLs restarted its scheme pattern at every position of a long run of letters, so
 * on 3.1.0 a 1 MB argument of hex or letters took over a minute, and the reading of userinfo and
 * backslashes added in 4.0.0 made 256 KB take up to 36 seconds. It held every match at once too:
 * 1 MB of "//a " took about 84 MB. The scan is now linear in time and holds one match at a time,
 * and what it finds is unchanged.
 */
class UrlScanLinearTimeTest extends TestCase
{
    /** Generous: each value takes under 0.4 s on the machine that found this */
    private const SECONDS = 5.0;

    private const MEGABYTE = 1048576;

    /**
     * @return array<string, array{0: Closure(): string, 1: array<int, string>}>
     */
    public static function longValues(): array
    {
        $bs = chr(92);
        $mb = self::MEGABYTE;

        return [
            'hex' => [fn () => str_repeat('0123456789abcdef', intdiv($mb, 16)), []],
            'letters and dots' => [fn () => str_repeat('a.', intdiv($mb, 2)), []],
            'letters, then a colon' => [fn () => str_repeat('a', $mb).':', []],
            'letters, then a backslash' => [fn () => str_repeat('a', $mb).$bs, []],
            'a long local part, then a dotted domain' => [fn () => str_repeat('a', intdiv($mb, 2)).'@'.str_repeat('a.', intdiv($mb, 4)).'1', []],
            '"http:" and a name, repeated' => [fn () => str_repeat('http:a ', intdiv($mb, 7)), ['']],
            'backslashes' => [fn () => str_repeat($bs, $mb), ['']],
            'a name made of escapes' => [fn () => str_repeat('a'.$bs, intdiv($mb, 2)).'.com', ['']],
        ];
    }

    /**
     * @param  Closure(): string  $make
     * @param  array<int, string>  $expected
     */
    #[DataProvider('longValues')]
    public function test_a_long_argument_is_read_in_linear_time(Closure $make, array $expected): void
    {
        $value = $make();

        $started = microtime(true);
        $hosts = UrlHost::hostsIn(['v' => $value]);
        $seconds = microtime(true) - $started;

        $this->assertSame($expected, $hosts);
        $this->assertLessThan(self::SECONDS, $seconds, sprintf('%d bytes took %.1f s', strlen($value), $seconds));
    }

    public function test_a_destination_after_a_long_run_is_still_found(): void
    {
        config()->set('ai-guard.llm_guard.tools.policies', ['send' => ['effect' => 'egress']]);
        config()->set('ai-guard.llm_guard.tools.egress_domains', ['example.com']);
        $this->refreshAiGuard();

        $hex = str_repeat('0123456789abcdef', intdiv(self::MEGABYTE, 16));

        // Positive control: the long value alone, and with an allowed URL after it, passes
        $this->assertTrue(AiGuard::authorizeTool('send', ['body' => $hex])->allowed());
        $this->assertTrue(AiGuard::authorizeTool('send', ['body' => $hex.' https://example.com/x'])->allowed());

        $started = microtime(true);
        $decision = AiGuard::authorizeTool('send', ['body' => $hex.' https://evil.com/x']);
        $this->assertLessThan(self::SECONDS, microtime(true) - $started);

        $this->assertTrue($decision->denied());
        $this->assertStringContainsString('evil.com', (string) $decision->reason);

        // An address at the end of a long local part, and a URL run on with an "@" past a long value
        $this->assertSame(['evil.com'], UrlHost::hostsIn(['v' => str_repeat('a', self::MEGABYTE).'@evil.com']));
        $this->assertSame([''], UrlHost::hostsIn(['v' => 'http://example.com'.str_repeat(' ', self::MEGABYTE).'@b.com/x']));

        // Every one of many URLs is still read
        $urls = implode(' ', array_map(fn (int $i) => 'http://h'.$i.'.com', range(1, 50000)));
        $this->assertCount(50000, UrlHost::hostsIn(['v' => $urls]));
    }

    #[RequiresFunction('memory_reset_peak_usage')]
    public function test_a_long_argument_is_read_without_holding_every_match(): void
    {
        $bs = chr(92);

        foreach (['//a ' => ['a'], $bs => ['']] as $unit => $expected) {
            $value = str_repeat((string) $unit, intdiv(self::MEGABYTE, strlen((string) $unit)));

            memory_reset_peak_usage();
            $before = memory_get_usage();
            $hosts = UrlHost::hostsIn(['v' => $value]);
            $extra = memory_get_peak_usage() - $before;

            $this->assertSame($expected, $hosts);
            $this->assertLessThan(16 * 1024 * 1024, $extra, sprintf('%s: %.0f MB held for 1 MB', json_encode($unit), $extra / 1048576));
        }
    }
}
