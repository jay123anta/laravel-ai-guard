<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Http\Request;
use JayAnta\AiGuard\Services\HoneypotService;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

/**
 * The honeypot runs on every request, outside any try/catch, so a regex that fails (a PCRE limit
 * on hostile input) must leave the request unflagged rather than raise.
 *
 * A pattern PHP has already compiled with JIT ignores a backtrack limit set at runtime, so the test
 * runs in its own process and forces the failure before anything compiles the pattern.
 */
class HoneypotRegexFailureTest extends TestCase
{
    #[RunInSeparateProcess]
    public function test_a_regex_failure_in_the_unsigned_jwt_check_leaves_the_request_unflagged(): void
    {
        $service = new HoneypotService(['honeypot' => ['enabled' => true, 'unsigned_jwt' => true, 'probe_markers' => [], 'probe_headers' => []]]);
        $request = Request::create('/sso/callback?token=eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.');

        $jit = (string) ini_get('pcre.jit');
        $limit = (string) ini_get('pcre.backtrack_limit');

        try {
            ini_set('pcre.jit', '0');
            ini_set('pcre.backtrack_limit', '1');
            $result = $service->detect($request);
            $error = preg_last_error();
        } finally {
            ini_set('pcre.jit', $jit);
            ini_set('pcre.backtrack_limit', $limit);
        }

        // The check did reach the regex and the regex did fail
        $this->assertSame(PREG_BACKTRACK_LIMIT_ERROR, $error);
        $this->assertFalse($result['detected']);

        // Positive control: the same request is flagged once the regex can run
        $this->assertTrue($service->detect($request)['detected']);
    }
}
