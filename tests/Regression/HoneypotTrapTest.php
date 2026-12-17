<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Http\Middleware\AiGuardMiddleware;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * README and docs/detection.md: honeypot traps are on by default, a request to a trap path scores
 * 100, paths are compared with the request path exactly (ignoring case), and trap_paths replaces
 * the default list. Until this test, nothing in the suite requested a trap path.
 */
class HoneypotTrapTest extends TestCase
{
    private const BROWSER = [
        'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36',
        'Accept' => 'text/html,application/xhtml+xml',
        'Accept-Language' => 'en-US',
    ];

    protected function setUp(): void
    {
        parent::setUp();

        Route::fallback(fn () => response('ok'))->middleware(AiGuardMiddleware::class);
    }

    private function trapsLogged(): int
    {
        return AiThreatLog::where('threat_type', 'honeypot_trap')->count();
    }

    public function test_a_default_trap_path_scores_100_and_is_logged(): void
    {
        // Positive control: an ordinary path from the same browser is not a trap
        $this->get('/blog/hello', self::BROWSER)->assertOk();
        $this->assertSame(0, $this->trapsLogged());

        $this->get('/wp-login.php', self::BROWSER)->assertOk();

        $log = AiThreatLog::where('threat_type', 'honeypot_trap')->sole();
        $this->assertSame(100, $log->confidence_score);
        $this->assertSame('/wp-login.php', $log->matched_pattern);
        $this->assertSame('logged', $log->action_taken);
    }

    public function test_block_mode_refuses_a_trap_path(): void
    {
        config()->set('ai-guard.mode', 'block');
        $this->refreshAiGuard();

        $this->get('/blog/hello', self::BROWSER)->assertOk();
        $this->get('/.env', self::BROWSER)->assertForbidden();
        $this->assertSame('blocked', AiThreatLog::where('threat_type', 'honeypot_trap')->sole()->action_taken);
    }

    public function test_the_path_must_match_exactly_ignoring_case(): void
    {
        $this->get('/WP-LOGIN.PHP', self::BROWSER)->assertOk();
        $this->assertSame(1, $this->trapsLogged());

        // A longer path that starts with a trap path is not the trap
        $this->get('/wp-login.php.bak', self::BROWSER)->assertOk();
        $this->get('/wp-admin/edit.php', self::BROWSER)->assertOk();
        $this->assertSame(1, $this->trapsLogged());
    }

    public function test_trap_paths_replaces_the_default_list(): void
    {
        config()->set('ai-guard.honeypot.trap_paths', ['/secret-trap']);
        $this->refreshAiGuard();

        $this->get('/secret-trap', self::BROWSER)->assertOk();
        $this->assertSame(1, $this->trapsLogged());

        $this->get('/wp-login.php', self::BROWSER)->assertOk();
        $this->assertSame(1, $this->trapsLogged());
    }

    public function test_a_disabled_honeypot_logs_nothing(): void
    {
        config()->set('ai-guard.honeypot.enabled', false);
        $this->refreshAiGuard();

        $this->get('/wp-login.php', self::BROWSER)->assertOk();
        $this->assertSame(0, $this->trapsLogged());
    }
}
