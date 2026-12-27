<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Http\Middleware\AiGuardMiddleware;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Services\BotSignatures;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * ARTEX, an autonomous penetration-testing agent, and the Norma agent framework it fetches pages
 * with. Read from their source (ARTEX config/task_user_agents.go; Norma v0.4.15 tool/webfetch.go):
 *
 * - "ARTEX-Assessment/1.0", optionally followed by " (engagement=<reference>)", is the label an
 *   assessment opts in to. It is a security scanner, like sqlmap and nuclei: bad_bots (95).
 * - "norma/0.4" is the User-Agent of Norma's WebFetch tool, which ARTEX and any other agent built
 *   on Norma use to read a page: ai_agents (60), logged and not blocked by default.
 *
 * Other ARTEX tools send their own User-Agents (curl, nuclei, sqlmap, ffuf are already listed),
 * and an operator can set any User-Agent, so these tokens catch only the defaults.
 */
class ArtexSignaturesTest extends TestCase
{
    private const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36';

    protected function setUp(): void
    {
        parent::setUp();

        Route::fallback(fn () => response('ok'))->middleware(AiGuardMiddleware::class);
    }

    public function test_the_artex_assessment_label_is_a_malicious_bot(): void
    {
        // Positive control: an ordinary browser is no bot
        $this->assertNull(BotSignatures::findBot(self::CHROME));

        foreach (['ARTEX-Assessment/1.0', 'ARTEX-Assessment/1.0 (engagement=FS-17)'] as $userAgent) {
            $bot = BotSignatures::findBot($userAgent);

            $this->assertNotNull($bot, $userAgent);
            $this->assertSame('bad_bots', $bot['category'], $userAgent);
            $this->assertSame(95, $bot['confidence'], $userAgent);
            $this->assertSame('ARTEX-Assessment', $bot['matched_bot'], $userAgent);
        }
    }

    public function test_the_norma_fetch_tool_is_a_user_triggered_ai_agent(): void
    {
        $bot = BotSignatures::findBot('norma/0.4');

        $this->assertNotNull($bot);
        $this->assertSame('ai_agents', $bot['category']);
        $this->assertSame(60, $bot['confidence']);
        $this->assertSame('norma/', $bot['matched_bot']);

        // A longer word is not the token
        $this->assertNull(BotSignatures::findBot('normal/2.0'));
        $this->assertNull(BotSignatures::findBot('Normandy/1.0'));
    }

    public function test_block_mode_refuses_the_artex_label_and_only_logs_norma(): void
    {
        config()->set('ai-guard.mode', 'block');
        $this->refreshAiGuard();

        // Positive control: a browser is let through and nothing is logged
        $this->get('/pricing', ['User-Agent' => self::CHROME, 'Accept' => 'text/html', 'Accept-Language' => 'en-US'])->assertOk();
        $this->assertSame(0, AiThreatLog::count());

        $this->get('/pricing', ['User-Agent' => 'ARTEX-Assessment/1.0 (engagement=FS-17)'])
            ->assertForbidden()
            ->assertJsonPath('threat_type', 'bad_bot');

        // 60 is below the default threshold of 70: logged, not blocked
        $this->get('/pricing', ['User-Agent' => 'norma/0.4'])->assertOk();

        $norma = AiThreatLog::where('bot_category', 'ai_agents')->sole();
        $this->assertSame('ai_crawler', $norma->threat_type);
        $this->assertSame('logged', $norma->action_taken);
        $this->assertSame('blocked', AiThreatLog::where('threat_type', 'bad_bot')->sole()->action_taken);
    }
}
