<?php

namespace JayAnta\AiGuard\Tests\Regression;

use JayAnta\AiGuard\Services\TaintTracker;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * Since the MCP state is keyed per user, how long taint and the max_calls count last decides what
 * they mean: 24 hours, fixed in the code with no setting. llm_guard.tools.taint_ttl_seconds now
 * holds it, with the same default, and the docs name it with that value.
 */
class McpWindowConfigTest extends TestCase
{
    public function test_the_window_has_a_setting_whose_default_matches_the_docs(): void
    {
        $this->assertSame(86400, config('ai-guard.llm_guard.tools.taint_ttl_seconds'));

        $root = dirname(__DIR__, 2);
        $this->assertStringContainsString("'taint_ttl_seconds' => 86400,", (string) file_get_contents($root.'/config/ai-guard.php'));

        foreach (['docs/llm-features.md', 'UPGRADE.md', 'CHANGELOG.md'] as $doc) {
            $text = (string) file_get_contents($root.'/'.$doc);
            $this->assertMatchesRegularExpression('/`(llm_guard\.tools\.)?taint_ttl_seconds` \(86400/', $text, $doc);
        }
    }

    public function test_taint_and_the_call_count_last_as_long_as_the_setting_says(): void
    {
        // The default: still tainted a second before 24 hours have passed. Each check uses a new
        // tracker, as the next request would: a tracker also remembers taint for its own request
        $this->freezeTime();
        $this->tracker()->taint('scope-a', 'fetch_page');
        $this->travel(86399)->seconds();
        $this->assertTrue($this->tracker()->isTainted('scope-a'));
        $this->travel(2)->seconds();
        $this->assertFalse($this->tracker()->isTainted('scope-a'));

        config()->set('ai-guard.llm_guard.tools.taint_ttl_seconds', 60);

        $this->tracker()->taint('scope-b', 'fetch_page');
        $this->assertSame(1, $this->tracker()->countToolCall('scope-b'));
        $this->assertSame(2, $this->tracker()->countToolCall('scope-b'));

        $this->travel(59)->seconds();
        $this->assertTrue($this->tracker()->isTainted('scope-b'));
        $this->assertSame(3, $this->tracker()->countToolCall('scope-b'));

        $this->travel(2)->seconds();
        $this->assertFalse($this->tracker()->isTainted('scope-b'));
        $this->assertSame(1, $this->tracker()->countToolCall('scope-b'), 'the call count starts again once the window has passed');
    }

    private function tracker(): TaintTracker
    {
        $this->refreshAiGuard();

        return app(TaintTracker::class);
    }
}
