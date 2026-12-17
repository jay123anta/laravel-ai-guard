<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Http\Middleware\AiGuardMiddleware;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * README ("optional Slack alerts"), docs/detection.md (Alerts) and config/ai-guard.php: with
 * alerts.slack_webhook set, a detection scoring at or above alert_threshold whose action is in
 * alert_on is posted to the webhook. Until this test, nothing in the suite checked an alert.
 */
class SlackAlertTest extends TestCase
{
    private const WEBHOOK = 'https://hooks.slack.test/services/T000/B000/XXXX';

    private const GPTBOT = 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.1; +https://openai.com/gptbot)';

    private const SEARCHBOT = 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot';

    protected function setUp(): void
    {
        parent::setUp();

        Http::fake([self::WEBHOOK => Http::response('ok')]);
        Route::middleware(AiGuardMiddleware::class)->get('/page', fn () => response('ok'));
    }

    private function alerts(array $settings): void
    {
        config()->set('ai-guard.alerts', array_merge(['slack_webhook' => self::WEBHOOK], $settings));
        $this->refreshAiGuard();
    }

    private function visit(string $userAgent): void
    {
        $this->get('/page', ['User-Agent' => $userAgent, 'Accept-Language' => 'en'])->assertOk();
    }

    public function test_a_detection_at_the_threshold_is_posted_to_the_webhook(): void
    {
        // GPTBot scores 95: at or above a threshold of 95, so it is sent
        $this->alerts(['alert_threshold' => 95]);

        $this->visit(self::GPTBOT);

        Http::assertSentCount(1);
        Http::assertSent(function (HttpRequest $request) {
            $fields = collect($request['attachments'][0]['fields'] ?? [])->pluck('value', 'title');

            return $request->url() === self::WEBHOOK
                && $request['text'] === '🚨 AI Guard Alert'
                && $fields['Threat Type'] === 'ai_crawler'
                && $fields['Source'] === 'GPTBot'
                && $fields['Confidence'] === 95;
        });
    }

    public function test_a_detection_below_the_threshold_is_not_posted(): void
    {
        $this->alerts(['alert_threshold' => 90]);

        // OAI-SearchBot scores 65: logged, but below the threshold
        $this->visit(self::SEARCHBOT);
        Http::assertNothingSent();

        // Positive control: the same settings alert on GPTBot (95)
        $this->visit(self::GPTBOT);
        Http::assertSentCount(1);
    }

    public function test_only_the_actions_in_alert_on_are_posted(): void
    {
        // log_only mode: the action is 'logged', which this list leaves out
        $this->alerts(['alert_threshold' => 90, 'alert_on' => ['blocked', 'rate_limited']]);
        $this->visit(self::GPTBOT);
        Http::assertNothingSent();

        config()->set('ai-guard.mode', 'block');
        $this->refreshAiGuard();
        $this->get('/page', ['User-Agent' => self::GPTBOT, 'Accept-Language' => 'en'])->assertForbidden();
        Http::assertSentCount(1);
    }

    public function test_no_webhook_sends_nothing(): void
    {
        $this->alerts(['slack_webhook' => null, 'alert_threshold' => 90]);

        $this->visit(self::GPTBOT);

        Http::assertNothingSent();
    }
}
