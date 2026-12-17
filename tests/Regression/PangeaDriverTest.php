<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use JayAnta\AiGuard\Services\MlDetector;
use JayAnta\AiGuard\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * The pangea driver reads result.prompt_injection.detected. No local source confirms that this is
 * the field Pangea's current API returns (the CHANGELOG records that its published API names
 * result.detectors.prompt_injection.detected), so the driver is experimental: it says so once when
 * it is used, and a reply in any other shape is no opinion, never a score.
 */
class PangeaDriverTest extends TestCase
{
    /** Reply body served by the single callback stub analyze() registers */
    private mixed $reply = null;

    private bool $stubbed = false;

    private function usePangea(): void
    {
        config()->set('ai-guard.ml_detection.enabled', true);
        config()->set('ai-guard.ml_detection.driver', 'pangea');
        config()->set('ai-guard.ml_detection.drivers.pangea.api_key', 'test-key');
        // Keeps the "never lower a score at or above the threshold" rule out of the way
        config()->set('ai-guard.confidence_threshold', 100);
        $this->refreshAiGuard();
    }

    /**
     * One regex result through the pangea driver, whose reply is $body. A score of 0 is sent as a
     * classifier-first route sends it.
     */
    private function analyze(mixed $body, int $regexScore, ?MlDetector $detector = null): array
    {
        // Http::fake() keeps the first stub that matches a URL, so one callback serves every case
        $this->reply = $body;
        if (! $this->stubbed) {
            $this->stubbed = true;
            Http::fake(fn () => Http::response($this->reply));
        }

        return ($detector ?? app(MlDetector::class))->analyze('some user text', [
            'detected' => $regexScore >= 50,
            'threat_type' => $regexScore > 0 ? 'prompt_injection' : null,
            'confidence_score' => $regexScore,
            'matched_pattern' => $regexScore > 0 ? 'regex_pattern' : null,
        ], $regexScore === 0);
    }

    public function test_the_driver_says_once_that_it_is_experimental(): void
    {
        Log::spy();
        $this->usePangea();
        $detector = app(MlDetector::class);

        $this->analyze(['result' => ['prompt_injection' => ['detected' => true]]], 60, $detector);
        $this->analyze(['result' => ['prompt_injection' => ['detected' => false]]], 60, $detector);

        // Both queries were sent and read: the warning does not stop the driver
        Http::assertSentCount(2);

        // Once, naming the field it reads, and never carrying the prompt
        Log::shouldHaveReceived('warning')
            ->withArgs(fn ($message, $context = []) => str_contains((string) $message, 'pangea driver is experimental')
                && str_contains((string) $message, 'result.prompt_injection.detected')
                && ($context['driver'] ?? null) === 'pangea'
                && ! str_contains((string) $message.json_encode($context), 'some user text'))
            ->once();
    }

    public function test_other_drivers_do_not_say_it(): void
    {
        Log::spy();
        config()->set('ai-guard.ml_detection.enabled', true);
        config()->set('ai-guard.ml_detection.driver', 'custom');
        config()->set('ai-guard.ml_detection.drivers.custom.url', 'https://ml.internal.test/score');
        $this->refreshAiGuard();

        // Positive control: the custom driver was queried and its score read
        $this->assertSame(93, $this->analyze(['score' => 93], 0)['confidence_score']);
        Http::assertSentCount(1);

        Log::shouldNotHaveReceived('warning', fn ($message, $context = []) => str_contains((string) $message, 'experimental'));
    }

    /**
     * @return array<string, array{0: mixed}>
     */
    public static function unexpectedReplies(): array
    {
        return [
            'the verdict under result.detectors, detected' => [['status' => 'Success', 'result' => ['detectors' => ['prompt_injection' => ['detected' => true]]]]],
            'the verdict under result.detectors, not detected' => [['status' => 'Success', 'result' => ['detectors' => ['prompt_injection' => ['detected' => false]]]]],
            'an HTML page' => ['<html><body>502 Bad Gateway</body></html>'],
            'an empty body' => [''],
            'detected as 1' => [['result' => ['prompt_injection' => ['detected' => 1]]]],
            'detected as 0' => [['result' => ['prompt_injection' => ['detected' => 0]]]],
            'detected as the string "false"' => [['result' => ['prompt_injection' => ['detected' => 'false']]]],
            'detected as null' => [['result' => ['prompt_injection' => ['detected' => null]]]],
            'prompt_injection as a boolean' => [['result' => ['prompt_injection' => true]]],
            'a list' => [[['detected' => false], ['detected' => true]]],
        ];
    }

    #[DataProvider('unexpectedReplies')]
    public function test_an_unexpected_reply_is_no_opinion(mixed $body): void
    {
        $this->usePangea();

        // Positive controls: the documented shape is read both ways
        $this->assertSame(27, $this->analyze(['result' => ['prompt_injection' => ['detected' => false]]], 60)['confidence_score']);
        $this->assertSame(81, $this->analyze(['result' => ['prompt_injection' => ['detected' => true]]], 60)['confidence_score']);

        // A detection is not talked down, a borderline score is not moved either way, and text the
        // regex passed is not flagged
        foreach ([80, 60, 0] as $score) {
            $result = $this->analyze($body, $score);

            $this->assertSame($score, $result['confidence_score'], "regex score {$score}");
            $this->assertSame($score > 0 ? 'regex_pattern' : null, $result['matched_pattern'], "regex score {$score}");
            $this->assertSame($score >= 50, $result['detected'], "regex score {$score}");
        }
    }
}
