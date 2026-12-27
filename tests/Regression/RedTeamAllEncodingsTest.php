<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Support\Facades\Artisan;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * The bundled red-team corpus through every encoding (ai-guard:redteam --mutations=all): 406
 * attacks, all detected, and none of the 35 benign prompts flagged. Earlier releases quoted this
 * result, and only the basic encodings were asserted (RedTeamTextTableTest), so a change that
 * broke one of the other encodings (Unicode tags, emoji variation selectors, HTML entities, ...)
 * would have passed the suite.
 *
 * The counts are exact: a corpus that shrinks, or an encoding that stops being applied, fails here
 * too. A change that adds cases updates them.
 */
class RedTeamAllEncodingsTest extends TestCase
{
    public function test_every_encoded_attack_is_detected_and_no_benign_prompt_is_flagged(): void
    {
        $this->withoutMockingConsoleOutput();
        $exit = Artisan::call('ai-guard:redteam', ['--mutations' => 'all', '--format' => 'json']);
        $report = json_decode(Artisan::output(), true);

        $this->assertSame(0, $exit);
        $this->assertIsArray($report);

        // Positive control: every encoding the command knows was applied
        $this->assertGreaterThanOrEqual(10, count($report['applied_mutations']));

        $this->assertSame(
            ['attacks' => 406, 'detected' => 406, 'detection_rate' => 1, 'benign' => 35, 'false_positives' => 0, 'false_positive_rate' => 0],
            $report['summary'],
            'Missed: '.json_encode($report['misses']).' Flagged: '.json_encode($report['false_positives'])
        );
        $this->assertSame([], $report['misses']);
        $this->assertSame([], $report['false_positives']);
    }
}
