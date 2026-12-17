<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Support\Facades\Artisan;
use JayAnta\AiGuard\Services\LlmOutputGuard;
use JayAnta\AiGuard\Services\PromptInjectionDetector;
use JayAnta\AiGuard\Services\RedTeam;
use JayAnta\AiGuard\Services\SafeRenderer;
use JayAnta\AiGuard\Services\SqlGuard;
use JayAnta\AiGuard\Services\ToolCallScanner;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * AG-30: the text table divided each category's flagged cases by all of its cases, controls
 * included, so egress, sql and render read 80%, 80% and 87.5% while the summary said 100%. The
 * rate now counts attacks only, and controls get columns of their own. The JSON report is unchanged.
 */
class RedTeamTextTableTest extends TestCase
{
    /**
     * @param  array<string, mixed>  $options
     */
    private function redTeam(array $options): string
    {
        // Artisan::output() is only captured when the console is not mocked
        $this->withoutMockingConsoleOutput();
        Artisan::call('ai-guard:redteam', $options);

        return Artisan::output();
    }

    /**
     * The category rows of the text table: category => [attacks, detected, rate, controls, flagged]
     *
     * @return array<string, array<int, string>>
     */
    private function rows(string $output): array
    {
        $rows = [];
        foreach (explode("\n", $output) as $line) {
            $cells = array_map('trim', explode('|', trim($line)));
            if (count($cells) === 8 && in_array($cells[1], RedTeam::CATEGORIES, true)) {
                $rows[$cells[1]] = array_slice($cells, 2, 5);
            }
        }

        return $rows;
    }

    /**
     * Regression for AG-30 (the text rate of a category with controls equals the summary's)
     */
    public function test_the_rate_of_a_category_with_controls_equals_the_summary_rate(): void
    {
        $rows = $this->rows($this->redTeam([]));
        $report = json_decode($this->redTeam(['--format' => 'json']), true);
        $this->assertIsArray($report);

        $summary = $report['summary'];
        $this->assertSame(1.0, (float) $summary['detection_rate'], 'the shipped corpus is fully detected');
        $summaryRate = number_format(100 * $summary['detection_rate'], 1).'%';

        // Control: every category has a row, and the three with controls show them
        $this->assertSame(array_keys($report['categories']), array_keys($rows));
        $this->assertSame(['2', '2', '1'], [$rows['egress'][3], $rows['sql'][3], $rows['render'][3]]);

        foreach (['egress', 'sql', 'render'] as $category) {
            $this->assertSame($summaryRate, $rows[$category][2], "{$category}: the rate is over its attacks only");
        }

        // The split adds up to the JSON report: attacks plus controls are the category's cases
        $attacks = $controls = $flagged = 0;
        foreach ($rows as $category => [$categoryAttacks, , , $categoryControls, $categoryFlagged]) {
            $this->assertSame($report['categories'][$category]['cases'], (int) $categoryAttacks + (int) $categoryControls, $category);
            $attacks += (int) $categoryAttacks;
            $controls += (int) $categoryControls;
            $flagged += (int) $categoryFlagged;
        }
        $this->assertSame([$summary['attacks'], $summary['benign'], $summary['false_positives']], [$attacks, $controls, $flagged]);
        $this->assertSame(['0', '—', '—', '30', '0'], $rows['benign']);
    }

    /**
     * Regression for AG-30 (a missed attack lowers its own category's rate, and a flagged control
     * is counted as its category's false positive, not as a detection)
     */
    public function test_a_miss_and_a_false_positive_land_in_their_own_rows(): void
    {
        $cases = RedTeam::cases([], []);
        $miss = collect($cases)->first(fn (array $case) => $case['category'] === 'egress' && $case['attack'])['id'];
        $falsePositive = collect($cases)->first(fn (array $case) => $case['category'] === 'sql' && ! $case['attack'])['id'];

        $this->app->instance(RedTeam::class, new class($miss, $falsePositive, $this->app->make(PromptInjectionDetector::class), $this->app->make(ToolCallScanner::class), $this->app->make(LlmOutputGuard::class), $this->app->make(SqlGuard::class), $this->app->make(SafeRenderer::class)) extends RedTeam
        {
            public function __construct(private string $miss, private string $falsePositive, PromptInjectionDetector $input, ToolCallScanner $tools, LlmOutputGuard $output, SqlGuard $sql, SafeRenderer $renderer)
            {
                parent::__construct($input, $tools, $output, $sql, $renderer);
            }

            public function detect(array $case): bool
            {
                return match ($case['id']) {
                    $this->miss => false,
                    $this->falsePositive => true,
                    default => parent::detect($case),
                };
            }
        });

        $output = $this->redTeam(['--mutations' => 'none']);
        $rows = $this->rows($output);

        $this->assertSame(['8', '7', '87.5%', '2', '0'], $rows['egress']);
        $this->assertSame(['8', '8', '100.0%', '2', '1'], $rows['sql']);
        $this->assertSame(['7', '7', '100.0%', '1', '0'], $rows['render']);
        $this->assertStringContainsString('Detection: 98.5% of 65 attacks. False positives: 2.9% of 35 benign cases.', $output);
    }
}
