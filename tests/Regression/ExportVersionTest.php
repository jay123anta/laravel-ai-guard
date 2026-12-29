<?php

namespace JayAnta\AiGuard\Tests\Regression;

use JayAnta\AiGuard\Services\AuditExporter;
use PHPUnit\Framework\TestCase;

/**
 * SIEM and OpenTelemetry exports carry AuditExporter::VERSION. Nothing tied it to a release: it
 * stayed 3.0.0 in 3.0.1, and 4.0.0 in 4.1.0. It must name the newest release in CHANGELOG.md,
 * so a release that changes one has to change the other.
 */
class ExportVersionTest extends TestCase
{
    public function test_the_export_version_is_the_newest_release_in_the_changelog(): void
    {
        $changelog = (string) file_get_contents(dirname(__DIR__, 2).'/CHANGELOG.md');

        // Positive control: the changelog was read, and its first release heading is found
        // ("## [Unreleased]" has no version, so it is skipped)
        $this->assertSame(1, preg_match('/^## \[(\d+\.\d+\.\d+)\]/m', $changelog, $match), 'no release heading in CHANGELOG.md');

        $this->assertSame($match[1], AuditExporter::VERSION, 'AuditExporter::VERSION is not the newest release in CHANGELOG.md');
    }
}
