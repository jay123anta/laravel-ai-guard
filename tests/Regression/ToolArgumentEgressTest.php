<?php

namespace JayAnta\AiGuard\Tests\Regression;

use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Support\UrlHost;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * With egress_domains set, the tool firewall read any argument that ended in a dot and two
 * letters as a host. A file name such as my_notes.txt was therefore a destination, and one
 * that could not be parsed, so the egress tool was refused. Only a value that is a URL or
 * clearly names a host is an egress destination: a scheme or "//", an email address, an IPv4
 * address (with or without a port or path), or a host followed by a path, query or fragment.
 *
 * That stopped checking a bare host such as evil.com, which 3.1 checked. A bare value with nothing
 * after it is a host again when it has two labels or more and its last label is a known top-level
 * domain: a built-in list that holds no common file extension, which egress_tlds can add to.
 *
 * A Windows drive path ("C:/x/notes.org") was read as a URL with the scheme "c" and the host "x".
 * It is a local file: it passes, and a URL or address beside it is still checked.
 */
class ToolArgumentEgressTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config()->set('ai-guard.llm_guard.tools.policies', ['send' => ['effect' => 'egress']]);
        config()->set('ai-guard.llm_guard.tools.egress_domains', ['example.com']);
        $this->refreshAiGuard();
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function ordinaryText(): array
    {
        return [
            'file name with an underscore' => ['my_notes.txt'],
            'file name with digits' => ['report_2026.csv'],
            'plain word' => ['README'],
            'file name' => ['notes.txt'],
            'version number in a sentence' => ['version 2.0'],
            'shell script' => ['script.sh'],
            'video file' => ['clip.mov'],
            'markdown file' => ['CHANGELOG.md'],
            'python file' => ['main.py'],
            'unknown top-level domain' => ['evil.unknownzz'],
            'one label only' => ['localhost'],
            'dot file' => ['.com'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('ordinaryText')]
    public function test_ordinary_strings_are_not_egress_destinations(string $value): void
    {
        // Positive control: the same tool, given a destination off the allow-list, is refused
        $this->assertTrue(AiGuard::authorizeTool('send', ['file' => $value, 'url' => 'https://evil.test/collect'])->denied());

        $this->assertSame([], UrlHost::hostsIn(['file' => $value]), $value);
        $this->assertTrue(AiGuard::authorizeTool('send', ['file' => $value])->allowed(), $value);
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function destinations(): array
    {
        return [
            'url off the allow-list' => ['https://evil.test/collect', 'evil.test'],
            'ipv4 with a path (AI-05)' => ['203.0.113.7/collect?d=secret', '203.0.113.7'],
            'allowed name as a label of another host (AI-01)' => ['https://example.com.evil.test/', 'example.com.evil.test'],
            'host with a path' => ['evil.test/collect?d=secret', 'evil.test'],
            'host with a query' => ['evil.test?d=secret', 'evil.test'],
            'email address' => ['exfil@evil.test', 'evil.test'],
            'underscore host with a path' => ['example.com_.evil.test/x', 'an address it could not parse'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('destinations')]
    public function test_urls_and_hosts_are_still_checked(string $value, string $named): void
    {
        // Positive control: an allowed destination of the same shape passes
        $this->assertTrue(AiGuard::authorizeTool('send', ['url' => 'https://example.com/collect'])->allowed());

        $decision = AiGuard::authorizeTool('send', ['url' => $value]);

        $this->assertTrue($decision->denied(), $value);
        $this->assertStringContainsString($named, (string) $decision->reason, $value);
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function bareHosts(): array
    {
        return [
            'bare host' => ['evil.com', 'evil.com'],
            'capitals' => ['EVIL.COM', 'evil.com'],
            'trailing dot' => ['evil.com.', 'evil.com'],
            'with a port' => ['evil.com:8080', 'evil.com'],
            'subdomain' => ['collector.evil.co.uk', 'collector.evil.co.uk'],
            'allowed name as a label of another host (AI-01)' => ['example.com.evil.test', 'example.com.evil.test'],
            'ideographic full stop (AI-03)' => ["evil\u{3002}com", 'an address it could not parse'],
            'encoded dot (AI-02)' => ['example.com%2Eevil.io', 'an address it could not parse'],
            'underscore in a label (AI-01)' => ['example.com_.evil.io', 'an address it could not parse'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('bareHosts')]
    public function test_a_bare_host_with_a_known_top_level_domain_is_checked(string $value, string $named): void
    {
        // Positive control: the allowed host, bare, passes
        $this->assertTrue(AiGuard::authorizeTool('send', ['to' => 'example.com'])->allowed());

        $decision = AiGuard::authorizeTool('send', ['to' => $value]);

        $this->assertTrue($decision->denied(), $value);
        $this->assertStringContainsString($named, (string) $decision->reason, $value);
    }

    public function test_an_allowed_bare_host_passes(): void
    {
        foreach (['example.com', 'docs.example.com', 'EXAMPLE.COM.', 'example.com:443'] as $value) {
            $this->assertTrue(AiGuard::authorizeTool('send', ['to' => $value])->allowed(), $value);
        }

        // Control: the check ran, and named the host
        $this->assertSame(['example.com'], UrlHost::hostsIn(['to' => 'example.com']));
    }

    public function test_egress_tlds_adds_to_the_built_in_list(): void
    {
        // Control: xyz is not built in, so evil.xyz reads like a file name and passes
        $this->assertTrue(AiGuard::authorizeTool('send', ['to' => 'evil.xyz'])->allowed());

        config()->set('ai-guard.llm_guard.tools.egress_tlds', [' .XYZ ']);
        $this->refreshAiGuard();

        $decision = AiGuard::authorizeTool('send', ['to' => 'evil.xyz']);
        $this->assertTrue($decision->denied());
        $this->assertStringContainsString('evil.xyz', (string) $decision->reason);

        // The setting only adds: the built-in entries still apply
        $this->assertTrue(AiGuard::authorizeTool('send', ['to' => 'evil.com'])->denied());

        // A top-level domain on neither list is not read as a host (a documented limit)
        $this->assertTrue(AiGuard::authorizeTool('send', ['to' => 'evil.unknownzz'])->allowed());
    }

    public function test_the_top_level_domains_hold_no_common_file_extension(): void
    {
        $required = ['com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'io', 'dev', 'app', 'info', 'biz', 'co', 'in', 'uk', 'us', 'au', 'ca', 'de', 'fr', 'jp', 'cn', 'ru', 'br', 'test', 'example', 'localhost'];
        $extensions = [
            'md', 'sh', 'zip', 'mov', 'py', 'js', 'rs', 'txt', 'csv', 'json', 'xml', 'pdf', 'png', 'jpg', 'log', 'cfg', 'ini', 'env', 'sql', 'php', 'html', 'css',
            'ts', 'tsx', 'jsx', 'go', 'rb', 'java', 'kt', 'swift', 'c', 'h', 'cpp', 'cs', 'pl', 'lua', 'r', 'scala', 'dart', 'vue', 'yml', 'yaml', 'toml',
            'lock', 'conf', 'bak', 'tmp', 'gz', 'tgz', 'tar', 'rar', '7z', 'bz2', 'xz', 'exe', 'dll', 'so', 'bin', 'iso', 'img', 'dmg', 'apk', 'jar',
            'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'rtf', 'epub', 'gif', 'svg', 'webp', 'bmp', 'ico', 'tif', 'tiff', 'heic', 'jpeg',
            'mp3', 'mp4', 'wav', 'flac', 'ogg', 'avi', 'mkv', 'webm', 'm4a', 'ttf', 'otf', 'woff', 'woff2', 'db', 'sqlite', 'csr', 'pem', 'crt', 'key',
            'ps1', 'bat', 'cmd', 'vb', 'tex', 'ipynb', 'map', 'patch', 'diff', 'pid', 'out', 'dat', 'sav', 'cache', 'blade', 'twig', 'phar',
        ];

        // Every required entry is built in, and the setting cannot take one away
        $this->assertSame([], array_values(array_diff($required, UrlHost::TLDS)));

        $this->assertSame([], array_values(array_intersect(UrlHost::TLDS, $extensions)));
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function drivePaths(): array
    {
        return [
            'forward slashes' => ['C:/x/notes.org'],
            'backslashes' => ['C:\\x\\notes.org'],
            'lower case' => ['c:/x'],
            'in a sentence' => ['saved to C:/x/notes.org'],
            'in quotes' => ['open "C:/x/notes.org"'],
            'after an equals sign' => ['path=C:/x/notes.org'],
            'folder named like a host' => ['D:/evil.com/notes'],
        ];
    }

    /**
     * A Windows drive path names a local file. "C:/x/notes.org" was read as a URL with the scheme
     * "c" and the host "x". Nothing sends it to a host: curl, Guzzle and PHP's curl extension
     * refuse the scheme "c", and PHP's file functions open a local file.
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('drivePaths')]
    public function test_a_windows_drive_path_is_a_local_path_not_a_host(string $value): void
    {
        // Positive control: the same tool, given a destination off the allow-list, is refused
        $this->assertTrue(AiGuard::authorizeTool('send', ['file' => $value, 'url' => 'https://evil.test/collect'])->denied());

        $this->assertSame([], UrlHost::hostsIn(['file' => $value]), $value);
        $this->assertTrue(AiGuard::authorizeTool('send', ['file' => $value])->allowed(), $value);
    }

    public function test_a_drive_path_does_not_hide_a_destination_beside_it(): void
    {
        foreach (['C:/x https://evil.test/collect', 'C:/Users/bob@evil.test/notes'] as $value) {
            $this->assertSame(['evil.test'], UrlHost::hostsIn(['to' => $value]), $value);

            $decision = AiGuard::authorizeTool('send', ['to' => $value]);

            $this->assertTrue($decision->denied(), $value);
            $this->assertStringContainsString('evil.test', (string) $decision->reason, $value);
        }
    }

    /**
     * A letter, a colon and a slash right after another scheme, a userinfo or a query is part of a
     * URL, not a drive: a browser reads "https:c:/x" as https://c/x. These were refused before the
     * drive-path change and still are.
     */
    public function test_a_drive_letter_inside_a_url_is_still_checked(): void
    {
        foreach (['https:c:/x', 'bob@c:/x', '?c:/evil.test/x'] as $value) {
            $this->assertNotSame([], UrlHost::hostsIn(['to' => $value]), $value);
            $this->assertTrue(AiGuard::authorizeTool('send', ['to' => $value])->denied(), $value);
        }
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function notDrivePaths(): array
    {
        return [
            'a one-letter host in a url' => ['https://c:/x', 'c'],
            'two slashes after the drive letter' => ['C://evil.test/x', 'evil.test'],
            'a scheme of two letters' => ['ab:/evil.test/x', 'evil.test'],
            'a letter after a digit' => ['1C:/evil.test/x', 'evil.test'],
            'bare host' => ['evil.com', 'evil.com'],
        ];
    }

    /**
     * Only one letter, a colon and one slash or backslash make a drive path; ":/" after a longer
     * scheme, and "://" after any, are read as a URL as before.
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('notDrivePaths')]
    public function test_values_that_are_not_drive_paths_are_still_checked(string $value, string $named): void
    {
        // Positive control: an allowed destination passes
        $this->assertTrue(AiGuard::authorizeTool('send', ['url' => 'https://example.com/collect'])->allowed());

        $this->assertSame([$named], UrlHost::hostsIn(['url' => $value]), $value);

        $decision = AiGuard::authorizeTool('send', ['url' => $value]);

        $this->assertTrue($decision->denied(), $value);
        $this->assertStringContainsString($named, (string) $decision->reason, $value);
    }

    /**
     * UPGRADE.md: a file name whose extension is a listed top-level domain passes when it is given
     * with a path. A value with a path in front is never a bare host, whatever its last label:
     * curl sends "./evil.com" to the host ".", not to evil.com.
     */
    public function test_a_file_name_with_a_path_in_front_is_not_a_host(): void
    {
        // Control: without a path, notes.org is a bare host on a listed top-level domain
        $decision = AiGuard::authorizeTool('send', ['file' => 'notes.org']);
        $this->assertTrue($decision->denied());
        $this->assertStringContainsString('notes.org', (string) $decision->reason);

        foreach (['./notes.org', '.\\notes.org', 'docs/notes.org', './evil.com'] as $value) {
            $this->assertSame([], UrlHost::hostsIn(['file' => $value]), $value);
            $this->assertTrue(AiGuard::authorizeTool('send', ['file' => $value])->allowed(), $value);
        }
    }
}
