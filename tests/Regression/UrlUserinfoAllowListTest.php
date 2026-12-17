<?php

namespace JayAnta\AiGuard\Tests\Regression;

use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Services\McpGuard;
use JayAnta\AiGuard\Support\UrlHost;
use JayAnta\AiGuard\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * "http://example.com\@evil.com/x" passed the egress allow-list and the MCP server allow-list for
 * example.com: both folded the backslash to a slash the way a browser does and read the host as
 * example.com. curl, PHP's curl extension, Guzzle and Laravel's Http client keep the backslash
 * inside the authority, read "example.com\" as userinfo and connect to evil.com. A value whose host
 * two clients read differently is now refused, as is any value carrying userinfo.
 */
class UrlUserinfoAllowListTest extends TestCase
{
    private const ALLOWED = 'example.com';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('ai-guard.llm_guard.tools.policies', ['send' => ['effect' => 'egress']]);
        config()->set('ai-guard.llm_guard.tools.egress_domains', [self::ALLOWED]);
        config()->set('ai-guard.llm_guard.mcp.allowed_servers', [self::ALLOWED]);

        // Every allowed call counts toward max_calls; past it, later calls would be refused for
        // that instead of for their destination
        config()->set('ai-guard.llm_guard.tools.max_calls', null);
        $this->refreshAiGuard();
    }

    private function egressAllows(string $value): bool
    {
        $decision = AiGuard::authorizeTool('send', ['url' => $value]);

        // A refusal counts only when it is for the destination
        $this->assertTrue($decision->allowed() || $decision->denied(), $value);
        if ($decision->denied()) {
            $this->assertStringContainsString('which is not an allowed domain', (string) $decision->reason, $value);
        }

        return $decision->allowed();
    }

    private function mcpAllows(string $value): bool
    {
        return app(McpGuard::class)->isServerAllowed($value);
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function refusedValues(): array
    {
        return [
            'backslash before the at sign' => ['http://example.com\\@evil.com/x'],
            'userinfo' => ['http://example.com@evil.com/'],
            'userinfo with a password' => ['https://example.com:x@evil.com'],
            'at sign opening the path' => ['https://example.com/@evil.com'],
            'another host' => ['https://evil.com'],
        ];
    }

    #[DataProvider('refusedValues')]
    public function test_the_egress_allow_list_refuses_it(string $value): void
    {
        // Positive control: the allowed host passes the same tool
        $this->assertTrue($this->egressAllows('https://example.com/x'));

        $this->assertFalse($this->egressAllows($value), $value);
    }

    #[DataProvider('refusedValues')]
    public function test_the_mcp_server_allow_list_refuses_it(string $value): void
    {
        // Positive control: the allowed host passes the same allow-list
        $this->assertTrue($this->mcpAllows('https://example.com/x'));

        $this->assertFalse($this->mcpAllows($value), $value);
    }

    public function test_a_url_on_the_allowed_host_passes_both(): void
    {
        $this->assertTrue($this->egressAllows('https://example.com/x'));
        $this->assertTrue($this->mcpAllows('https://example.com/x'));
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function percentEncodedValues(): array
    {
        return [
            'encoded at sign' => ['http://example.com%40evil.com/'],
            'encoded backslash before an at sign' => ['http://example.com%5C@evil.com/'],
        ];
    }

    /**
     * Nothing percent-decodes a host: a host holding "%" cannot be read, so it is refused, and an
     * "@" in the authority is refused before the host is read at all. Neither form is decoded.
     */
    #[DataProvider('percentEncodedValues')]
    public function test_a_percent_encoded_form_is_refused_as_unreadable(string $value): void
    {
        $this->assertTrue($this->egressAllows('https://example.com/x'));

        $decision = AiGuard::authorizeTool('send', ['url' => $value]);

        $this->assertTrue($decision->denied(), $value);
        $this->assertStringContainsString('an address it could not parse', (string) $decision->reason, $value);
        $this->assertFalse($this->mcpAllows($value), $value);
    }

    /**
     * Values in URL form, each with the verdict both allow-lists must give for example.com. Values
     * that are not URLs (bare names, relative paths, local drive paths) are left out: the MCP
     * allow-list matches those as server names, exactly as written, by design. So are subdomains:
     * the MCP allow-list matches a host exactly, the egress allow-list admits its subdomains.
     *
     * @return array<string, bool>
     */
    public static function trickyValues(): array
    {
        return [
            // Read the same way by every client: example.com
            'https://example.com/x' => true,
            'HTTPS://EXAMPLE.COM/X' => true,
            'https://example.com./x' => true,
            'HTTP://Example.COM.:443/x' => true,
            'https://example.com:8443/x' => true,
            '//example.com/x' => true,
            'https:/example.com/x' => true,
            'https:///example.com/x' => true,
            'https:\\\\example.com/x' => true,
            'https:\\\\example.com\\x' => true,
            'https:\\/\\/example.com\\/x' => true,
            'c://example.com/x' => true,
            'mailto:a@example.com' => true,

            // Userinfo, or an "@" a client could read as ending userinfo
            'http://example.com\\@evil.com/x' => false,
            'http://example.com@evil.com/' => false,
            'https://example.com:x@evil.com' => false,
            'https://example.com:8443@evil.com/' => false,
            'https://example.com/@evil.com' => false,
            'http://example.com @evil.com/x' => false,
            'http://example.com"@evil.com/x' => false,
            "http://example.com'@evil.com/x" => false,
            'http://example.com<@evil.com/x' => false,
            'http://example.com @127.0.0.1/x' => false,
            '//example.com @evil.com/x' => false,
            'https://example.com#@evil.com/' => false,
            'https://example.com?@evil.com/' => false,
            'https://@evil.com/' => false,
            'https://evil.com\\@example.com/' => false,
            'https://evil.com@example.com/' => false,
            'ftp://user:pass@example.com/' => false,
            'http:@evil.com' => false,
            'http:evil.com@example.com' => false,
            "http:evil.com\t@example.com/x" => false,
            'http://example.com%40evil.com/' => false,
            'http://example.com%5C@evil.com/' => false,

            // A backslash inside the authority: a browser ends the host there, curl does not
            'https://example.com\\evil.com/' => false,
            'https://example.com\\x' => false,
            'http://example.com%5Cevil.com/' => false,

            // Another host, or a host that cannot be read with confidence
            'https://evil.com' => false,
            '//evil.com/x' => false,
            'https://example.com.evil.com/' => false,
            'https://evil.com/example.com' => false,
            'https://evil.com/?u=https://example.com/' => false,
            "https://ex\u{00E4}mple.com/" => false,
            'https://xn--exmple-cua.com/' => false,
            "https://example\u{3002}com/" => false,
            'https://example.com%2Eevil.com/' => false,
            'https://[::1]/' => false,
            'https://[2001:db8::1]:8443/x' => false,
            'https:evil.com' => false,
            'https:example.com' => false,
            'https:\\\\evil.com' => false,
            'https:\\/\\/evil.com\\/x' => false,
            'mailto:a@evil.com' => false,

            // Drive letters and UNC paths. Without a scheme, curl adds "http://" and reads a
            // host name that starts with backslashes, so even a UNC path to example.com is refused
            'C://evil.com/x' => false,
            '\\\\evil.com\\share' => false,
            '\\\\example.com/share' => false,
            '\\\\example.com\\share' => false,
            '\\\\example.com\\@evil.com/x' => false,
            '/\\example.com/x' => false,
        ];
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function escapedHostNames(): array
    {
        return [
            'escaped letter' => ['ev\\il.com/x'],
            'two names run together' => ['example.com\\evil.com'],
            'two names run together, the second on an unlisted top-level domain' => ['example.com\\evil.ly'],
            'leading backslash' => ['\\evil.com'],
            'decimal escape' => ['e\\118il.com/x'],
            'escaped dot' => ['example\\.com/x'],
            'userinfo' => ['example.com\\@evil.com/x'],
            'rooted path naming a host' => ['\\Users\\bob\\evil.com'],
            'address with a backslash' => ['bob@ev\\il.com'],
        ];
    }

    #[DataProvider('escapedHostNames')]
    public function test_a_backslash_in_a_host_name_without_a_scheme_is_refused(string $value): void
    {
        // Positive controls: names the resolver reads as example.com, and paths it reads as no host
        foreach (['ex\\097mple.com/x', '\\example.com', '.\\notes.org', '..\\..\\notes.org', 'notes\\file.txt', 'src\\app\\x.php', 'C:\\x\\notes.org', 'docs\\'] as $control) {
            $this->assertTrue($this->egressAllows($control), $control);
        }

        $this->assertFalse($this->egressAllows($value), $value);
    }

    public function test_egress_and_mcp_give_the_same_verdict_for_every_value(): void
    {
        $values = self::trickyValues();

        $this->assertGreaterThanOrEqual(30, count($values));
        $this->assertContains(true, $values);
        $this->assertContains(false, $values);

        $wrong = [];
        foreach ($values as $value => $expected) {
            $egress = $this->egressAllows((string) $value);
            $mcp = $this->mcpAllows((string) $value);

            if ($egress !== $expected || $mcp !== $expected) {
                $wrong[] = sprintf('%s: egress %s, mcp %s, expected %s', $value, $egress ? 'allowed' : 'refused', $mcp ? 'allowed' : 'refused', $expected ? 'allowed' : 'refused');
            }
        }

        $this->assertSame([], $wrong);
    }

    /**
     * Both allow-lists read a URL through UrlHost::destination(); host() keeps the browser's
     * reading for links and images a browser will load.
     */
    public function test_both_allow_lists_read_the_host_through_one_parser(): void
    {
        $this->assertSame('example.com', UrlHost::destination('https://example.com/x'));
        $this->assertSame('evil.com', UrlHost::destination('https://evil.com/x'));
        $this->assertNull(UrlHost::destination('/reports/q3'));
        $this->assertNull(UrlHost::destination('example.com'));

        $this->assertSame('', UrlHost::destination('http://example.com\\@evil.com/x'));
        $this->assertSame('', UrlHost::destination('https://example.com/@evil.com'));
        $this->assertSame('example.com', UrlHost::host('http://example.com\\@evil.com/x'));

        $this->assertSame(['example.com'], UrlHost::hostsIn(['url' => 'https://example.com/x']));
        $this->assertSame([''], UrlHost::hostsIn(['url' => 'http://example.com\\@evil.com/x']));
    }

    public function test_an_mcp_entry_written_with_userinfo_does_not_admit_it(): void
    {
        config()->set('ai-guard.llm_guard.mcp.allowed_servers', ['https://user@example.com/mcp', 'filesystem', 'stdio:local']);
        $this->refreshAiGuard();

        // Positive control: server names that are not URLs still match exactly as written
        $this->assertTrue($this->mcpAllows('filesystem'));
        $this->assertTrue($this->mcpAllows('stdio:local'));

        $this->assertFalse($this->mcpAllows('https://user@example.com/mcp'));
    }

    public function test_an_mcp_prefix_is_not_satisfied_by_an_at_sign_opening_the_path(): void
    {
        config()->set('ai-guard.llm_guard.mcp.allowed_servers', ['https://example.com*']);
        $this->refreshAiGuard();

        $this->assertTrue($this->mcpAllows('https://example.com/mcp'));

        $this->assertFalse($this->mcpAllows('https://example.com/@evil.com'));
        $this->assertFalse($this->mcpAllows('https://example.com/@evil.com/mcp'));
    }

    /**
     * A URL found in text ended at a space or a quote, and the "@" after it was not read. Given the
     * whole value, Guzzle and Laravel's Http client encode the space and connect to evil.com, and
     * curl does the same with a quote.
     *
     * @return array<string, array{0: string}>
     */
    public static function authorityPastTheMatch(): array
    {
        return [
            'space' => ['http://example.com @evil.com/x'],
            'double quote' => ['http://example.com"@evil.com/x'],
            'single quote' => ["http://example.com'@evil.com/x"],
            'angle bracket' => ['http://example.com<@evil.com/x'],
            'an address with no name' => ['http://example.com @127.0.0.1/x'],
            'a name with no dot' => ['https://example.com @localhost/x'],
            'protocol-relative' => ['//example.com @evil.com/x'],
        ];
    }

    #[DataProvider('authorityPastTheMatch')]
    public function test_an_at_sign_a_client_reads_into_the_authority_is_refused(string $value): void
    {
        // Positive controls: once the URL has a path, an address later in the text is its own
        // destination, read as before
        $this->assertTrue($this->egressAllows('See https://example.com/ and email support@example.com'));
        $this->assertFalse($this->egressAllows('See https://example.com/ and email support@evil.com'));

        $this->assertFalse($this->egressAllows($value), $value);
        $this->assertFalse($this->mcpAllows($value), $value);
    }

    /**
     * Backslash forms were read only when the value started with a scheme and slashes; JSON-escaped
     * slashes and UNC paths written into prose passed the egress check unread.
     */
    public function test_backslash_forms_in_tool_arguments_are_read(): void
    {
        $this->assertTrue(AiGuard::authorizeTool('send', ['body' => '{"link":"https:\\/\\/example.com\\/x"}'])->allowed());

        $this->assertTrue(AiGuard::authorizeTool('send', ['body' => '{"link":"https:\\/\\/evil.com\\/x"}'])->denied());
        $this->assertTrue(AiGuard::authorizeTool('send', ['body' => 'copy it to \\\\evil.com\\share now'])->denied());
        $this->assertTrue(AiGuard::authorizeTool('send', ['url' => 'https:\\\\evil.com\\collect'])->denied());
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function otherSchemesWithBackslashes(): array
    {
        return [
            'ldap' => ['ldap:\\\\%s'],
            'smb, with a share' => ['smb:\\\\%s\\share'],
            'sftp, in a sentence' => ['see sftp:\\\\%s now'],
            'JSON-escaped slashes' => ['{"u":"ldap:\\/\\/%s\\/x"}'],
        ];
    }

    /**
     * Backslashes straight after any scheme's colon are read as slashes, not only after "http:",
     * which the scan also reads without slashes.
     */
    #[DataProvider('otherSchemesWithBackslashes')]
    public function test_backslashes_after_any_scheme_are_read_as_slashes(string $format): void
    {
        // Positive control: the same form on the allowed host passes
        $this->assertTrue($this->egressAllows(sprintf($format, 'example.com')));

        $value = sprintf($format, 'evil.com');
        $decision = AiGuard::authorizeTool('send', ['url' => $value]);
        $this->assertTrue($decision->denied(), $value);
        $this->assertStringContainsString('evil.com', (string) $decision->reason, $value);
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function addressesWithABackslash(): array
    {
        return [
            'an escaped letter in the domain' => ['mail bob@ev\\il.com now'],
            'a decimal escape in the domain' => ['write to bob@ev\\105l.com today'],
        ];
    }

    /**
     * An address in running text whose domain holds a backslash: the resolver un-escapes "ev\il.com"
     * and "ev\105l.com" to evil.com, while the address scan stopped at the backslash.
     */
    #[DataProvider('addressesWithABackslash')]
    public function test_an_address_with_a_backslash_in_its_domain_is_refused(string $value): void
    {
        // Positive controls: the same sentence with a plain address is read as before
        $this->assertTrue($this->egressAllows('mail bob@example.com now'));
        $this->assertFalse($this->egressAllows('mail bob@evil.com now'));

        $this->assertFalse($this->egressAllows($value), $value);
    }

    /**
     * JSON text doubles a Windows path's backslashes ("C:\\temp\\x"). With backslashes read as
     * slashes, that became a URL to the host "temp", and an egress tool taking JSON text was refused.
     * No client reads a drive letter as a scheme, however many backslashes follow it.
     */
    public function test_a_json_escaped_windows_path_is_not_a_destination(): void
    {
        // Positive controls: a URL in the same text is still read, and two forward slashes after a
        // drive letter are still a URL
        $this->assertFalse($this->egressAllows('{"path":"C:\\\\temp\\\\x","url":"https://evil.com/"}'));
        $this->assertFalse($this->egressAllows('C://evil.com/x'));

        $this->assertTrue($this->egressAllows('{"path":"C:\\\\temp\\\\x"}'));
        $this->assertTrue($this->egressAllows('C:\\\\Users\\\\bob\\\\notes.txt'));

        // curl, Guzzle, Laravel's Http client and PHP's streams all refuse "C:\\evil.com\x":
        // none of them connects anywhere
        $this->assertTrue($this->egressAllows('C:\\\\evil.com\\x'));
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function urlsAfterADrive(): array
    {
        return [
            'after a backslash path' => ['C:\\temp\\%s'],
            'after a comma' => ['files=C:\\a.txt,%s'],
            'after a comma, forward slashes' => ['files=C:/a.txt,%s'],
            'after a semicolon' => ['C:\\x;%s'],
            'in a sentence' => ['see C:\\x\\%s now'],
        ];
    }

    /**
     * A drive used to end the scan of its word: "files=C:\a.txt,https://evil.com/x" passed an
     * allow-list for example.com. Only the drive is skipped now.
     */
    #[DataProvider('urlsAfterADrive')]
    public function test_a_url_after_a_drive_in_the_same_word_is_read(string $format): void
    {
        // Positive controls: the drive alone, and an allowed URL after it, pass
        $this->assertTrue($this->egressAllows(sprintf($format, 'notes.txt')));
        $this->assertTrue($this->egressAllows(sprintf($format, 'https://example.com/x')));

        $value = sprintf($format, 'https://evil.com/x');
        $decision = AiGuard::authorizeTool('send', ['url' => $value]);
        $this->assertTrue($decision->denied(), $value);
        $this->assertStringContainsString('evil.com', (string) $decision->reason, $value);

        $this->assertFalse($this->egressAllows(sprintf($format, '//evil.com/x')), $value);
    }

    /**
     * @return array<string, array{0: array<string, string>}>
     */
    public static function jsonTexts(): array
    {
        return [
            'an escaped slash in another value' => [['note' => 'a/b']],
            'an escaped backslash inside a value' => [['note' => 'a\\b']],
            'a Windows path' => [['path' => 'C:\\temp\\x']],
            'an address and a newline' => [['to' => 'bob@example.com', 'note' => "hi\nthere"]],
        ];
    }

    /**
     * JSON text escapes "/" as "\/" (PHP's json_encode() by default) and "\" as "\\". Read as
     * slashes inside a word, "a\/b" opened a URL to "b", and compact JSON holding an address and
     * any escape was read whole as a host name: a tool argument carrying JSON text was refused.
     */
    #[DataProvider('jsonTexts')]
    public function test_json_text_is_read_as_written(array $data): void
    {
        // Positive control: a destination in the same JSON text is still read
        $this->assertFalse($this->egressAllows(json_encode(['url' => 'https://evil.com/x'] + $data)));

        $this->assertTrue($this->egressAllows(json_encode(['url' => 'https://example.com/x'] + $data)));
        $this->assertTrue($this->egressAllows(json_encode($data)));
    }

    /**
     * Without a scheme, curl reads everything before the last "@" as userinfo, whatever it holds,
     * and connects to the host after it: both values below reach the host "evil". JSON text is
     * let through only because what follows its "@" is no host name.
     */
    public function test_a_bare_value_with_userinfo_is_refused_whatever_the_userinfo_holds(): void
    {
        $this->assertFalse($this->egressAllows('ly\\\\\\>@evil'));
        $this->assertFalse($this->egressAllows('>+http\\x(=@evil'));
    }
}
