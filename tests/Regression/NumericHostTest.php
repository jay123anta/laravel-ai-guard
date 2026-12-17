<?php

namespace JayAnta\AiGuard\Tests\Regression;

use JayAnta\AiGuard\Facades\AiGuard;
use JayAnta\AiGuard\Services\McpGuard;
use JayAnta\AiGuard\Support\UrlHost;
use JayAnta\AiGuard\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * "2130706433/x" passed the egress allow-list for example.com: the bare value was not read as a
 * host, and curl connects to 127.0.0.1. curl, PHP's curl extension, Guzzle and the Windows resolver
 * read every form below the same way (one to four parts, each decimal, octal after a leading 0 or
 * hex after 0x, the last filling the bytes left). A URL with such a host was refused for example.com
 * only because its text was not on the list, and never matched an allow-listed address. Numeric
 * hosts are now read as the address they reach, on the egress and MCP allow-lists alike, and a
 * numeric form that clients read differently, or not at all, is refused.
 */
class NumericHostTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config()->set('ai-guard.llm_guard.tools.policies', ['send' => ['effect' => 'egress']]);
        config()->set('ai-guard.llm_guard.tools.max_calls', null);
        $this->allow(['example.com']);
    }

    /**
     * @param  array<int, string>  $entries
     */
    private function allow(array $entries): void
    {
        config()->set('ai-guard.llm_guard.tools.egress_domains', $entries);
        config()->set('ai-guard.llm_guard.mcp.allowed_servers', $entries);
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
     * Forms that curl.exe 8.22 and 7.83, PHP's curl extension 8.23, Guzzle 7 and the Windows resolver
     * all connect to 127.0.0.1 (measured on Windows 11 through a local listener).
     *
     * @return array<string, array{0: string}>
     */
    public static function loopbackForms(): array
    {
        return [
            'one decimal number' => ['2130706433'],
            'octal first part' => ['0177.0.0.1'],
            'octal, every part padded' => ['0177.0000.0000.0001'],
            'hex first part' => ['0x7f.0.0.1'],
            'one hex number' => ['0x7f000001'],
            'two parts' => ['127.1'],
            'three parts' => ['127.0.1'],
            'hex and decimal, two parts' => ['0x7f.1'],
            'octal and decimal, two parts' => ['0177.1'],
            'leading zeros in decimal parts' => ['127.000.000.001'],
            'one octal number' => ['017700000001'],
            'upper-case hex prefix' => ['0X7F.0.0.1'],
            'upper-case hex digits' => ['0x7F000001'],
            'hex with leading zeros' => ['0x0000007f.1'],
            'every part hex' => ['0x7f.0x0.0x0.0x1'],
            'hex last part' => ['127.0.0.0x1'],
            'octal last part' => ['127.0.0.01'],
            'long run of leading zeros' => ['00000000000000000000177.0.0.1'],
        ];
    }

    #[DataProvider('loopbackForms')]
    public function test_a_numeric_form_of_an_address_off_the_list_is_refused(string $form): void
    {
        // Positive controls: the allowed name, as a URL and as a bare host
        $this->assertTrue($this->egressAllows('example.com'));
        $this->assertTrue($this->egressAllows('https://example.com/x'));
        $this->assertTrue($this->mcpAllows('https://example.com/mcp'));

        foreach (["{$form}/x", "http://{$form}/x", "http://{$form}:8080/x", "user@{$form}/x"] as $value) {
            $decision = AiGuard::authorizeTool('send', ['url' => $value]);
            $this->assertTrue($decision->denied(), $value);
            $this->assertStringContainsString('would send data to 127.0.0.1,', (string) $decision->reason, $value);
        }

        $this->assertFalse($this->mcpAllows("http://{$form}/mcp"), $form);
        $this->assertFalse($this->mcpAllows("https://{$form}:8443/mcp"), $form);
    }

    #[DataProvider('loopbackForms')]
    public function test_a_numeric_form_of_an_allowed_address_is_allowed_as_that_address(string $form): void
    {
        $this->allow(['127.0.0.1']);

        // The result is the address a client connects to, read through the parser both lists share
        $this->assertSame('127.0.0.1', UrlHost::destination("http://{$form}/x"), $form);
        $this->assertSame(['127.0.0.1'], UrlHost::hostsIn(['url' => "{$form}/x"]), $form);

        foreach (["{$form}/x", "http://{$form}/x", "http://{$form}:8080/x"] as $value) {
            $this->assertTrue($this->egressAllows($value), $value);
        }

        $this->assertTrue($this->mcpAllows("http://{$form}/mcp"), $form);
        $this->assertTrue($this->mcpAllows("https://{$form}:8443/mcp"), $form);

        // …and only that address: another one off the list is still refused
        $this->assertFalse($this->egressAllows('0x7f.2/x'));
        $this->assertFalse($this->mcpAllows('http://0x7f.2/mcp'));
    }

    public function test_the_reported_value_is_refused(): void
    {
        $this->assertTrue($this->egressAllows('https://example.com/x'));

        $decision = AiGuard::authorizeTool('send', ['url' => '2130706433/x']);

        $this->assertTrue($decision->denied());
        $this->assertSame('send would send data to 127.0.0.1, which is not an allowed domain', $decision->reason);
    }

    /**
     * curl 8 drops the dot and connects to 127.0.0.1; curl 7.83 and the Windows resolver look the
     * name up in DNS; Guzzle refuses the URL; a browser reads the address. Refused either way.
     *
     * @return array<string, array{0: string}>
     */
    public static function trailingDotForms(): array
    {
        return [
            'hex with a trailing dot' => ['0x7f.0.0.1.'],
            'four decimal parts with a trailing dot' => ['127.0.0.1.'],
            'one number with a trailing dot' => ['2130706433.'],
            'two parts with a trailing dot' => ['127.1.'],
        ];
    }

    #[DataProvider('trailingDotForms')]
    public function test_a_numeric_form_with_a_trailing_dot_is_refused_even_when_its_address_is_allowed(string $form): void
    {
        $this->assertFalse($this->egressAllows("http://{$form}/x"), $form);
        $this->assertFalse($this->egressAllows("{$form}/x"), $form);
        $this->assertFalse($this->mcpAllows("http://{$form}/mcp"), $form);

        $this->allow(['127.0.0.1']);

        // Positive control: the address written plainly passes; a name keeps its trailing dot
        $this->assertTrue($this->egressAllows('http://127.0.0.1/x'));
        $this->assertTrue($this->mcpAllows('http://127.0.0.1/mcp'));
        $this->allow(['127.0.0.1', 'example.com']);
        $this->assertTrue($this->egressAllows('https://example.com./x'));

        $this->assertSame('', UrlHost::destination("http://{$form}/x"), $form);
        $this->assertSame([''], UrlHost::hostsIn(['url' => "{$form}/x"]), $form);
        $this->assertFalse($this->egressAllows("http://{$form}/x"), $form);
        $this->assertFalse($this->egressAllows("{$form}/x"), $form);
        $this->assertFalse($this->mcpAllows("http://{$form}/mcp"), $form);
    }

    public function test_an_ordinary_address_off_a_domain_list_is_refused(): void
    {
        $this->assertTrue($this->egressAllows('example.com'));

        $this->assertFalse($this->egressAllows('192.168.1.1'));
        $this->assertFalse($this->egressAllows('http://192.168.1.1/x'));
        $this->assertFalse($this->mcpAllows('http://192.168.1.1/mcp'));
    }

    /**
     * Numeric and mixed hosts in URL form, with the host both allow-lists read, and the verdict each
     * gives for a list of example.com and for a list of 127.0.0.1.
     *
     * @return array<string, array{0: string, 1: bool, 2: bool}>
     */
    public static function urlForms(): array
    {
        return [
            // Read the same way by every client measured
            'http://127.0.0.1/x' => ['127.0.0.1', false, true],
            'http://2130706433/x' => ['127.0.0.1', false, true],
            'http://0177.0.0.1/x' => ['127.0.0.1', false, true],
            'http://0x7f.0.0.1/x' => ['127.0.0.1', false, true],
            'http://0x7f000001/x' => ['127.0.0.1', false, true],
            'http://127.1/x' => ['127.0.0.1', false, true],
            'http://127.0.1/x' => ['127.0.0.1', false, true],
            'http://0x7f.1/x' => ['127.0.0.1', false, true],
            'http://0177.1/x' => ['127.0.0.1', false, true],
            'http://127.000.000.001/x' => ['127.0.0.1', false, true],
            'HTTP://0X7F.0.0.1:8080/x' => ['127.0.0.1', false, true],
            '//2130706433/x' => ['127.0.0.1', false, true],
            'https:/0x7f.1/x' => ['127.0.0.1', false, true],
            'https:\\\\127.1\\x' => ['127.0.0.1', false, true],
            'mailto:a@2130706433' => ['127.0.0.1', false, true],

            // Another address: octal parts, the last part filling three bytes, a non-routable one
            'http://0127.0.0.1/x' => ['87.0.0.1', false, false],
            'http://127.0.0.010/x' => ['127.0.0.8', false, false],
            'http://127.256/x' => ['127.0.1.0', false, false],
            'http://3221225985/x' => ['192.0.2.1', false, false],
            'http://0300.0000.0002.0001/x' => ['192.0.2.1', false, false],
            'http://0xc0.0.2.1/x' => ['192.0.2.1', false, false],
            'http://4294967295/x' => ['255.255.255.255', false, false],
            'http://0/x' => ['0.0.0.0', false, false],

            // Not one address every client reads: refused whatever the list holds
            'http://127.0.0.1./x' => ['', false, false],
            'http://0x7f.0.0.1./x' => ['', false, false],
            'http://127.0.0.08/x' => ['', false, false],
            'http://08.0.0.1/x' => ['', false, false],
            'http://0x.0.0.1/x' => ['', false, false],
            'http://256.0.0.1/x' => ['', false, false],
            'http://127.0.0.256/x' => ['', false, false],
            'http://4294967296/x' => ['', false, false],
            'http://1.2.3.4.5/x' => ['', false, false],
            'http://127.0.0.1.5/x' => ['', false, false],
            'http://127.0.0.1.0/x' => ['', false, false],
            'http://127..0.1/x' => ['', false, false],
            "http://\u{FF11}\u{FF12}\u{FF17}.0.0.1/x" => ['', false, false],
            "http://127.0.0.\u{FF11}/x" => ['', false, false],
            'http://python3.11/x' => ['', false, false],

            // Names stay names, numeric labels and all (the MCP list matches a host exactly, so
            // these sit outside the list rather than under example.com)
            'https://example.com/x' => ['example.com', true, false],
            'https://example.com./x' => ['example.com', true, false],
            'https://0x7f.evil.test/x' => ['0x7f.evil.test', false, false],
            'https://127.0.0.1.evil.test/x' => ['127.0.0.1.evil.test', false, false],
            'https://2130706433.evil.test/x' => ['2130706433.evil.test', false, false],
        ];
    }

    public function test_egress_and_mcp_read_every_numeric_form_through_one_parser(): void
    {
        $values = self::urlForms();
        $this->assertGreaterThanOrEqual(30, count($values));

        $wrong = [];
        foreach ($values as $value => [$host, $forExample, $forLoopback]) {
            if (UrlHost::destination($value) !== $host) {
                $wrong[] = sprintf('%s: host %s, expected %s', $value, var_export(UrlHost::destination($value), true), $host);
            }

            foreach (['example.com' => $forExample, '127.0.0.1' => $forLoopback] as $entry => $expected) {
                $this->allow([$entry]);
                $egress = $this->egressAllows((string) $value);
                $mcp = $this->mcpAllows((string) $value);

                if ($egress !== $expected || $mcp !== $expected) {
                    $wrong[] = sprintf('%s with %s: egress %s, mcp %s, expected %s', $value, $entry, $egress ? 'allowed' : 'refused', $mcp ? 'allowed' : 'refused', $expected ? 'allowed' : 'refused');
                }
            }
        }

        $this->assertSame([], $wrong);
    }

    /**
     * Bare values (no scheme), with the hosts the egress check reads in them. Numbers are read as an
     * address when a path, query, fragment or port follows them, or when they cannot be an ordinary
     * number (four parts, a hex part, userinfo before them); a number alone stays a number.
     *
     * @return array<string, array<int, string>>
     */
    public static function bareForms(): array
    {
        return [
            '2130706433/x' => ['127.0.0.1'],
            '2130706433?q=1' => ['127.0.0.1'],
            '2130706433#top' => ['127.0.0.1'],
            '2130706433:8080' => ['127.0.0.1'],
            '127.1:8080/x' => ['127.0.0.1'],
            '0x7f000001' => ['127.0.0.1'],
            '0x7f.1' => ['127.0.0.1'],
            '0177.0.0.1' => ['127.0.0.1'],
            '127.000.000.001' => ['127.0.0.1'],
            '203.0.113.7' => ['203.0.113.7'],
            'a@2130706433' => ['127.0.0.1'],
            'mailto:a@0x7f.1' => ['127.0.0.1'],
            '0/x' => ['0.0.0.0'],
            '1/2' => ['0.0.0.1'],
            '10/20/2024' => ['0.0.0.10'],
            '0127.0.0.1/x' => ['87.0.0.1'],
            '127.0.0.1.' => [''],
            '08.0.0.1/x' => [''],
            '1.2.3.4.5' => [''],
            '.127.0.0.1/x' => [''],
            "\u{FF11}\u{FF12}\u{FF17}.0.0.1/x" => [''],
            "\u{FF11}\u{FF12}\u{FF17}\u{3002}0\u{3002}0\u{3002}1" => [''],
            '2130706433' => [],
            '127.1' => [],
            '19.99' => [],
            '017700000001' => [],
            '10:30' => [],
            'python3.11/site-packages' => [],
            "\u{20AC}19.99/month" => [],
            '0xg.0.0.1/x' => [],
        ];
    }

    public function test_bare_values_are_read_with_the_same_parser(): void
    {
        $values = self::bareForms();
        $this->assertGreaterThanOrEqual(25, count($values));

        $wrong = [];
        foreach ($values as $value => $hosts) {
            $found = UrlHost::hostsIn(['url' => (string) $value]);

            if ($found !== $hosts) {
                $wrong[] = sprintf('%s: %s, expected %s', $value, json_encode($found), json_encode($hosts));
            }
        }

        $this->assertSame([], $wrong);
    }

    /**
     * A value whose host cannot be read is refused with the unreadable-address reason, never passed,
     * even when the address it comes closest to is on the list.
     *
     * @return array<string, array{0: string}>
     */
    public static function unreadable(): array
    {
        return [
            'a digit octal lacks' => ['http://08.0.0.1/x'],
            'a part over 255' => ['http://256.0.0.1/x'],
            'over 32 bits' => ['http://4294967296/x'],
            'five parts' => ['http://127.0.0.1.5/x'],
            'hex prefix without digits' => ['http://0x.0.0.1/x'],
            'an empty part' => ['http://127..0.1/x'],
            'bare, a digit octal lacks' => ['127.0.0.08/x'],
            'bare, five parts' => ['127.0.0.1.5/x'],
            'bare, digits outside ASCII' => ["\u{FF11}\u{FF12}\u{FF17}.0.0.1/x"],
            'escaped digits' => ['\\049\\050\\055.1/x'],
        ];
    }

    #[DataProvider('unreadable')]
    public function test_a_numeric_host_that_cannot_be_read_is_refused_not_passed(string $value): void
    {
        $this->allow(['127.0.0.1']);
        $this->assertTrue($this->egressAllows('http://127.0.0.1/x'));

        $decision = AiGuard::authorizeTool('send', ['url' => $value]);

        $this->assertTrue($decision->denied(), $value);
        $this->assertSame('send would send data to an address it could not parse, which is not an allowed domain', $decision->reason, $value);
    }

    public function test_an_allow_list_entry_must_be_the_dotted_address(): void
    {
        $this->allow(['127.0.0.1']);
        $this->assertTrue($this->egressAllows('http://2130706433/x'));
        $this->assertTrue($this->mcpAllows('http://2130706433/mcp'));

        // An entry written in another numeric form matches nothing: the host read is always dotted
        foreach (['2130706433', '0x7f.1', '127.1', '0177.0.0.1', '127.000.000.001'] as $entry) {
            $this->allow([$entry]);

            $this->assertFalse($this->egressAllows('http://2130706433/x'), $entry);
            $this->assertFalse($this->egressAllows('http://127.0.0.1/x'), $entry);
            $this->assertFalse($this->mcpAllows('http://2130706433/mcp'), $entry);
        }

        // An address has no subdomains, so the end of one is not a parent of it
        foreach (['0.1', '0.0.1', '1'] as $entry) {
            $this->allow([$entry]);

            $this->assertFalse($this->egressAllows('http://127.0.0.1/x'), $entry);
            $this->assertFalse(UrlHost::matches('127.0.0.1', [$entry]), $entry);
        }

        // An MCP entry that is a whole URL still matches that URL exactly as written
        $this->allow(['http://2130706433/mcp']);
        $this->assertTrue($this->mcpAllows('http://2130706433/mcp'));
        $this->assertFalse($this->mcpAllows('http://127.0.0.1/mcp'));
    }

    public function test_links_and_images_read_the_numeric_host_the_same_way(): void
    {
        $options = ['allowed_domains' => ['127.0.0.1'], 'scan_pii' => false, 'moderate' => false];
        $data = str_repeat('A1', 20);

        $allowed = AiGuard::scanOutput("Here: ![chart](http://0x7f.1/p.png?d={$data})", $options);
        $this->assertNotContains('markdown_image_exfiltration', array_column($allowed['findings'], 'type'));

        $refused = AiGuard::scanOutput("Here: ![chart](http://0x7f.2/p.png?d={$data})", $options);
        $this->assertContains('markdown_image_exfiltration', array_column($refused['findings'], 'type'));

        config()->set('ai-guard.llm_guard.allowed_domains', ['127.0.0.1']);
        $this->refreshAiGuard();

        $this->assertStringContainsString('<img src="http://2130706433/a.png"', AiGuard::safeHtml('![ok](http://2130706433/a.png)')->toHtml());
        $this->assertStringNotContainsString('<img', AiGuard::safeHtml('![no](http://127.0.0.1./a.png)')->toHtml());
    }
}
