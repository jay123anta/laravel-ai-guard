<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use JayAnta\AiGuard\Services\WebBotAuthVerifier;
use JayAnta\AiGuard\Tests\Support\WebBotAuthSigner;
use JayAnta\AiGuard\Tests\TestCase;

/**
 * WebBotAuthVerifier::verify() refuses a Signature-Input it cannot use before it looks at any
 * key. A "$parsed === null" test was removed from that check: $parsed is only ever set
 * together with $label, from a member that parsed, so the test could never be true (PHPStan 2
 * reports it as always false). These tests pin the path it sat on.
 */
class WebBotAuthMalformedInputTest extends TestCase
{
    private const DIRECTORY = 'https://chatgpt.com/.well-known/http-message-signatures-directory';

    private string $secret;

    private string $public;

    protected function setUp(): void
    {
        parent::setUp();

        [$this->secret, $this->public] = WebBotAuthSigner::keypair();
        config()->set('ai-guard.bot_verification.enabled', true);
        config()->set('ai-guard.bot_verification.web_bot_auth.trusted_agents', ['https://chatgpt.com']);
        $this->refreshAiGuard();

        Http::fake([self::DIRECTORY => Http::response(['keys' => [WebBotAuthSigner::jwk($this->public)]])]);
    }

    /**
     * @param  array<string, string>  $headers
     * @return array{status: string, agent: string|null, keyid: string|null, detail: string|null}
     */
    private function verify(array $headers): array
    {
        $request = Request::create('http://localhost/page');
        foreach ($headers as $name => $value) {
            $request->headers->set($name, $value);
        }

        return app(WebBotAuthVerifier::class)->verify($request);
    }

    /**
     * @return array<string, string>
     */
    private function signed(): array
    {
        return WebBotAuthSigner::headers($this->secret, $this->public, 'localhost');
    }

    private function assertMalformed(array $result): void
    {
        $this->assertSame(WebBotAuthVerifier::UNSUPPORTED, $result['status']);
        $this->assertSame('malformed Signature-Input', $result['detail']);
        $this->assertNull($result['keyid']);
        Http::assertNothingSent();
    }

    /**
     * Regression for PHPStan 2 WebBotAuthVerifier (control: the same signed request verifies)
     */
    public function test_a_well_formed_signature_verifies(): void
    {
        $this->assertSame(WebBotAuthVerifier::VERIFIED, $this->verify($this->signed())['status']);
    }

    /**
     * Regression for PHPStan 2 WebBotAuthVerifier (no member of Signature-Input is an inner list)
     */
    public function test_a_signature_input_with_no_inner_list_is_malformed(): void
    {
        $headers = $this->signed();
        $headers['Signature-Input'] = 'sig1=created=1;keyid="k", sig2=?1, sig3="@authority"';

        $this->assertMalformed($this->verify($headers));
    }

    /**
     * Regression for PHPStan 2 WebBotAuthVerifier (an unterminated inner list does not parse)
     */
    public function test_an_unterminated_inner_list_is_malformed(): void
    {
        $headers = $this->signed();
        $headers['Signature-Input'] = 'sig1=("@authority" "signature-agent";created=1;keyid="k"';

        $this->assertMalformed($this->verify($headers));
    }

    /**
     * Regression for PHPStan 2 WebBotAuthVerifier (the parsed member has no signature under its label)
     */
    public function test_a_label_missing_from_the_signature_header_is_malformed(): void
    {
        $headers = $this->signed();
        $headers['Signature'] = str_replace('sig1=', 'other=', $headers['Signature']);

        $this->assertMalformed($this->verify($headers));
    }

    /**
     * Regression for PHPStan 2 WebBotAuthVerifier (an empty dictionary, only separators)
     */
    public function test_a_signature_input_of_separators_only_is_malformed(): void
    {
        $headers = $this->signed();
        $headers['Signature-Input'] = ' , ,';

        $this->assertMalformed($this->verify($headers));
    }
}
