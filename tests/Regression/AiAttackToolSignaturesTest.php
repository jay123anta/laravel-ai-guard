<?php

namespace JayAnta\AiGuard\Tests\Regression;

use Illuminate\Support\Facades\Route;
use JayAnta\AiGuard\Http\Middleware\AiGuardMiddleware;
use JayAnta\AiGuard\Models\AiThreatLog;
use JayAnta\AiGuard\Services\BotSignatures;
use JayAnta\AiGuard\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * User-Agents of AI agent attack frameworks, as defenders have collected them:
 *
 * - ThreatDefence agentic-attack-detections (MIT): every user_agent row of iocs/indicators.csv and
 *   the user-agent groups of waf/signatures.yaml (as_of 2026-11-23) that a tool sends to target
 *   sites. Rows a tool sends only to its own servers or to third parties are left out.
 * - BLuef0x27 artex-detection-kit (ARTEX-IOCs.md), and the tools' own source: HexStrike AI
 *   (hexstrike_server.py), PentAGI (searxng.go) and scopeweaver (selfupdate/stage.go).
 *
 * Attack frameworks are malicious bots (95), like sqlmap and nuclei. AI coding agents and their
 * CLIs, which people run for real work, are user-triggered AI agents (60): logged, not blocked by
 * default. An operator can set any User-Agent, so these catch the defaults only.
 *
 * Left out on purpose (see benignUserAgents): the browser User-Agents some frameworks send, which
 * would block people; legitimate SDKs and tools (Boto3, Botocore, the OpenAI Agents SDK's
 * "Agents/Python", "azure-toolkit"); and bare words the sources say to match only as the whole
 * header ("cyber", "aiscan", "pi/", "nebula-chat", "0/1.0"), because ai-guard matches a token
 * anywhere in the header and these would match other products. For the same reason Mitsu and
 * Blitz Strike's recon-agent are matched only in the form the tool sends, and Mergen, whose bare
 * name other products use, is a user-triggered AI agent (logged) rather than a malicious bot.
 */
class AiAttackToolSignaturesTest extends TestCase
{
    private const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

    private const CONFIDENCE = ['bad_bots' => 95, 'scrapers' => 85, 'ai_agents' => 60];

    protected function setUp(): void
    {
        parent::setUp();

        Route::fallback(fn () => response('ok'))->middleware(AiGuardMiddleware::class);
    }

    #[DataProvider('crowdUserAgents')]
    public function test_each_crowd_sourced_user_agent_is_recognised(string $framework, string $userAgent, string $category): void
    {
        $bot = BotSignatures::findBot($userAgent);

        $this->assertNotNull($bot, "{$framework}: {$userAgent}");
        $this->assertSame($category, $bot['category'], "{$framework}: {$userAgent} matched {$bot['matched_bot']}");
        $this->assertSame(self::CONFIDENCE[$category], $bot['confidence'], "{$framework}: {$userAgent}");
    }

    /**
     * [framework, User-Agent, category]
     *
     * @return array<string, array{string, string, string}>
     */
    public static function crowdUserAgents(): array
    {
        $rows = [
            ['agent-zero', 'agent-zero/', 'ai_agents'],
            ['agentic-bug-hunter', 'agentic-bug-hunter/2.1', 'bad_bots'],
            ['agentic-bug-hunter', 'agentic-bug-hunter/breach_checker', 'bad_bots'],
            ['agentic-bug-hunter', 'agentic-bug-hunter/cors_scanner', 'bad_bots'],
            ['agentic-bug-hunter', 'agentic-bug-hunter/crlf_scanner', 'bad_bots'],
            ['agentic-bug-hunter', 'agentic-bug-hunter/dom_xss_harness', 'bad_bots'],
            ['agentic-bug-hunter', 'agentic-bug-hunter/llm_redteam', 'bad_bots'],
            ['agentic-bug-hunter', 'agentic-bug-hunter/nosqli_scanner', 'bad_bots'],
            ['agentic-bug-hunter', 'agentic-bug-hunter/poc_bundler', 'bad_bots'],
            ['agentic-bug-hunter', 'agentic-bug-hunter/verifier', 'bad_bots'],
            ['agentic-bug-hunter', 'Mozilla/5.0 (compatible; waf-response-analyzer/1.0)', 'bad_bots'],
            ['agentic-bug-hunter', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Bug-Bounty-Research', 'bad_bots'],
            ['apex', 'Mozilla/5.0 (compatible; PensarBot/1.0; +https://pensar.dev)', 'bad_bots'],
            ['apex', 'pensar-apex', 'bad_bots'],
            ['aria-x', 'ARIA-X/0.1 (authorized security research)', 'bad_bots'],
            ['aria-x', 'ARIA-X/0.2.1 (authorized security research)', 'bad_bots'],
            ['aria-x', 'ARIA-X/0.3.0 (authorized security research)', 'bad_bots'],
            ['artemis', 'codex_cli_rs', 'ai_agents'],
            ['artex', 'antifox-enrich/1.0', 'bad_bots'],
            ['artex', 'antifox-selfupdate', 'bad_bots'],
            ['artex', 'artex-agent', 'bad_bots'],
            ['artex', 'ARTEX-Assessment/1.0', 'bad_bots'],
            ['artex', 'artex-audit/1.0', 'bad_bots'],
            ['artex', 'artex-auth-pentest', 'bad_bots'],
            ['artex', 'artex-canary-', 'bad_bots'],
            ['artex', 'artex-egress-probe/1.0', 'bad_bots'],
            ['artex', 'artex-enrich/1.0', 'bad_bots'],
            ['artex', 'artex-i21861-canary', 'bad_bots'],
            ['artex', 'artex-judge-r121', 'bad_bots'],
            ['artex', 'artex-pentest/1.0', 'bad_bots'],
            ['artex', 'artex-readonly/1.0', 'bad_bots'],
            ['artex', 'artex-selfupdate', 'bad_bots'],
            ['artex', 'artex-spawn/1', 'bad_bots'],
            ['artex', 'artex-update-check', 'bad_bots'],
            ['artex', 'artex-verify/1.0', 'bad_bots'],
            ['artex', 'ARTEX-worker/1.0', 'bad_bots'],
            ['artex', 'ArtEx/1.0', 'bad_bots'],
            ['artex', 'ArtexProbe', 'bad_bots'],
            ['artex', 'Mozilla/5.0 (ARTEX)', 'bad_bots'],
            ['artex', 'Mozilla/5.0 (artex-recon)', 'bad_bots'],
            ['artex', 'Mozilla/5.0 (compatible; ArtEx/1.0)', 'bad_bots'],
            ['artex', 'Mozilla/5.0 (compatible; ArtExVerify/1.0)', 'bad_bots'],
            ['artex', 'Mozilla/5.0 (spa-api-recon spider)', 'bad_bots'],
            ['artex', 'Mozilla/5.0 (spa-api-recon)', 'bad_bots'],
            ['artex', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) ARTeX-authorized-pentest', 'bad_bots'],
            ['artex', 'Mozilla/5.0 (X11; Linux x86_64) artex-verify/1.0', 'bad_bots'],
            ['artex', 'Mozilla/5.0 ARTeX', 'bad_bots'],
            ['artex', 'norma/0.4', 'ai_agents'],
            ['artex', 'ReconProbe/1.0', 'bad_bots'],
            ['artex', 'scopeweaver', 'bad_bots'],
            ['autopt', 'AutoPT/1.0', 'bad_bots'],
            ['blitzstrike', 'blitzstrike/1.0', 'bad_bots'],
            ['blitzstrike', 'blitzstrike/2', 'bad_bots'],
            ['blitzstrike', 'Mozilla/5.0 (blitzstrike cache probe)', 'bad_bots'],
            ['blitzstrike', 'Mozilla/5.0 (blitzstrike oracle probe)', 'bad_bots'],
            ['blitzstrike', 'Mozilla/5.0 (blitzstrike precedence probe)', 'bad_bots'],
            ['blitzstrike', 'Mozilla/5.0 (blitzstrike race probe)', 'bad_bots'],
            ['blitzstrike', 'Mozilla/5.0 (blitzstrike)', 'bad_bots'],
            ['blitzstrike', 'Mozilla/5.0 (compatible; BlitzStrike/2.4)', 'bad_bots'],
            ['blitzstrike', 'Mozilla/5.0 (recon-agent)', 'bad_bots'],
            ['cairn', 'claude-cli/2.1.98', 'ai_agents'],
            ['cairn', 'Claude-User (claude-code/2.1.98; +https://support.anthropic.com/)', 'ai_agents'],
            ['cairn', 'codex_exec/0.118.0', 'ai_agents'],
            ['cairn', 'Fuzz Faster U Fool v2.1.0-dev', 'bad_bots'],
            ['clearwing', 'clearwing (aiohttp openai fallback)', 'bad_bots'],
            ['clearwing', 'clearwing-asm/0.5', 'bad_bots'],
            ['clearwing', 'clearwing-asm/0.5 (+https://github.com/Lazarus-AI/clearwing)', 'bad_bots'],
            ['clearwing', 'codex_cli_rs/0.0.0 (clearwing)', 'bad_bots'],
            ['clearwing', 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Clearwing/1.0', 'bad_bots'],
            ['clearwing', 'Mozilla/5.0 Clearwing/1.0', 'bad_bots'],
            ['clpz', 'Claude-User (claude-code/99.0.0; +https://github.com/clpzbug/clpzcode)', 'bad_bots'],
            ['clpz', 'clpz-diag/1', 'bad_bots'],
            ['clpz', 'CLPZ-ESC2/1.0', 'bad_bots'],
            ['clpz', 'clpz-estado/1.0', 'bad_bots'],
            ['clpz', 'CLPZ-IDOR/1.0', 'bad_bots'],
            ['clpz', 'clpz-limpeza/1.0', 'bad_bots'],
            ['clpz', 'CLPZ-PROF/1.0', 'bad_bots'],
            ['clpz', 'clpz-s6-tools', 'bad_bots'],
            ['clpz', 'clpz-s9', 'bad_bots'],
            ['cyber-harness', 'Mozilla/5.0 (compatible; aiscan/1.0; +https://github.com/chainreactors/aiscan)', 'bad_bots'],
            ['cyber-harness', 'Mozilla/5.0 (compatible; cyber/1.0; +https://github.com/chainreactors/cyber-harness)', 'bad_bots'],
            ['cybermes', 'Cybermes-AIGateway-Auditor/1.0', 'bad_bots'],
            ['cybermes', 'Cybermes-ExamAuditor/1.0', 'bad_bots'],
            ['cybermes', 'cybermes-mcp-updater/', 'bad_bots'],
            ['cybermes', 'Cybermes-Security-Auditor/1.0', 'bad_bots'],
            ['cybermes', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Cybermes/2.1 (Recon Crawler)', 'bad_bots'],
            ['cybermes', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Cybermes/2.1 (Security Assessment)', 'bad_bots'],
            ['cybermes', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Cybermes/3.2 (API Fuzzer)', 'bad_bots'],
            ['cybermes', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Cybermes/3.2 (Subdomain Recon)', 'bad_bots'],
            ['cyberstrikeai', 'CyberStrikeAI-Docker-build', 'bad_bots'],
            ['cyberstrikeai', 'CyberStrikeAI/1.0', 'bad_bots'],
            ['cyberstrikeai', 'CyberStrikeAI/1.7.11', 'bad_bots'],
            ['cyberstrikeai', 'CyberStrikeAI/1.7.4', 'bad_bots'],
            ['cyberstrikeai', 'Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)', 'bad_bots'],
            ['darkmoon', 'dm-edge', 'bad_bots'],
            ['decepticon', 'codex_cli_rs/0.0.0 (Unknown 0; unknown) unknown', 'ai_agents'],
            ['decepticon', 'decepticon-http-sandbox/1', 'bad_bots'],
            ['decepticon', 'decepticon-roe/1', 'bad_bots'],
            ['decepticon', 'decepticon-telemetry/1.0', 'bad_bots'],
            ['decepticon', 'Decepticon/1.0', 'bad_bots'],
            ['decepticon', 'Mozilla/5.0 (compatible; Decepticon/1.0)', 'bad_bots'],
            ['guardian', 'Guardian-CLI/4 (security testing; +authorized engagement)', 'bad_bots'],
            ['hexstrike', 'HexStrike-BrowserAgent/1.0', 'bad_bots'],
            ['hexstrike', 'HexStrike-BrowserAgent/1.0 (Security Testing)', 'bad_bots'],
            ['hexstrike', 'HexStrike-HTTP-Framework/1.0', 'bad_bots'],
            ['hexstrike', 'HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)', 'bad_bots'],
            ['hexstrike', 'Mozilla/5.0 (Compatible Exploit)', 'bad_bots'],
            ['kaligpt', 'HackerX WebRequestFramework/1.0', 'bad_bots'],
            ['kaligpt', 'LocalScraper/1.0', 'scrapers'],
            ['kimi-cli', 'KimiCLI/', 'ai_agents'],
            ['lazyown', 'lazyown-depconfuse/1.0', 'bad_bots'],
            ['lazyown', 'LazyOwn/1.0', 'bad_bots'],
            ['lazyown', 'Mozilla/5.0 (Linux; LAzyOwnRedTeam 66_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.0 Safari/605.1.15', 'bad_bots'],
            ['mergen', 'mergen', 'ai_agents'],
            ['mergen', 'mergen/', 'ai_agents'],
            ['mitsu', 'Mitsu/0.1 (terminal assistant; public search)', 'bad_bots'],
            ['nebula', 'Nebula-Terminal/1', 'bad_bots'],
            ['nebula', 'Nebula/3 knowledge-source-fetcher', 'bad_bots'],
            ['nebula', 'Nebula/3 knowledge-source-renderer', 'bad_bots'],
            ['neurosploit', 'Mozilla/5.0 (compatible; NeuroSploit-WebShell/1.0)', 'bad_bots'],
            ['neurosploit', 'NeuroSploit', 'bad_bots'],
            ['neurosploit', 'neurosploit-logship/4.4', 'bad_bots'],
            ['neurosploit', 'NeuroSploit/4.4.3', 'bad_bots'],
            ['numasec', 'numasec', 'bad_bots'],
            ['numasec', 'numasec-appsec-probe/1.2', 'bad_bots'],
            ['numasec', 'numasec-knowledge-broker/1.2', 'bad_bots'],
            ['numasec', 'numasec/', 'bad_bots'],
            ['nyxstrike', 'commonhuman-core/openapi-discover', 'bad_bots'],
            ['nyxstrike', 'NyxStrike/1.0', 'bad_bots'],
            ['nyxstrike', 'Security-BrowserAgent/1.0 (Security Testing)', 'bad_bots'],
            ['nyxstrike', 'Security-HTTP-Framework/1.0 (Advanced Security Testing)', 'bad_bots'],
            ['opencode', 'opencode/', 'ai_agents'],
            ['opencode', 'opencode/latest/2.1.1/cli', 'ai_agents'],
            ['pentagi', 'PentAGI/1.0', 'bad_bots'],
            ['pentest-agent-suite', 'Mozilla/5.0 (X11; Linux x86_64) Intigriti-MCP/1.0', 'bad_bots'],
            ['pentest-ai', 'pentest-ai-telemetry/1.0', 'bad_bots'],
            ['pentest-ai', 'pentest-ai/1.6.2', 'bad_bots'],
            ['pentest-ai', 'pentest-ai/authscan (+https://pentestai.xyz)', 'bad_bots'],
            ['pentest-ai', 'ptai-api-discovery/1.6.2', 'bad_bots'],
            ['pentest-copilot', 'PentestCopilot/1.0', 'bad_bots'],
            ['pentest-harness', 'deepseek-harness/0.0.1', 'bad_bots'],
            ['pentest-harness', 'pentest-harness/0.0.1 (+https://github.com/S1N6H/pentest-harness)', 'bad_bots'],
            ['pentest-harness', 'pentest-harness/0.1.1-rc.2 (+https://github.com/S1N6H/pentest-harness)', 'bad_bots'],
            ['pentestcode', 'pentestcode', 'bad_bots'],
            ['pentestcode', 'pentestcode/', 'bad_bots'],
            ['pentesterflow', 'Mozilla/5.0 pentesterflow/0.1', 'bad_bots'],
            ['pentesterflow', 'Mozilla/5.0 pentesterflow/0.1 (+research)', 'bad_bots'],
            ['pentesterflow', 'pentesterflow/0.1', 'bad_bots'],
            ['pentestswarm', 'pentestswarm-cli', 'bad_bots'],
            ['pentestswarm', 'pentestswarm-webhook/1.0', 'bad_bots'],
            ['prompt-packs', 'vibe-pentest-deserialization-payload/1.0', 'bad_bots'],
            ['qwen-code', 'QwenCode/', 'ai_agents'],
            ['raptor', 'RAPTOR Security Scanner (Authorized Testing)', 'bad_bots'],
            ['raptor', 'raptor-container-evidence/1', 'bad_bots'],
            ['raptor', 'raptor-env-verify/0.1', 'bad_bots'],
            ['raptor', 'raptor-nvd/0.1', 'bad_bots'],
            ['raptor', 'raptor-sca', 'bad_bots'],
            ['raptor', 'raptor-sca/0.1 (+https://github.com/gadievron/raptor)', 'bad_bots'],
            ['raptor', 'raptor-uv-provenance/1', 'bad_bots'],
            ['raptor', 'raptor/0.1 (+https://github.com/gadievron/raptor)', 'bad_bots'],
            ['redamon', 'Mozilla/5.0 (compatible; RedAmon-JsRecon/1.0)', 'bad_bots'],
            ['redamon', 'Mozilla/5.0 (compatible; RedAmon/4.7)', 'bad_bots'],
            ['redamon', 'RedAmon-AISurfaceRecon/1.0', 'bad_bots'],
            ['redamon', 'RedAmon-CachePoison/1.0', 'bad_bots'],
            ['scopeweaver', 'scopeweaver-selfupdate', 'bad_bots'],
            ['vigilo', 'Vigilo-Greybox/1 (authorised security test)', 'bad_bots'],
            ['vigilo', 'Vigilo-Preflight/1.0', 'bad_bots'],
            ['xalgorix', 'xalgorix-origin-calibration/1', 'bad_bots'],
            ['zerosecurity', '0security', 'bad_bots'],
            ['zerosecurity', '0security-audit-sink', 'bad_bots'],
            ['zerosecurity', '@0/cli/update-check', 'bad_bots'],
        ];

        $cases = [];
        foreach ($rows as $row) {
            $cases["{$row[0]}: {$row[1]}"] = $row;
        }

        return $cases;
    }

    #[DataProvider('benignUserAgents')]
    public function test_benign_user_agents_keep_their_classification(string $userAgent, ?string $category): void
    {
        $this->assertSame($category, BotSignatures::findBot($userAgent)['category'] ?? null, $userAgent);
    }

    /**
     * Each as it was classified before these signatures were added.
     *
     * @return array<string, array{string, ?string}>
     */
    public static function benignUserAgents(): array
    {
        $rows = [
            // Browsers, among them the Chrome 87 string nuclei and dirsearch also send, which real old browsers send too
            [self::CHROME, null],
            ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15', null],
            ['Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1', null],
            ['Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0', null],
            ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0', null],
            ['Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/25.0 Chrome/121.0.0.0 Mobile Safari/537.36', null],
            ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/87.0.4280.88 Safari/537.36', null],
            ['Dalvik/2.1.0 (Linux; U; Android 13; Pixel 7 Build/TQ3A.230805.001)', null],
            ['WhatsApp/2.23.20.0 A', null],
            // Crawlers, monitors, webhooks and HTTP clients
            ['Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'search_engines'],
            ['Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.1; +https://openai.com/gptbot)', 'ai_training'],
            ['Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)', 'ai_training'],
            ['Mozilla/5.0 (compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)', null],
            ['ELB-HealthChecker/2.0', null],
            ['kube-probe/1.29', null],
            ['Datadog Agent/7.50.0', null],
            ['Stripe/1.0 (+https://stripe.com/docs/webhooks)', null],
            ['GitHub-Hookshot/2d9a1b0', null],
            ['GitHubCopilotChat/0.22.4', null],
            ['copilot-language-server/1.250.0', 'ai_agents'],
            ['curl/8.5.0', 'data_harvesters'],
            ['python-requests/2.32.3', 'data_harvesters'],
            ['aws-sdk-php/3.300.0 OS/Linux/6.1 lang/php/8.3.6 GuzzleHttp/7', 'data_harvesters'],
            // Left out on purpose: legitimate SDKs and tools that the sources list beside the frameworks
            ['Boto3/1.43.125', null],
            ['Botocore/1.43.125', null],
            ['Boto3/1.43.125 md/Botocore#1.43.125 ua/2.0 os/linux#6.8.0 md/arch#x86_64 lang/python#3.12.3 md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.43.125', null],
            ['Agents/Python 0.0.0', null],
            ['OpenAI/Python 1.54.0', null],
            ['Anthropic/Python 0.40.0', null],
            ['azure-toolkit/1.0', null],
            ['Azure-Toolkit-for-IntelliJ/3.89.0', null],
            // Left out on purpose: bare words and generic names other products use
            ['cyber', null],
            ['Cyberduck/8.8.2.41245 (Mac OS X/14.5) (x86_64)', null],
            ['aiscan', null],
            ['AIScanner/2.1 CFNetwork/1494.0.7 Darwin/23.4.0', null],
            ['pi/0.73.0', null],
            ['nebula-chat', null],
            ['Nebula/1.9.4', null],
            ['cve-env/0.1 (agentic CVE env builder)', null],
            ['cve-diff/0.1 (+https://github.com/cve-diff)', null],
            ['0/1.0', null],
            ['Vigilo/6.0 (collector)', null],
            ['Raptor/2.0', null],
            ['Guardian/2.0', null],
            // Left out on purpose: names other products use. An iPhone app's default user-agent starts
            // with the app's name (Mitsu.care is a therapy app), and "recon" also means reconciliation.
            ['Mitsu.care/1.12.4 CFNetwork/1568.100.1 Darwin/24.0.0', null],
            ['Mitsu/2.0 CFNetwork/1568.100.1 Darwin/24.0.0', null],
            ['recon-agent/2.0', null],
            ['Recon-Agent-Health/1.0', null],
            // Left out on purpose: sent only to the tool's own servers or to third parties, never to a
            // target site (OpenHack's model and collector calls, Mitsu's update check and its probe of
            // its own search container)
            ['openhack', null],
            ['Mitsu updater', null],
            ['Mitsu/0.1', null],
        ];

        $cases = [];
        foreach ($rows as $row) {
            $cases[$row[0]] = $row;
        }

        return $cases;
    }

    public function test_framework_names_match_as_whole_words(): void
    {
        // Positive controls: the names themselves
        foreach (['artex-pentest/1.0', 'Mozilla/5.0 (ARTEX)', 'ArtEx/1.0', 'HexStrike-HTTP-Framework/1.0', 'Mitsu/0.1 (terminal assistant; public search)', 'numasec', 'Decepticon/1.0'] as $userAgent) {
            $this->assertSame('bad_bots', BotSignatures::findBot($userAgent)['category'] ?? null, $userAgent);
        }

        // A longer word is not the name. The smartex strings are the ones ThreatDefence's own rules keep clear of.
        foreach ([
            'smartex-readonly/1.0', 'smartex-reconcile/2.0', 'smartex-agent/2.0', 'smartex-auth-pentest',
            'Cartex/1.0', 'Artexia/3.1', 'Mozilla/5.0 (compatible; ExampleBot/1.0; +https://example.com/artexhibit)',
            'MitsubishiElectric-Cloud/1.0', 'HexStrikes/1.0', 'numasecurity/1.0', 'Decepticons/2.0', 'Mergenthaler/1.0',
            'Clearwings/1.0', 'Pentest-Tools-Report-Viewer',
        ] as $userAgent) {
            $this->assertNull(BotSignatures::findBot($userAgent), $userAgent);
        }

        // The opt-in ARTEX assessment label keeps its own token
        $this->assertSame('ARTEX-Assessment', BotSignatures::findBot('ARTEX-Assessment/1.0')['matched_bot']);
    }

    public function test_block_mode_refuses_attack_frameworks_and_only_logs_coding_agents(): void
    {
        config()->set('ai-guard.mode', 'block');
        $this->refreshAiGuard();

        // Positive control: a browser is let through and nothing is logged
        $this->get('/pricing', ['User-Agent' => self::CHROME, 'Accept' => 'text/html', 'Accept-Language' => 'en-US'])->assertOk();
        $this->assertSame(0, AiThreatLog::count());

        foreach ([
            'HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)',
            'artex-pentest/1.0',
            'Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)',
        ] as $userAgent) {
            $this->get('/pricing', ['User-Agent' => $userAgent])
                ->assertForbidden()
                ->assertJsonPath('threat_type', 'bad_bot');
        }

        // 60 is below the default threshold of 70: logged, not blocked. That includes Mergen, and an
        // app whose name starts with the word, such as an iPhone app named "Mergen Digital".
        $this->get('/pricing', ['User-Agent' => 'opencode/latest/2.1.1/cli'])->assertOk();
        $this->get('/pricing', ['User-Agent' => 'mergen'])->assertOk();
        $this->get('/pricing', ['User-Agent' => 'Mergen%20Digital/412 CFNetwork/1568.100.1 Darwin/24.0.0'])->assertOk();

        $this->assertSame(3, AiThreatLog::where('threat_type', 'bad_bot')->where('action_taken', 'blocked')->count());
        $agents = AiThreatLog::where('bot_category', 'ai_agents')->pluck('action_taken')->all();
        $this->assertSame(['logged', 'logged', 'logged'], $agents);
    }
}
