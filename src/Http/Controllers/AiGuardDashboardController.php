<?php

namespace JayAnta\AiGuard\Http\Controllers;

use Illuminate\Database\Eloquent\Collection;
use Illuminate\Foundation\Vite;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\View\View;
use JayAnta\AiGuard\Models\AiThreatLog;

class AiGuardDashboardController extends Controller
{
    /** Compiled Tailwind CSS for the dashboard, shipped with the package and served inline */
    private const STYLES = __DIR__.'/../../../resources/dist/dashboard.css';

    private const HOURS = 24;

    /** The counters the page shows, and refreshes */
    private const STATS = ['total', 'ai_crawlers', 'prompt_injections', 'data_harvesters', 'blocked', 'rate_limited'];

    public function index(): View
    {
        $hours = self::HOURS;

        $stats = AiThreatLog::getThreatSummary($hours);
        $recentThreats = self::recentThreats($hours);
        $topSources = AiThreatLog::getTopSources(10, $hours);
        $topIps = AiThreatLog::getTopIps(10, $hours);
        $timeline = AiThreatLog::getTimeline($hours);
        $confidenceBreakdown = AiThreatLog::getConfidenceBreakdown($hours);
        $detectorInfo = app('ai-guard')->getDetectorInfo();
        $styles = is_file(self::STYLES) ? (string) file_get_contents(self::STYLES) : '';

        self::useAppNonce(request());

        /** @var view-string $view Registered by the service provider's loadViewsFrom() */
        $view = 'ai-guard::dashboard';

        return view($view, compact(
            'stats',
            'recentThreats',
            'topSources',
            'topIps',
            'timeline',
            'confidenceBreakdown',
            'detectorInfo',
            'styles'
        ));
    }

    /**
     * What the page's script refreshes every 30 seconds, as JSON: the same rows the page shows,
     * behind the same middleware and gate. Values are data; the script sets them as text.
     */
    public function data(): JsonResponse
    {
        $hours = self::HOURS;
        $stats = AiThreatLog::getThreatSummary($hours);

        return response()->json([
            'stats' => array_map('intval', array_intersect_key($stats, array_flip(self::STATS))),
            'top_sources' => AiThreatLog::getTopSources(10, $hours)->map(fn ($source) => [
                'source' => $source->threat_source ?? 'Unknown',
                'total' => (int) $source->total,
            ])->values(),
            'top_ips' => AiThreatLog::getTopIps(10, $hours)->map(fn ($ip) => [
                'ip' => $ip->ip_address,
                'total' => (int) $ip->total,
                'confidence' => (int) $ip->confidence_score,
            ])->values(),
            'recent' => self::recentThreats($hours)->map(fn (AiThreatLog $threat) => [
                'time' => $threat->created_at?->format('H:i:s'),
                'ip' => $threat->ip_address,
                'type' => $threat->threat_type,
                'type_label' => $threat->getThreatTypeLabel(),
                'bot_category' => $threat->bot_category ? $threat->getBotCategoryLabel() : null,
                'verification' => $threat->bot_verification,
                'source' => $threat->threat_source,
                'confidence' => (int) $threat->confidence_score,
                'action' => $threat->action_taken,
                'action_label' => $threat->getActionLabel(),
                'pattern' => $threat->matched_pattern,
            ])->values(),
            'updated_at' => now()->format('H:i:s'),
        ]);
    }

    /**
     * @return Collection<int, AiThreatLog>
     */
    private static function recentThreats(int $hours): Collection
    {
        return AiThreatLog::recent($hours)
            ->notFalsePositive()
            ->orderByDesc('created_at')
            ->limit(20)
            ->get();
    }

    /**
     * The page's inline script and styles carry @aiNonce. When no ai-guard.csp middleware has set
     * one, a nonce the app gave Vite (Vite::useCspNonce(), Laravel's own CSP hook) is the one its
     * policy allows, so @aiNonce prints that.
     */
    private static function useAppNonce(Request $request): void
    {
        if (is_string($request->attributes->get('ai-guard.csp_nonce')) || ! app()->bound(Vite::class)) {
            return;
        }

        $nonce = app(Vite::class)->cspNonce();

        if (is_string($nonce) && $nonce !== '') {
            $request->attributes->set('ai-guard.csp_nonce', $nonce);
        }
    }
}
