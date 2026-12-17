<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI Guard — Threat Dashboard</title>
    {{-- Nothing loads from another host. The styles are compiled with the package
         (resources/dist/dashboard.css) and served inline; the refresh script is inline too. Both
         carry the CSP nonce (@aiNonce), and the page uses no style="" attributes, so it runs
         under a policy with no 'unsafe-inline'. --}}
    <style nonce="@aiNonce">{!! $styles ?? '' !!}</style>
</head>
<body class="bg-[#0f172a] text-slate-200 min-h-screen" data-refresh-url="{{ route('ai-guard.dashboard.data') }}">

    <!-- Navbar -->
    <nav class="bg-slate-800 border-b border-slate-700 px-6 py-4">
        <div class="max-w-7xl mx-auto flex items-center justify-between">
            <div>
                <h1 class="text-xl font-bold text-white">&#128737; AI Guard</h1>
                <p class="text-sm text-slate-400">Threat Dashboard</p>
            </div>
            <div>
                @php
                    // Read as the middleware reads it: ' Block ' blocks, so the badge says Block
                    $mode = \JayAnta\AiGuard\Support\Mode::current();
                @endphp
                @if($mode === 'block')
                    <span class="rounded-full px-3 py-1 text-xs font-medium bg-red-500/20 text-red-400 border border-red-500/30">Mode: Block</span>
                @elseif($mode === 'rate_limit')
                    <span class="rounded-full px-3 py-1 text-xs font-medium bg-orange-500/20 text-orange-400 border border-orange-500/30">Mode: Rate Limit</span>
                @else
                    <span class="rounded-full px-3 py-1 text-xs font-medium bg-yellow-500/20 text-yellow-400 border border-yellow-500/30">Mode: Log Only</span>
                @endif
            </div>
        </div>
    </nav>

    <div class="max-w-7xl mx-auto px-6 py-8 space-y-8">

        <!-- Stats Row -->
        <div class="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
            <div class="bg-slate-800 rounded-lg p-4 border border-slate-700">
                <p class="text-sm text-slate-400">Total Threats</p>
                <p class="text-2xl font-bold text-blue-400" data-stat="total">{{ $stats['total'] }}</p>
            </div>
            <div class="bg-slate-800 rounded-lg p-4 border border-slate-700">
                <p class="text-sm text-slate-400">AI Crawlers</p>
                <p class="text-2xl font-bold text-purple-400" data-stat="ai_crawlers">{{ $stats['ai_crawlers'] }}</p>
            </div>
            <div class="bg-slate-800 rounded-lg p-4 border border-slate-700">
                <p class="text-sm text-slate-400">Prompt Injections</p>
                <p class="text-2xl font-bold text-red-400" data-stat="prompt_injections">{{ $stats['prompt_injections'] }}</p>
            </div>
            <div class="bg-slate-800 rounded-lg p-4 border border-slate-700">
                <p class="text-sm text-slate-400">Data Harvesters</p>
                <p class="text-2xl font-bold text-orange-400" data-stat="data_harvesters">{{ $stats['data_harvesters'] }}</p>
            </div>
            <div class="bg-slate-800 rounded-lg p-4 border border-slate-700">
                <p class="text-sm text-slate-400">Blocked</p>
                <p class="text-2xl font-bold text-red-400" data-stat="blocked">{{ $stats['blocked'] }}</p>
            </div>
            <div class="bg-slate-800 rounded-lg p-4 border border-slate-700">
                <p class="text-sm text-slate-400">Rate Limited</p>
                <p class="text-2xl font-bold text-yellow-400" data-stat="rate_limited">{{ $stats['rate_limited'] }}</p>
            </div>
        </div>

        <!-- Two Column Row -->
        <div class="grid lg:grid-cols-2 gap-6">
            <!-- Top Sources -->
            <div class="bg-slate-800 rounded-lg border border-slate-700">
                <div class="px-5 py-4 border-b border-slate-700">
                    <h2 class="text-lg font-semibold text-white">Top Threat Sources</h2>
                </div>
                <div class="max-h-80 overflow-y-auto">
                    <table class="w-full text-sm">
                        <thead class="text-slate-400 text-left">
                            <tr class="border-b border-slate-700">
                                <th class="px-5 py-3">Source</th>
                                <th class="px-5 py-3 text-right">Count</th>
                            </tr>
                        </thead>
                        <tbody data-rows="sources">
                            @forelse($topSources as $source)
                                <tr class="border-b border-slate-700/50 hover:bg-slate-700">
                                    <td class="px-5 py-3">{{ $source->threat_source ?? 'Unknown' }}</td>
                                    <td class="px-5 py-3 text-right font-mono">{{ $source->total }}</td>
                                </tr>
                            @empty
                                <tr>
                                    <td colspan="2" class="px-5 py-6 text-center text-slate-500">No threats detected</td>
                                </tr>
                            @endforelse
                        </tbody>
                    </table>
                </div>
            </div>

            <!-- Top IPs -->
            <div class="bg-slate-800 rounded-lg border border-slate-700">
                <div class="px-5 py-4 border-b border-slate-700">
                    <h2 class="text-lg font-semibold text-white">Top IPs</h2>
                </div>
                <div class="max-h-80 overflow-y-auto">
                    <table class="w-full text-sm">
                        <thead class="text-slate-400 text-left">
                            <tr class="border-b border-slate-700">
                                <th class="px-5 py-3">IP Address</th>
                                <th class="px-5 py-3 text-right">Hits</th>
                                <th class="px-5 py-3 text-right">Max Confidence</th>
                            </tr>
                        </thead>
                        <tbody data-rows="ips">
                            @forelse($topIps as $ip)
                                <tr class="border-b border-slate-700/50 hover:bg-slate-700">
                                    <td class="px-5 py-3 font-mono">{{ $ip->ip_address }}</td>
                                    <td class="px-5 py-3 text-right font-mono">{{ $ip->total }}</td>
                                    <td class="px-5 py-3 text-right font-mono">{{ $ip->confidence_score }}</td>
                                </tr>
                            @empty
                                <tr>
                                    <td colspan="3" class="px-5 py-6 text-center text-slate-500">No threats detected</td>
                                </tr>
                            @endforelse
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- Recent Threats -->
        <div class="bg-slate-800 rounded-lg border border-slate-700">
            <div class="px-5 py-4 border-b border-slate-700">
                <h2 class="text-lg font-semibold text-white">Recent Threats</h2>
            </div>
            <div class="max-h-96 overflow-y-auto">
                <table class="w-full text-sm">
                    <thead class="text-slate-400 text-left sticky top-0 bg-slate-800">
                        <tr class="border-b border-slate-700">
                            <th class="px-5 py-3">Time</th>
                            <th class="px-5 py-3">IP</th>
                            <th class="px-5 py-3">Type</th>
                            <th class="px-5 py-3">Source</th>
                            <th class="px-5 py-3">Confidence</th>
                            <th class="px-5 py-3">Action</th>
                            <th class="px-5 py-3">Pattern</th>
                        </tr>
                    </thead>
                    <tbody data-rows="recent">
                        @forelse($recentThreats as $threat)
                            <tr class="border-b border-slate-700/50 hover:bg-slate-700">
                                <td class="px-5 py-3 text-slate-400 whitespace-nowrap">{{ $threat->created_at->format('H:i:s') }}</td>
                                <td class="px-5 py-3 font-mono">{{ $threat->ip_address }}</td>
                                <td class="px-5 py-3">
                                    @if($threat->threat_type === 'ai_crawler')
                                        <span class="rounded-full px-2 py-1 text-xs font-medium bg-purple-500/20 text-purple-400">{{ $threat->getThreatTypeLabel() }}</span>
                                    @elseif($threat->threat_type === 'prompt_injection')
                                        <span class="rounded-full px-2 py-1 text-xs font-medium bg-red-500/20 text-red-400">{{ $threat->getThreatTypeLabel() }}</span>
                                    @elseif($threat->threat_type === 'data_harvester')
                                        <span class="rounded-full px-2 py-1 text-xs font-medium bg-orange-500/20 text-orange-400">{{ $threat->getThreatTypeLabel() }}</span>
                                    @else
                                        <span class="rounded-full px-2 py-1 text-xs font-medium bg-slate-500/20 text-slate-400">{{ $threat->getThreatTypeLabel() }}</span>
                                    @endif
                                    @if($threat->bot_category)
                                        <span class="block mt-1 text-xs text-slate-500">{{ $threat->getBotCategoryLabel() }}</span>
                                    @endif
                                    @if($threat->bot_verification === 'spoofed')
                                        <span class="inline-block mt-1 rounded-full px-2 py-0.5 text-xs font-medium bg-red-500/20 text-red-400">Spoofed</span>
                                    @elseif($threat->bot_verification === 'verified')
                                        <span class="inline-block mt-1 rounded-full px-2 py-0.5 text-xs font-medium bg-green-500/20 text-green-400">Verified</span>
                                    @endif
                                </td>
                                <td class="px-5 py-3">{{ $threat->threat_source ?? '—' }}</td>
                                <td class="px-5 py-3">
                                    @if($threat->confidence_score >= 90)
                                        <span class="rounded-full px-2 py-1 text-xs font-medium bg-red-500/20 text-red-400">{{ $threat->confidence_score }}</span>
                                    @elseif($threat->confidence_score >= 70)
                                        <span class="rounded-full px-2 py-1 text-xs font-medium bg-yellow-500/20 text-yellow-400">{{ $threat->confidence_score }}</span>
                                    @else
                                        <span class="rounded-full px-2 py-1 text-xs font-medium bg-green-500/20 text-green-400">{{ $threat->confidence_score }}</span>
                                    @endif
                                </td>
                                <td class="px-5 py-3">
                                    @if($threat->action_taken === 'blocked')
                                        <span class="rounded-full px-2 py-1 text-xs font-medium bg-red-500/20 text-red-400">{{ $threat->getActionLabel() }}</span>
                                    @elseif($threat->action_taken === 'rate_limited')
                                        <span class="rounded-full px-2 py-1 text-xs font-medium bg-yellow-500/20 text-yellow-400">{{ $threat->getActionLabel() }}</span>
                                    @else
                                        <span class="rounded-full px-2 py-1 text-xs font-medium bg-slate-500/20 text-slate-400">{{ $threat->getActionLabel() }}</span>
                                    @endif
                                </td>
                                <td class="px-5 py-3 text-slate-400 truncate max-w-xs">{{ $threat->matched_pattern ?? '—' }}</td>
                            </tr>
                        @empty
                            <tr>
                                <td colspan="7" class="px-5 py-8 text-center text-slate-500">No threats in the last 24 hours</td>
                            </tr>
                        @endforelse
                    </tbody>
                </table>
            </div>
        </div>

        <!-- Bottom Info Bar -->
        <div class="flex flex-col sm:flex-row items-center justify-between text-sm text-slate-500 border-t border-slate-700 pt-4">
            <p>Monitoring {{ $detectorInfo['crawler_patterns_count'] }} crawler patterns &middot; {{ $detectorInfo['prompt_patterns'] }} injection patterns</p>
            <p>Last updated: <span data-updated>{{ now()->format('H:i:s') }}</span></p>
        </div>

    </div>

    <script nonce="@aiNonce">
        // Refreshes the counters and tables every 30 seconds from the dashboard's data route.
        // Payloads, sources, IPs and patterns are attacker controlled: every value is set with
        // textContent, and nothing from the server is ever parsed as HTML.
        (() => {
            const url = document.body.dataset.refreshUrl;

            // Every class the script sets. They are the classes of the rows above, so the
            // compiled CSS already has them.
            const CLASS = {
                row: 'border-b border-slate-700/50 hover:bg-slate-700',
                cell: 'px-5 py-3',
                mono: 'px-5 py-3 font-mono',
                count: 'px-5 py-3 text-right font-mono',
                time: 'px-5 py-3 text-slate-400 whitespace-nowrap',
                pattern: 'px-5 py-3 text-slate-400 truncate max-w-xs',
                empty: 'px-5 py-6 text-center text-slate-500',
                emptyRecent: 'px-5 py-8 text-center text-slate-500',
                badge: 'rounded-full px-2 py-1 text-xs font-medium',
                category: 'block mt-1 text-xs text-slate-500',
                flag: 'inline-block mt-1 rounded-full px-2 py-0.5 text-xs font-medium',
                red: 'bg-red-500/20 text-red-400',
                orange: 'bg-orange-500/20 text-orange-400',
                yellow: 'bg-yellow-500/20 text-yellow-400',
                green: 'bg-green-500/20 text-green-400',
                purple: 'bg-purple-500/20 text-purple-400',
                slate: 'bg-slate-500/20 text-slate-400',
            };
            const TYPE_TONE = { ai_crawler: 'purple', prompt_injection: 'red', data_harvester: 'orange' };
            const ACTION_TONE = { blocked: 'red', rate_limited: 'yellow' };
            const STATS = ['total', 'ai_crawlers', 'prompt_injections', 'data_harvesters', 'blocked', 'rate_limited'];

            const el = (tag, className, text) => {
                const node = document.createElement(tag);
                node.className = className;
                if (text !== undefined && text !== null) {
                    node.textContent = String(text);
                }
                return node;
            };
            const cell = (className, ...children) => {
                const td = el('td', className);
                td.append(...children);
                return td;
            };
            const row = (...cells) => {
                const tr = el('tr', CLASS.row);
                tr.append(...cells);
                return tr;
            };
            const emptyRow = (columns, className, text) => {
                const td = el('td', className, text);
                td.colSpan = columns;
                const tr = document.createElement('tr');
                tr.append(td);
                return tr;
            };
            const fill = (name, rows, empty) => {
                document.querySelector('[data-rows="' + name + '"]').replaceChildren(...(rows.length > 0 ? rows : [empty]));
            };
            const confidenceTone = (score) => (score >= 90 ? 'red' : (score >= 70 ? 'yellow' : 'green'));

            const threatRow = (threat) => {
                const type = cell(CLASS.cell, el('span', CLASS.badge + ' ' + CLASS[TYPE_TONE[threat.type] || 'slate'], threat.type_label));
                if (threat.bot_category) {
                    type.append(el('span', CLASS.category, threat.bot_category));
                }
                if (threat.verification === 'spoofed') {
                    type.append(el('span', CLASS.flag + ' ' + CLASS.red, 'Spoofed'));
                } else if (threat.verification === 'verified') {
                    type.append(el('span', CLASS.flag + ' ' + CLASS.green, 'Verified'));
                }

                return row(
                    el('td', CLASS.time, threat.time),
                    el('td', CLASS.mono, threat.ip),
                    type,
                    el('td', CLASS.cell, threat.source ?? '—'),
                    cell(CLASS.cell, el('span', CLASS.badge + ' ' + CLASS[confidenceTone(threat.confidence)], threat.confidence)),
                    cell(CLASS.cell, el('span', CLASS.badge + ' ' + CLASS[ACTION_TONE[threat.action] || 'slate'], threat.action_label)),
                    el('td', CLASS.pattern, threat.pattern ?? '—'),
                );
            };

            const refresh = async () => {
                if (document.hidden) {
                    return;
                }
                const response = await fetch(url, { headers: { Accept: 'application/json' } });
                if (!response.ok) {
                    return;
                }
                const data = await response.json();

                for (const key of STATS) {
                    document.querySelector('[data-stat="' + key + '"]').textContent = String(data.stats[key] ?? 0);
                }
                fill('sources', data.top_sources.map((source) => row(el('td', CLASS.cell, source.source), el('td', CLASS.count, source.total))), emptyRow(2, CLASS.empty, 'No threats detected'));
                fill('ips', data.top_ips.map((ip) => row(el('td', CLASS.mono, ip.ip), el('td', CLASS.count, ip.total), el('td', CLASS.count, ip.confidence))), emptyRow(3, CLASS.empty, 'No threats detected'));
                fill('recent', data.recent.map(threatRow), emptyRow(7, CLASS.emptyRecent, 'No threats in the last 24 hours'));
                document.querySelector('[data-updated]').textContent = data.updated_at;
            };

            setInterval(() => refresh().catch(() => {}), 30000);
        })();
    </script>

</body>
</html>
