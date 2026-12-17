<?php

namespace JayAnta\AiGuard\Support;

use Illuminate\Auth\Middleware\Authenticate;
use Illuminate\Support\Facades\Log;
use JayAnta\AiGuard\Http\Middleware\CatchMissingLoginRoute;
use JayAnta\AiGuard\Http\Middleware\RefuseGuestsWithoutLoginRoute;

/**
 * Middleware for the package's own routes (the dashboard and the REST API). Published files get
 * the default through the service provider's nested merge; a 'middleware' key that is still
 * missing or null here (config set at runtime) gets the authenticated default, never an
 * unauthenticated group. An explicit empty list is kept as set, with a warning. Either way the
 * route files add the authorization gates after this list.
 *
 * The routes are registered once per boot, so each warning here is logged once per process.
 *
 * @internal
 */
final class RouteMiddleware
{
    public const DEFAULTS = [
        'api' => ['api', 'auth:sanctum'],
        'dashboard' => ['web', 'auth'],
    ];

    /**
     * @return array<int, string>|string
     */
    public static function for(string $section): array|string
    {
        $middleware = self::configured($section);

        if ($section === 'api') {
            $middleware = self::withoutMissingSanctum($middleware);
        }

        return self::refusingGuestsWithoutLogin($middleware);
    }

    /**
     * An auth middleware redirects guests to the route named login; an app without one gets
     * "Route [login] not defined" (a 500) instead. A check with the same guards goes in just
     * before the first auth entry of the list, and refuses the guest with a 403 (401 JSON) when
     * there is no login route. CatchMissingLoginRoute goes first, for an auth middleware the list
     * reaches through a group: it turns the 500 into the same refusal. An empty list is left as
     * it is.
     *
     * @param  array<int, string>|string  $middleware
     * @return array<int, string>|string
     */
    private static function refusingGuestsWithoutLogin(array|string $middleware): array|string
    {
        // Re-indexed, so the position array_splice() takes is the entry's key
        $list = array_values((array) $middleware);

        if ($list === []) {
            return $middleware;
        }

        foreach ($list as $i => $entry) {
            [$name, $guards] = array_pad(explode(':', $entry, 2), 2, null);

            if ($name === 'auth' || $name === Authenticate::class) {
                array_splice($list, $i, 0, [RefuseGuestsWithoutLoginRoute::class.($guards !== null ? ':'.$guards : '')]);

                break;
            }
        }

        return [CatchMissingLoginRoute::class, ...$list];
    }

    /**
     * @return array<int, string>|string
     */
    private static function configured(string $section): array|string
    {
        $default = self::DEFAULTS[$section];
        $key = "ai-guard.{$section}.middleware";
        $configured = config($key);
        $suggestion = "['".implode("', '", $default)."']";

        if ($configured === []) {
            Log::warning("AI Guard: {$key} is an empty list, so these routes have no authentication middleware: only the authorization gates stand in front of them, and they refuse guests. Set it to {$suggestion} to require sign-in first.");

            return [];
        }

        if (is_array($configured) || (is_string($configured) && $configured !== '')) {
            return $configured;
        }

        Log::warning("AI Guard: {$key} is not set (or set to null), so {$suggestion} is used.");

        return $default;
    }

    /**
     * The default API middleware authenticates with Sanctum. Without laravel/sanctum there is no
     * 'sanctum' guard and every request would fail with 500, so the default becomes 'auth' (the
     * app's default guard). The 'api' group starts no session, so a session guard (Laravel's
     * default) never sees a browser login there: requests are refused with 401, which fails
     * closed but is not a working login. A list the app chose itself is left as it is.
     *
     * @param  array<int, string>|string  $middleware
     * @return array<int, string>|string
     */
    private static function withoutMissingSanctum(array|string $middleware): array|string
    {
        if ($middleware !== self::DEFAULTS['api'] || is_array(config('auth.guards.sanctum'))) {
            return $middleware;
        }

        Log::warning("AI Guard: Sanctum is not installed, so the API uses 'auth' (your default guard) instead of 'auth:sanctum'. API routes start no session, so a session guard (Laravel's default) cannot see a browser login there and refuses every request with 401. Install laravel/sanctum or set ai-guard.api.middleware.");

        return ['api', 'auth'];
    }
}
