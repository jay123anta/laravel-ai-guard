<?php

namespace JayAnta\AiGuard\Http\Middleware;

use Closure;
use Illuminate\Contracts\Auth\Middleware\AuthenticatesRequests;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;
use Symfony\Component\HttpFoundation\Response;

/**
 * Runs just before an auth middleware listed in the dashboard or API middleware, with the same
 * guards. Without a route named login, auth has nowhere to send a guest and fails with "Route
 * [login] not defined" (a 500): the guest is refused here instead, with a 403, or a 401 JSON
 * response when it asked for JSON. With a login route, or for a signed-in user, it does nothing
 * and auth runs as usual. An auth middleware reached through a group is handled after the fact
 * by CatchMissingLoginRoute.
 *
 * It implements AuthenticatesRequests so the router's middleware priority keeps it beside auth,
 * after the session has started.
 *
 * @internal
 */
final class RefuseGuestsWithoutLoginRoute implements AuthenticatesRequests
{
    public function handle(Request $request, Closure $next, string ...$guards): mixed
    {
        if (Route::has('login')) {
            return $next($request);
        }

        foreach ($guards === [] ? [null] : $guards as $guard) {
            if (Auth::guard($guard)->check()) {
                return $next($request);
            }
        }

        return self::refuse($request);
    }

    /**
     * The answer to a guest when there is no login route: 401 JSON to a request that asked for
     * JSON, otherwise a 403.
     */
    public static function refuse(Request $request): JsonResponse
    {
        if ($request->expectsJson()) {
            return response()->json(['message' => 'Unauthenticated.'], Response::HTTP_UNAUTHORIZED);
        }

        abort(Response::HTTP_FORBIDDEN, 'Sign in to use AI Guard. This app has no route named login to send you to.');
    }
}
