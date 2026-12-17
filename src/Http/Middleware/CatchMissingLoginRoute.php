<?php

namespace JayAnta\AiGuard\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Exception\RouteNotFoundException;

/**
 * First on the dashboard and API routes, so it encloses every auth middleware they reach,
 * including one inside a middleware group. Without a route named login, such an auth middleware
 * fails to redirect a guest, and Laravel renders "Route [login] not defined" as a 500. This
 * replaces that response with the refusal RefuseGuestsWithoutLoginRoute gives: a 403, or 401
 * JSON. It acts only on that failed response, after auth has already refused the request, so it
 * never refuses a request auth would let through. The exception is still reported, as it was.
 *
 * @internal
 */
final class CatchMissingLoginRoute
{
    public function handle(Request $request, Closure $next): mixed
    {
        $response = $next($request);

        return self::failedLoginRedirect($response) ? RefuseGuestsWithoutLoginRoute::refuse($request) : $response;
    }

    /**
     * Whether $response is Laravel's rendering of the missing login route: the pipeline attaches
     * the exception it rendered to the response.
     */
    private static function failedLoginRedirect(mixed $response): bool
    {
        $exception = $response instanceof Response && property_exists($response, 'exception') ? $response->exception : null;

        return $exception instanceof RouteNotFoundException && $exception->getMessage() === 'Route [login] not defined.';
    }
}
