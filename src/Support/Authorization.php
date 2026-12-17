<?php

namespace JayAnta\AiGuard\Support;

use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Support\Str;

/**
 * The dashboard and API gates. Each reads its callable from ai-guard.authorization when it is
 * checked, and denies when none is set: signing in alone grants nothing. The gate callbacks take
 * a non-nullable user, so Laravel refuses guests without calling them.
 *
 * @internal
 */
final class Authorization
{
    /** gate name => ai-guard.authorization key */
    public const GATES = [
        'viewAiGuard' => 'view',
        'manageAiGuard' => 'manage',
        'flushAiGuard' => 'flush',
    ];

    /**
     * Define the gates the app has not defined itself. A gate the app defines later, in its own
     * service provider, replaces the package's.
     */
    public static function define(Gate $gate): void
    {
        foreach (self::GATES as $name => $key) {
            if (! $gate->has($name)) {
                $gate->define($name, fn ($user) => self::allows($key, $user));
            }
        }
    }

    /**
     * The configured callable's answer, or false when none is configured.
     */
    public static function allows(string $key, mixed $user): mixed
    {
        $check = config("ai-guard.authorization.{$key}");

        if ($check === null || $check === '' || $check === false) {
            return false;
        }

        // An explicit opt-in to "every signed-in user", the 3.1 behaviour
        if ($check === true) {
            return true;
        }

        if (is_string($check) && ! is_callable($check)) {
            // An invokable class name, or Class@method
            [$class, $method] = Str::parseCallback($check, '__invoke');
            $check = [app($class), $method];
        }

        if (! is_callable($check)) {
            return false;
        }

        return $check($user);
    }
}
