<?php

namespace JayAnta\AiGuard\Tests\Support;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * An invokable class for ai-guard.authorization: the form that survives config:cache.
 */
final class AllowsOnlyUserOne
{
    public function __invoke(Authenticatable $user): bool
    {
        return $user->getAuthIdentifier() === 1;
    }
}
