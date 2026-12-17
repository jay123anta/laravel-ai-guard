<?php

namespace JayAnta\AiGuard\Support;

/**
 * Whether an LLM call fits the caller's budget, and if not, which limit it hit.
 */
final class BudgetDecision
{
    public const INPUT_TOO_LARGE = 'input_too_large';

    // The cost TokenBudget::consumeCall() reserved for this call, if any
    private ?string $reservationId = null;

    // Set when a cost cap refused the call because its estimated cost (USD) would pass the cap
    private ?float $estimatedCost = null;

    public function __construct(
        public readonly bool $allowed,
        public readonly ?string $limit = null,
        public readonly int|float|null $max = null,
        public readonly int|float|null $used = null,
        public readonly int $retryAfter = 0,
    ) {}

    public static function allow(): self
    {
        return new self(true);
    }

    public static function deny(string $limit, int|float $max, int|float $used, int $retryAfter = 0): self
    {
        return new self(false, $limit, $max, $used, $retryAfter);
    }

    /**
     * Refused by a cost cap that recorded spend has not reached yet: this call's estimated cost
     * (USD) would take the day's spend past it. $used is the spend before this call.
     */
    public static function costWouldExceed(string $limit, float $max, float $used, float $estimatedCost, int $retryAfter = 0): self
    {
        $decision = new self(false, $limit, $max, $used, $retryAfter);
        $decision->estimatedCost = $estimatedCost;

        return $decision;
    }

    /**
     * Refused like a rate limit (429, try again in a second) because the window's counter could
     * not be locked in time, so it was not counted. No max or used: nothing was measured.
     */
    public static function lockTimeout(string $window): self
    {
        return new self(false, $window, null, null, 1);
    }

    /**
     * @internal  Set by TokenBudget when it reserves the call's cost.
     */
    public function withReservation(string $id): self
    {
        $decision = clone $this;
        $decision->reservationId = $id;

        return $decision;
    }

    /**
     * The cost reservation made for this call, if any. TokenBudget::record() settles it;
     * TokenBudget::releaseReservation() gives it back when the call fails before the provider answers.
     */
    public function reservationId(): ?string
    {
        return $this->reservationId;
    }

    /**
     * The estimated cost (USD) of a call a cost cap refused because it would pass the cap, or
     * null: allowed, refused by another limit, or refused because the cap was already reached.
     */
    public function estimatedCost(): ?float
    {
        return $this->estimatedCost;
    }

    /**
     * The refusal in a few words, for logs: "requests_per_minute (30 of 30)".
     */
    public function summary(): string
    {
        return $this->max === null
            ? "{$this->limit} (not counted: lock timeout)"
            : "{$this->limit} ({$this->used} of {$this->max})";
    }

    public function httpStatus(): int
    {
        return $this->limit === self::INPUT_TOO_LARGE ? 413 : 429;
    }

    public function message(): string
    {
        if (! $this->allowed && $this->limit !== null && $this->max === null) {
            return "AI usage could not be counted right now ({$this->limit}); try again in a moment.";
        }

        return match ($this->limit) {
            null => 'Within budget',
            self::INPUT_TOO_LARGE => "Input is too large ({$this->used} estimated tokens, limit {$this->max}).",
            'cost_per_day', 'global_cost_per_day' => $this->estimatedCost === null
                ? sprintf('Daily AI spending limit reached ($%s of $%s).', self::usd((float) $this->used), self::usd((float) $this->max))
                : sprintf('This call would exceed the daily AI spending limit ($%s). Its estimated cost is $%s.', self::usd((float) $this->max), self::usd($this->estimatedCost)),
            default => "AI usage limit reached ({$this->limit}: {$this->used} of {$this->max}).",
        };
    }

    /**
     * Dollars to the micro-dollar the spend counters keep, with at least two decimals:
     * 5 -> "5.00", 0.015 -> "0.015", 0.0154 -> "0.0154".
     */
    private static function usd(float $amount): string
    {
        $text = rtrim(sprintf('%.6f', $amount), '0');
        [$whole, $fraction] = explode('.', $text) + [1 => ''];

        return $whole.'.'.str_pad($fraction, 2, '0');
    }
}
