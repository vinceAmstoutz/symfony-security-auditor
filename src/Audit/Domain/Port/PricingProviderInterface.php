<?php

/*
 * This file is part of the vinceamstoutz/symfony-security-auditor package.
 *
 * (c) Vincent Amstoutz <vincent.amstoutz.dev@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port;

/**
 * USD per million tokens of an LLM model, prompt-cache traffic included.
 * Implementations SHOULD return `0.0` for an unknown model rather than throw.
 *
 * For an unpriced or cache-free model the cache methods SHOULD return the base
 * input rate, so cache traffic is never priced below plain input.
 */
interface PricingProviderInterface
{
    public function pricePerMillionInputTokens(string $model): float;

    public function pricePerMillionOutputTokens(string $model): float;

    public function cacheReadPricePerMillionTokens(string $model): float;

    public function cacheCreationPricePerMillionTokens(string $model): float;

    public function hasModel(string $model): bool;
}
