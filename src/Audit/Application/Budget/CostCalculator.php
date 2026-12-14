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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget;

use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\PricingProviderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\ServingPlatformPricingProviderInterface;

/**
 * Converts token counts to an unrounded USD cost, prompt-cache traffic at the
 * pricing provider's own cache rates.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class CostCalculator
{
    private const int TOKENS_PER_MILLION = 1_000_000;

    private const float ANTHROPIC_ONE_HOUR_CACHE_CREATION_PRICE_MULTIPLIER = 2.0;

    public function __construct(private PricingProviderInterface $pricingProvider) {}

    public function costForCall(
        int $inputTokens,
        int $outputTokens,
        string $model,
        int $cacheReadTokens = 0,
        int $cacheCreationTokens = 0,
    ): float {
        $inputCost = ($inputTokens / self::TOKENS_PER_MILLION) * $this->pricingProvider->pricePerMillionInputTokens($model);
        $outputCost = ($outputTokens / self::TOKENS_PER_MILLION) * $this->pricingProvider->pricePerMillionOutputTokens($model);
        $cacheReadCost = ($cacheReadTokens / self::TOKENS_PER_MILLION) * $this->pricingProvider->cacheReadPricePerMillionTokens($model);
        $cacheCreationCost = ($cacheCreationTokens / self::TOKENS_PER_MILLION) * $this->pricingProvider->cacheCreationPricePerMillionTokens($model);

        return $inputCost + $outputCost + $cacheReadCost + $cacheCreationCost;
    }

    /**
     * Prices one-hour prompt-cache writes at twice the base input rate, as
     * Anthropic bills them; pricing sources list only the five-minute rate.
     */
    public function costForOneHourCacheWrites(int $oneHourCacheCreationTokens, string $model): float
    {
        return ($oneHourCacheCreationTokens / self::TOKENS_PER_MILLION) * $this->pricingProvider->pricePerMillionInputTokens($model) * self::ANTHROPIC_ONE_HOUR_CACHE_CREATION_PRICE_MULTIPLIER;
    }

    /**
     * Returns the model the provider reports serving the call when the pricing
     * source prices it at the serving platform's own rate, the configured one
     * otherwise.
     */
    public function billedModel(string $configuredModel, ?string $reportedModel): string
    {
        return null !== $reportedModel && $this->pricesReportedModel($reportedModel) ? $reportedModel : $configuredModel;
    }

    private function pricesReportedModel(string $reportedModel): bool
    {
        return $this->pricingProvider instanceof ServingPlatformPricingProviderInterface
            ? $this->pricingProvider->hasServingPlatformPrice($reportedModel)
            : $this->pricingProvider->hasModel($reportedModel);
    }
}
