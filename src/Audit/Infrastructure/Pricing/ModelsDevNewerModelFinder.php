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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing;

use Override;

/**
 * Finds, in a platform's own catalog listing, the newest release of the
 * configured model's family. Skips a release whose catalog key is not a plain
 * model id, so no control character or console tag reaches the terminal.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class ModelsDevNewerModelFinder implements NewerModelFinderInterface
{
    private const string UNSTABLE_RELEASE_PATTERN = '/preview|alpha|beta|-exp|latest|-\d{8}|-\d{4}-\d{2}-\d{2}/';

    private const string PLAIN_MODEL_ID_PATTERN = '/^[\w.:\/@+-]+$/D';

    public function __construct(
        private ModelsDevPricingProvider $modelsDevPricingProvider,
        private ?RunnableModelsInterface $runnableModels = null,
    ) {}

    #[Override]
    public function newerModel(string $platform, string $model): ?NewerModel
    {
        $listings = $this->modelsDevPricingProvider->platformListing($platform);
        $current = $listings[$model] ?? null;
        if (!\is_array($current) || !\is_string($current['family'] ?? null)) {
            return null;
        }

        $newest = null;
        $newestListing = $current;
        foreach ($listings as $candidate => $listing) {
            if (\is_array($listing) && false !== $this->runnableModels?->runs($platform, (string) $candidate) && $this->isOfferedStableRelease((string) $candidate, $listing) && $current['family'] === ($listing['family'] ?? null) && $this->releaseDate($listing) > $this->releaseDate($newestListing)) {
                $newest = (string) $candidate;
                $newestListing = $listing;
            }
        }

        return null === $newest ? null : new NewerModel($this->pricedModel($model, $current), $this->pricedModel($newest, $newestListing));
    }

    /** @param array<array-key, mixed> $listing */
    private function isOfferedStableRelease(string $model, array $listing): bool
    {
        return true === ($listing['tool_call'] ?? null) && ModelsDevCatalog::isPricedCost($listing['cost'] ?? null) && null === ($listing['status'] ?? null) && 1 !== preg_match(self::UNSTABLE_RELEASE_PATTERN, $model) && 1 === preg_match(self::PLAIN_MODEL_ID_PATTERN, $model);
    }

    /** @param array<array-key, mixed> $listing */
    private function releaseDate(array $listing): string
    {
        $releaseDate = $listing['release_date'] ?? null;

        return \is_string($releaseDate) ? $releaseDate : '';
    }

    /** @param array<array-key, mixed> $listing */
    private function pricedModel(string $model, array $listing): PricedModel
    {
        $cost = (array) ($listing['cost'] ?? []);

        return new PricedModel($model, $this->price($cost['input'] ?? null), $this->price($cost['output'] ?? null));
    }

    private function price(mixed $rate): float
    {
        return \is_int($rate) || \is_float($rate) ? $rate : 0.0;
    }
}
