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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Infrastructure\Pricing;

use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevPricedModelList;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevPricingProvider;

final class ModelsDevPricedModelListTest extends TestCase
{
    public function test_it_offers_a_model_named_by_digits_as_text(): void
    {
        $modelsDevPricedModelList = new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/numeric-model-id.json'));

        self::assertSame('42', $modelsDevPricedModelList->pricedModels('openai')[0]->id);
    }

    public function test_it_offers_the_suggested_model_once_when_it_is_the_newest_of_its_family(): void
    {
        self::assertSame(['claude-opus-5-5', 'claude-haiku-5-5'], $this->offeredModels('anthropic'));
    }

    public function test_it_offers_the_suggested_model_of_one_region_once_a_newer_model_hides_them_all(): void
    {
        self::assertSame(['us.anthropic.claude-opus-5-6', 'eu.anthropic.claude-opus-5-5'], $this->offeredModels('bedrock'));
    }

    /** @return list<string> */
    private function offeredModels(string $platform): array
    {
        $modelsDevPricedModelList = new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/suggested-model.json'));

        return array_column($modelsDevPricedModelList->pricedModels($platform), 'id');
    }
}
