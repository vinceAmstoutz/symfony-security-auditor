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
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\AnthropicBridgeModels;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevPricedModelList;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevPricingProvider;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\PricedModel;

final class ModelsDevPricedModelListTest extends TestCase
{
    public function test_it_offers_a_model_named_by_digits_as_text(): void
    {
        $modelsDevPricedModelList = new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/numeric-model-id.json'));

        self::assertSame('42', $modelsDevPricedModelList->pricedModels('openai')[0]->id);
    }

    public function test_it_offers_the_newest_claude_models_the_anthropic_bridge_runs(): void
    {
        $modelsDevPricedModelList = new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/models-ahead-of-the-bridge.json'), new AnthropicBridgeModels());

        self::assertSame(
            ['claude-fable-5-1', 'claude-opus-5-5', 'claude-sonnet-5-5'],
            array_map(static fn (PricedModel $pricedModel): string => $pricedModel->id, $modelsDevPricedModelList->pricedModels('anthropic')),
        );
    }

    public function test_it_keeps_offering_those_models_on_another_platform(): void
    {
        $modelsDevPricedModelList = new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/models-ahead-of-the-bridge.json'), new AnthropicBridgeModels());

        self::assertSame('claude-opus-5-6', $modelsDevPricedModelList->pricedModels('edenai')[0]->id);
    }
}
