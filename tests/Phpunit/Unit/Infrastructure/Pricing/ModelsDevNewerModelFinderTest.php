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

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\BridgeModels;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevNewerModelFinder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevPricingProvider;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\NewerModel;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\PricedModel;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\RunnableModelsInterface;

final class ModelsDevNewerModelFinderTest extends TestCase
{
    public function test_it_finds_a_newer_release_of_the_configured_models_family(): void
    {
        self::assertSame('claude-opus-5-5', $this->finder()->newerModel('anthropic', 'claude-opus-5')?->newer->id);
    }

    public function test_it_gives_the_price_of_both_models(): void
    {
        self::assertEquals(
            new NewerModel(new PricedModel('claude-opus-5', 15.0, 75.0), new PricedModel('claude-opus-5-5', 16.8, 84.0)),
            $this->finder()->newerModel('anthropic', 'claude-opus-5'),
        );
    }

    public function test_it_prices_a_configured_model_the_catalog_gives_no_price_at_nothing(): void
    {
        self::assertEquals(new PricedModel('claude-sonnet-4', 0.0, 0.0), $this->finder()->newerModel('anthropic', 'claude-sonnet-4')?->current);
    }

    #[DataProvider('modelsWithNothingNewer')]
    public function test_it_suggests_nothing_without_a_newer_release_of_the_same_family(string $platform, string $model): void
    {
        self::assertNull($this->finder()->newerModel($platform, $model));
    }

    /** @return iterable<string, array{string, string}> */
    public static function modelsWithNothingNewer(): iterable
    {
        yield 'the newest release of its family' => ['anthropic', 'claude-opus-5-5'];
        yield 'a family with one release, older than another family' => ['anthropic', 'claude-sonnet-5'];
        yield 'a model the catalog lists without a family' => ['anthropic', 'claude-familyless'];
        yield 'a model the catalog does not list' => ['anthropic', 'claude-unknown'];
        yield 'a platform the catalog does not list' => ['ollama', 'claude-opus-5'];
        yield 'a newer release whose catalog key carries control characters or console tags' => ['anthropic', 'claude-haiku-4'];
    }

    public function test_it_suggests_no_newer_claude_model_the_anthropic_bridge_does_not_run(): void
    {
        self::assertNull($this->finder('models-ahead-of-the-bridge.json', new BridgeModels())->newerModel('anthropic', 'claude-opus-5-5'));
    }

    private function finder(string $catalog = 'newer-models.json', ?RunnableModelsInterface $runnableModels = null): ModelsDevNewerModelFinder
    {
        return new ModelsDevNewerModelFinder(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/'.$catalog), $runnableModels);
    }
}
