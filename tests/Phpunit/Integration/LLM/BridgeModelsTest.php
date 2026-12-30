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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\LLM;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\AI\Platform\Bridge\Anthropic\ModelCatalog as AnthropicModelCatalog;
use Symfony\AI\Platform\Bridge\Gemini\ModelCatalog as GeminiModelCatalog;
use Symfony\AI\Platform\Bridge\OpenAi\ModelCatalog as OpenAiModelCatalog;
use Symfony\AI\Platform\ModelCatalog\ModelCatalogInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\BridgeModels;

final class BridgeModelsTest extends TestCase
{
    #[DataProvider('modelsOfEachBridge')]
    public function test_it_runs_the_models_an_installed_bridge_lists(string $platform, string $listed, string $unlisted): void
    {
        self::assertSame([true, false], $this->runs(new BridgeModels(), $platform, $listed, $unlisted));
    }

    #[DataProvider('modelsOfEachBridge')]
    public function test_it_runs_the_models_of_the_shipped_list_when_the_bridge_is_not_installed_yet(string $platform, string $listed, string $unlisted): void
    {
        self::assertSame([true, false], $this->runs(new BridgeModels([$platform => 'Symfony\AI\Platform\Bridge\Missing\ModelCatalog']), $platform, $listed, $unlisted));
    }

    /** @return iterable<string, array{string, string, string}> */
    public static function modelsOfEachBridge(): iterable
    {
        yield 'anthropic' => ['anthropic', 'claude-opus-5-5', 'claude-opus-5-7'];
        yield 'gemini' => ['gemini', 'gemini-4-argon', 'gemini-4-unlisted'];
        yield 'openai' => ['openai', 'gpt-6.1-sol', 'gpt-6.1-sol-unlisted'];
    }

    public function test_it_runs_any_model_on_a_platform_whose_bridge_it_does_not_know(): void
    {
        self::assertTrue((new BridgeModels())->runs('edenai', 'claude-opus-5-7'));
    }

    /**
     * @param list<string>                        $shippedList
     * @param class-string<ModelCatalogInterface> $bridgeCatalog
     */
    #[DataProvider('shippedLists')]
    public function test_the_shipped_list_is_the_one_of_the_bridge(array $shippedList, string $bridgeCatalog): void
    {
        self::assertEqualsCanonicalizing(
            $shippedList,
            array_keys((new $bridgeCatalog())->getModels()),
            \sprintf('%s lists other models now: copy its list into BridgeModels::LISTED.', $bridgeCatalog),
        );
    }

    /** @return iterable<string, array{list<string>, class-string<ModelCatalogInterface>}> */
    public static function shippedLists(): iterable
    {
        yield 'anthropic' => [BridgeModels::LISTED['anthropic'], AnthropicModelCatalog::class];
        yield 'gemini' => [BridgeModels::LISTED['gemini'], GeminiModelCatalog::class];
        yield 'openai' => [BridgeModels::LISTED['openai'], OpenAiModelCatalog::class];
    }

    public function test_an_installed_bridge_decides_over_the_shipped_list(): void
    {
        self::assertFalse((new BridgeModels(['anthropic' => GeminiModelCatalog::class]))->runs('anthropic', 'claude-opus-5-5'));
    }

    /** @return array{bool, bool} */
    private function runs(BridgeModels $bridgeModels, string $platform, string $listed, string $unlisted): array
    {
        return [$bridgeModels->runs($platform, $listed), $bridgeModels->runs($platform, $unlisted)];
    }
}
