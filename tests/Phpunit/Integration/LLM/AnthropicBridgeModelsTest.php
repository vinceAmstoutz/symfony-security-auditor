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
use Symfony\AI\Platform\Bridge\Anthropic\ModelCatalog;
use Symfony\AI\Platform\Bridge\Gemini\ModelCatalog as GeminiModelCatalog;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\AnthropicBridgeModels;

final class AnthropicBridgeModelsTest extends TestCase
{
    #[DataProvider('bridgeStates')]
    public function test_it_runs_the_claude_models_the_bridge_lists(string $bridgeCatalog): void
    {
        $anthropicBridgeModels = new AnthropicBridgeModels($bridgeCatalog);

        self::assertTrue($anthropicBridgeModels->runs('anthropic', 'claude-opus-5-5'));
        self::assertFalse($anthropicBridgeModels->runs('anthropic', 'claude-opus-5-7'));
        self::assertTrue($anthropicBridgeModels->runs('edenai', 'claude-opus-5-7'));
    }

    /** @return iterable<string, array{string}> */
    public static function bridgeStates(): iterable
    {
        yield 'installed' => [ModelCatalog::class];
        yield 'not installed yet' => ['Symfony\AI\Platform\Bridge\Missing\ModelCatalog'];
    }

    public function test_the_shipped_list_is_the_one_of_the_bridge(): void
    {
        self::assertEqualsCanonicalizing(
            AnthropicBridgeModels::LISTED,
            array_keys((new ModelCatalog())->getModels()),
            'The Anthropic bridge lists other models now: copy its list into AnthropicBridgeModels::LISTED.',
        );
    }

    public function test_an_installed_bridge_decides_over_the_shipped_list(): void
    {
        self::assertFalse((new AnthropicBridgeModels(GeminiModelCatalog::class))->runs('anthropic', 'claude-opus-5-5'));
    }
}
