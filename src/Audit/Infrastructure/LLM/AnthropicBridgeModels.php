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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM;

use Override;
use Symfony\AI\Platform\Bridge\Anthropic\ModelCatalog;
use Symfony\AI\Platform\ModelCatalog\ModelCatalogInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\RunnableModelsInterface;

/**
 * The models the Anthropic bridge runs. The price catalog lists a new Claude
 * model before the bridge does. An audit on one the bridge does not list
 * fails before its first call.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class AnthropicBridgeModels implements RunnableModelsInterface
{
    /**
     * What the bridge lists, for an `init` that has yet to install it.
     *
     * @var list<string>
     */
    public const array LISTED = [
        'claude-3-5-haiku-20241022',
        'claude-3-5-haiku-latest',
        'claude-3-5-sonnet-20240620',
        'claude-3-5-sonnet-20241022',
        'claude-3-7-sonnet-20250219',
        'claude-3-haiku-20240307',
        'claude-3-opus-20240229',
        'claude-3-sonnet-20240229',
        'claude-fable-5',
        'claude-fable-5-1',
        'claude-haiku-4-5',
        'claude-haiku-4-5-20251001',
        'claude-haiku-5-5',
        'claude-opus-4-0',
        'claude-opus-4-1',
        'claude-opus-4-1-20250805',
        'claude-opus-4-20250514',
        'claude-opus-4-5',
        'claude-opus-4-5-20251101',
        'claude-opus-4-6',
        'claude-opus-4-7',
        'claude-opus-4-8',
        'claude-opus-5',
        'claude-opus-5-5',
        'claude-sonnet-4-0',
        'claude-sonnet-4-20250514',
        'claude-sonnet-4-5',
        'claude-sonnet-4-5-20250929',
        'claude-sonnet-4-6',
        'claude-sonnet-5',
        'claude-sonnet-5-5',
    ];

    private const string ANTHROPIC = 'anthropic';

    /**
     * @param string $bridgeCatalog the class of the bridge that lists its models
     */
    public function __construct(
        private string $bridgeCatalog = ModelCatalog::class,
    ) {}

    #[Override]
    public function runs(string $platform, string $model): bool
    {
        return self::ANTHROPIC !== $platform || \in_array($model, $this->models(), true);
    }

    /**
     * @return list<string>
     */
    private function models(): array
    {
        return is_a($this->bridgeCatalog, ModelCatalogInterface::class, true)
            ? array_keys((new $this->bridgeCatalog())->getModels())
            : self::LISTED;
    }
}
