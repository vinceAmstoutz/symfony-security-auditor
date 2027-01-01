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
use Symfony\AI\Platform\Bridge\Anthropic\ModelCatalog as AnthropicModelCatalog;
use Symfony\AI\Platform\Bridge\Gemini\ModelCatalog as GeminiModelCatalog;
use Symfony\AI\Platform\Bridge\OpenAi\ModelCatalog as OpenAiModelCatalog;
use Symfony\AI\Platform\ModelCatalog\ModelCatalogInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\RunnableModelsInterface;

/**
 * The models the Anthropic, Gemini and OpenAI bridges run. The price catalog
 * lists a new model before its bridge does. An audit on one the bridge does
 * not list fails before its first call.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class BridgeModels implements RunnableModelsInterface
{
    /**
     * What each bridge lists, for an `init` that has yet to install it.
     *
     * @var array<string, list<string>>
     */
    public const array LISTED = [
        'anthropic' => [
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
        ],
        'gemini' => [
            'deep-research-max-preview-04-2026',
            'deep-research-preview-04-2026',
            'gemini-2.0-flash',
            'gemini-2.0-flash-lite',
            'gemini-2.5-computer-use-preview-10-2025',
            'gemini-2.5-flash',
            'gemini-2.5-flash-image',
            'gemini-2.5-flash-lite',
            'gemini-2.5-flash-lite-preview-09-2025',
            'gemini-2.5-flash-native-audio-preview-12-2025',
            'gemini-2.5-flash-preview-tts',
            'gemini-2.5-pro',
            'gemini-2.5-pro-preview-tts',
            'gemini-3-flash-preview',
            'gemini-3-pro-image',
            'gemini-3-pro-image-preview',
            'gemini-3-pro-preview',
            'gemini-3.1-flash-image',
            'gemini-3.1-flash-image-preview',
            'gemini-3.1-flash-lite',
            'gemini-3.1-flash-lite-image',
            'gemini-3.1-flash-lite-preview',
            'gemini-3.1-flash-live-preview',
            'gemini-3.1-flash-tts-preview',
            'gemini-3.1-pro-preview',
            'gemini-3.1-pro-preview-customtools',
            'gemini-3.5-flash',
            'gemini-3.5-flash-lite',
            'gemini-3.5-live-translate-preview',
            'gemini-3.6-flash',
            'gemini-3.7-flash',
            'gemini-3.8-flash',
            'gemini-4-argon',
            'gemini-embedding-001',
            'gemini-embedding-2',
            'gemini-flash-latest',
            'gemini-flash-lite-latest',
            'gemini-omni-flash-preview',
            'gemini-robotics-er-1.6-preview',
            'gemma-4-26b-a4b-it',
            'gemma-4-31b-it',
            'gemma-4-E2B-it',
            'gemma-4-E4B-it',
            'lyria-3-clip-preview',
            'lyria-3-pro-preview',
            'veo-3.1-fast-generate-preview',
            'veo-3.1-generate-preview',
            'veo-3.1-lite-generate-preview',
        ],
        'openai' => [
            'chatgpt-image-latest',
            'gpt-3.5-turbo',
            'gpt-3.5-turbo-instruct',
            'gpt-4',
            'gpt-4-turbo',
            'gpt-4.1',
            'gpt-4.1-mini',
            'gpt-4.1-nano',
            'gpt-4.5-preview',
            'gpt-4o',
            'gpt-4o-2024-05-13',
            'gpt-4o-2024-08-06',
            'gpt-4o-2024-11-20',
            'gpt-4o-audio-preview',
            'gpt-4o-mini',
            'gpt-4o-mini-realtime-preview',
            'gpt-4o-mini-tts',
            'gpt-4o-realtime-preview',
            'gpt-5',
            'gpt-5-chat-latest',
            'gpt-5-codex',
            'gpt-5-mini',
            'gpt-5-nano',
            'gpt-5-pro',
            'gpt-5.1',
            'gpt-5.1-chat-latest',
            'gpt-5.1-codex',
            'gpt-5.1-codex-max',
            'gpt-5.1-codex-mini',
            'gpt-5.2',
            'gpt-5.2-chat-latest',
            'gpt-5.2-codex',
            'gpt-5.2-pro',
            'gpt-5.3-chat-latest',
            'gpt-5.3-codex',
            'gpt-5.3-codex-spark',
            'gpt-5.4',
            'gpt-5.4-mini',
            'gpt-5.4-nano',
            'gpt-5.4-pro',
            'gpt-5.5',
            'gpt-5.5-pro',
            'gpt-5.6',
            'gpt-5.6-luna',
            'gpt-5.6-sol',
            'gpt-5.6-terra',
            'gpt-6-astra',
            'gpt-6-luna',
            'gpt-6-sol',
            'gpt-6.1-sol',
            'gpt-daybreak-blue-latest',
            'gpt-daybreak-red-latest',
            'gpt-image-1',
            'gpt-image-1-mini',
            'gpt-image-1.5',
            'gpt-image-2',
            'gpt-realtime',
            'gpt-realtime-2.1',
            'gpt-realtime-mini',
            'o1',
            'o1-mini',
            'o1-preview',
            'o1-pro',
            'o3',
            'o3-deep-research',
            'o3-mini',
            'o3-mini-high',
            'o3-pro',
            'o4-mini',
            'o4-mini-deep-research',
            'text-embedding-3-large',
            'text-embedding-3-small',
            'text-embedding-ada-002',
            'tts-1',
            'tts-1-hd',
            'whisper-1',
        ],
    ];

    /**
     * The class of each bridge that lists its models.
     *
     * @var array<string, string>
     */
    private const array CATALOGS = [
        'anthropic' => AnthropicModelCatalog::class,
        'gemini' => GeminiModelCatalog::class,
        'openai' => OpenAiModelCatalog::class,
    ];

    /**
     * @param array<string, string> $bridgeCatalogs the class that lists the models of a bridge, by platform
     */
    public function __construct(
        private array $bridgeCatalogs = self::CATALOGS,
    ) {}

    #[Override]
    public function runs(string $platform, string $model): bool
    {
        $shippedList = self::LISTED[$platform] ?? null;

        return null === $shippedList || \in_array($model, $this->installedList($platform) ?? $shippedList, true);
    }

    /**
     * @return list<string>|null null while the bridge is not installed
     */
    private function installedList(string $platform): ?array
    {
        $bridgeCatalog = $this->bridgeCatalogs[$platform] ?? '';

        return is_a($bridgeCatalog, ModelCatalogInterface::class, true) ? array_keys((new $bridgeCatalog())->getModels()) : null;
    }
}
