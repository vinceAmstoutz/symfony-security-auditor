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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config;

use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Bridge\ProviderKey;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\CliAgentPlatformFactory;

/**
 * The platforms that run a coding agent's CLI on the user's subscription
 * instead of calling an API.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class CliAgentPlatforms
{
    /**
     * The effort levels both CLIs take, Claude Code as `--effort`, Codex as
     * its `model_reasoning_effort`.
     */
    public const array EFFORT_LEVELS = ['low', 'medium', 'high', 'xhigh', 'max'];

    private const array TOOL_FREE_AUDIT = [
        'tools_enabled' => false,
        'structured_collection' => false,
        'reviewer_tools_enabled' => false,
        'reviewer_structured_collection' => false,
    ];

    /**
     * @return list<string>
     */
    public static function names(): array
    {
        return array_keys(CliAgentPlatformFactory::BRIDGE_FACTORIES);
    }

    public static function declares(ProviderKey $providerKey): bool
    {
        return null === $providerKey->instance && \in_array($providerKey->platform, self::names(), true);
    }

    /**
     * @param array<array-key, mixed> $platform
     *
     * @return array<array-key, mixed>
     */
    public static function withoutCliAgents(array $platform): array
    {
        return array_diff_key($platform, CliAgentPlatformFactory::BRIDGE_FACTORIES);
    }

    /**
     * On a CLI agent provider, reads the attacker's and the reviewer's answers
     * as JSON: the CLI takes no tool.
     *
     * @param array<array-key, mixed> $auditConfig
     *
     * @return array<array-key, mixed>
     */
    public static function auditConfigFor(array $auditConfig, StandalonePlatformConfig $standalonePlatformConfig): array
    {
        return null === self::activeAgentOf($standalonePlatformConfig) ? $auditConfig : self::withToolFreeAudit($auditConfig);
    }

    /**
     * The CLI the standalone `provider:` selects, if it selects one.
     */
    public static function activeAgentOf(StandalonePlatformConfig $standalonePlatformConfig): ?string
    {
        $provider = $standalonePlatformConfig->activeProvider;

        return \in_array($provider, self::names(), true) ? $provider : null;
    }

    /**
     * @param array<array-key, mixed> $config
     *
     * @return array<array-key, mixed>
     */
    public static function withToolFreeAudit(array $config): array
    {
        $audit = $config['audit'] ?? [];

        return [...$config, 'audit' => [...(\is_array($audit) ? $audit : []), ...self::TOOL_FREE_AUDIT]];
    }

    /**
     * Returns the CLI an application's `cli_agent.platform` names, if any.
     *
     * @param array<array-key, mixed> $config the processed bundle configuration
     */
    public static function agentIn(array $config): ?string
    {
        $platform = \is_array($config['cli_agent'] ?? null) ? ($config['cli_agent']['platform'] ?? null) : null;

        return \is_string($platform) ? $platform : null;
    }

    /**
     * Returns the CLI an application's `cli_agent.cli_binary` names, if any.
     *
     * @param array<array-key, mixed> $config the processed bundle configuration
     */
    public static function cliBinaryIn(array $config): ?string
    {
        $cliBinary = \is_array($config['cli_agent'] ?? null) ? ($config['cli_agent']['cli_binary'] ?? null) : null;

        return \is_string($cliBinary) ? $cliBinary : null;
    }
}
