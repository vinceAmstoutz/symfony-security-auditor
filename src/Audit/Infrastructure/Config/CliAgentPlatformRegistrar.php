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

use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Bridge\ComposerBridgeInstaller;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\MissingCliAgentBridgeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\CliAgentPlatform;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\CliAgentPlatformFactory;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\CliAgentWorkingDirectory;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\SubscriptionClis;

/**
 * Registers the platforms of CliAgentPlatforms in the container, since
 * `symfony/ai-bundle` declares none of them.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class CliAgentPlatformRegistrar
{
    /**
     * Turns each CLI's built-in tools off, makes it ignore the machine's own
     * configuration and keeps it from saving the session.
     */
    private const array ISOLATING_OPTIONS = [
        'claudecode' => ['tools' => [], 'strict_mcp_config' => true, 'no_session_persistence' => true],
        'codex' => [
            'sandbox' => 'read-only',
            'skip_git_repo_check' => true,
            'ephemeral' => true,
            'ignore_user_config' => true,
            'ignore_rules' => true,
            'config' => ['features.shell_tool=false', 'web_search="disabled"'],
        ],
    ];

    /**
     * The CLIs that join the system and user prompts into one command-line
     * argument.
     */
    private const array SHARED_PROMPT_ARGUMENT = ['codex'];

    private const string PLATFORM_SERVICE_PREFIX = 'ai.platform.';

    private const string REASONING_CONFIG_PLATFORM = 'codex';

    private const string PLATFORM_TAG = 'ai.platform';

    public static function serviceIdOf(string $platform): string
    {
        return \sprintf('%s%s', self::PLATFORM_SERVICE_PREFIX, $platform);
    }

    /**
     * @param array<array-key, mixed>                                          $platform
     * @param array<key-of<CliAgentPlatformFactory::BRIDGE_FACTORIES>, string> $factories
     *
     * @throws MissingCliAgentBridgeException when the bridge of a configured CLI agent is not installed
     */
    public static function register(ContainerBuilder $containerBuilder, array $platform, array $factories = CliAgentPlatformFactory::BRIDGE_FACTORIES): void
    {
        $cliAgents = array_intersect_key($factories, $platform);

        foreach ($cliAgents as $name => $factory) {
            if (!class_exists($factory)) {
                throw MissingCliAgentBridgeException::forCliAgent($name, ComposerBridgeInstaller::packageFor($name));
            }
        }

        foreach ($cliAgents as $name => $factory) {
            $settings = $platform[$name];
            $serviceId = self::serviceIdOf($name);
            $cliServiceId = \sprintf('%s.cli', $serviceId);
            $workingDirectoryServiceId = \sprintf('%s.working_directory', $serviceId);

            $containerBuilder->register($workingDirectoryServiceId, CliAgentWorkingDirectory::class);
            $containerBuilder->register($cliServiceId, CliAgentPlatformFactory::CREATED_CLASS)
                ->setFactory([CliAgentPlatformFactory::class, 'create'])
                ->setArguments([$factory, \is_array($settings) ? ($settings['cli_binary'] ?? null) : null, new Reference($workingDirectoryServiceId), SubscriptionClis::bundled()->of($name)?->billingVariables() ?? []]);
            $containerBuilder->register($serviceId, CliAgentPlatform::class)
                ->setArguments([new Reference($cliServiceId), new Reference($workingDirectoryServiceId), self::optionsOf($name, $settings), \in_array($name, self::SHARED_PROMPT_ARGUMENT, true)])
                ->addTag(self::PLATFORM_TAG);
        }
    }

    /**
     * The isolating options, plus the effort in the spelling each CLI reads.
     *
     * @param key-of<self::ISOLATING_OPTIONS> $name
     *
     * @return array<string, mixed>
     */
    private static function optionsOf(string $name, mixed $settings): array
    {
        $options = [...self::ISOLATING_OPTIONS[$name], ...SubscriptionClis::bundled()->of($name)?->subscriptionOnlyOptions() ?? []];
        $effort = \is_array($settings) ? ($settings['effort'] ?? null) : null;

        if (!\is_string($effort)) {
            return $options;
        }

        return self::REASONING_CONFIG_PLATFORM === $name
            ? [...$options, 'config' => [...self::ISOLATING_OPTIONS[self::REASONING_CONFIG_PLATFORM]['config'], \sprintf('model_reasoning_effort="%s"', $effort)]]
            : [...$options, 'effort' => $effort];
    }
}
