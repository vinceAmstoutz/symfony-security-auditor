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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Infrastructure\Config;

use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\CliAgentPlatformRegistrar;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\MissingCliAgentBridgeException;

final class CliAgentPlatformRegistrarTest extends TestCase
{
    /**
     * @throws MissingCliAgentBridgeException
     */
    public function test_a_cli_agent_whose_bridge_is_not_installed_is_refused_before_anything_is_registered(): void
    {
        $containerBuilder = new ContainerBuilder();

        try {
            CliAgentPlatformRegistrar::register($containerBuilder, ['claudecode' => ['cli_binary' => '/usr/bin/claude']], ['claudecode' => 'Missing\\ClaudeCode\\Factory']);
            self::fail('A CLI agent without its bridge was registered.');
        } catch (MissingCliAgentBridgeException $missingCliAgentBridgeException) {
            self::assertSame('The "claudecode" CLI agent requires "symfony/ai-claude-code-platform" package. Try running "composer require symfony/ai-claude-code-platform".', $missingCliAgentBridgeException->getMessage());
        }

        self::assertFalse($containerBuilder->has('ai.platform.claudecode.cli'));
    }
}
