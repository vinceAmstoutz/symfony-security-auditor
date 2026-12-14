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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\CompositionRoot;

use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ParameterBag\EnvPlaceholderParameterBag;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidAuditExecutionConfigurationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidRateLimitConfigurationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\MissingCliAgentBridgeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\NonLocalPlatformEndpointException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\TypedNodeEnvPlaceholderException;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditCommand;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\HostCompositionRootLoader;

final class HostCompositionRootLoaderTest extends TestCase
{
    /**
     * @throws InvalidAuditExecutionConfigurationException
     * @throws InvalidRateLimitConfigurationException
     * @throws MissingCliAgentBridgeException
     * @throws NonLocalPlatformEndpointException
     * @throws TypedNodeEnvPlaceholderException
     */
    public function test_a_host_wires_the_audit_graph_without_instantiating_the_bundle(): void
    {
        $containerBuilder = $this->load([]);

        self::assertTrue($containerBuilder->hasDefinition(AuditCommand::class));
    }

    /**
     * @param array<array-key, mixed> $auditConfig
     *
     * @throws InvalidAuditExecutionConfigurationException
     * @throws InvalidRateLimitConfigurationException
     * @throws MissingCliAgentBridgeException
     * @throws NonLocalPlatformEndpointException
     * @throws TypedNodeEnvPlaceholderException
     */
    private function load(array $auditConfig): ContainerBuilder
    {
        $cacheDir = \sprintf('%s/ssa-host-%s', sys_get_temp_dir(), bin2hex(random_bytes(6)));

        $containerBuilder = new ContainerBuilder(new EnvPlaceholderParameterBag([
            'kernel.cache_dir' => $cacheDir,
            'kernel.build_dir' => $cacheDir,
            'kernel.project_dir' => $cacheDir,
            'kernel.environment' => 'prod',
            'kernel.debug' => false,
        ]));
        $containerBuilder->register('logger', NullLogger::class);

        (new HostCompositionRootLoader())->load($auditConfig, $containerBuilder, 'prod');

        return $containerBuilder;
    }
}
