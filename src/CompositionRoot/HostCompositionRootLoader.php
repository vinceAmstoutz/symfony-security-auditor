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

namespace VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot;

use JsonException;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidAuditExecutionConfigurationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidRateLimitConfigurationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\MissingCliAgentBridgeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\NonLocalPlatformEndpointException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\TypedNodeEnvPlaceholderException;

/**
 * Runs {@see CoreCompositionRoot} against a plain `ContainerBuilder`, so a host
 * that is not a bundle wires the audit graph from the source the bundle uses.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class HostCompositionRootLoader
{
    public function __construct(
        private AuditConfigurationProcessor $auditConfigurationProcessor = new AuditConfigurationProcessor(),
        private CoreCompositionRoot $coreCompositionRoot = new CoreCompositionRoot(),
    ) {}

    /**
     * @param array<array-key, mixed> $auditConfig the raw configuration
     *
     * @throws JsonException
     * @throws InvalidAuditExecutionConfigurationException
     * @throws InvalidRateLimitConfigurationException
     * @throws MissingCliAgentBridgeException
     * @throws NonLocalPlatformEndpointException
     * @throws TypedNodeEnvPlaceholderException
     */
    public function load(array $auditConfig, ContainerBuilder $containerBuilder, string $environment): void
    {
        $compositionRootLoader = new CompositionRootLoader($containerBuilder, new FileLocator(), $environment);

        $this->coreCompositionRoot->register(
            $compositionRootLoader->containerConfigurator(__FILE__),
            $containerBuilder,
            $this->auditConfigurationProcessor->process($auditConfig),
        );
    }
}
