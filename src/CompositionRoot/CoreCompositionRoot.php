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
use Symfony\AI\Platform\PlatformInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\BundleConfiguration;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidAuditExecutionConfigurationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidRateLimitConfigurationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\StageInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\CliAgentPlatforms;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\ConfiguredOutputCaps;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\ContainerParameterRegistrar;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\MissingCliAgentBridgeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\NonLocalPlatformEndpointException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\TypedNodeEnvPlaceholderException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\NewerModelNoticeConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\OfflineOnlyPlatformGuard;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\PulledModelNoticePass;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\TypedNodeEnvPlaceholderFinder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\LlmClientRole;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\ModelSetting;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\TokenEstimator\ProviderTokenEstimatorInterface;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\Registrar\BudgetRegistrar;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\Registrar\CustomSkillRegistrar;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\Registrar\EscalationRegistrar;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\Registrar\ImplementationAliasRegistrar;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\Registrar\LlmClientRegistrar;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\Registrar\NewerModelNoticeRegistrar;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\Registrar\RateLimiterRegistrar;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\Registrar\ServiceRegistrarInterface;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\Registrar\SubscriptionAccountGuardRegistrar;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\Registrar\SubscriptionPricingRegistrar;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\Registrar\TrackedIgnoredFilesRegistrar;

/**
 * The single description of the audit object graph. The bundle extension, the
 * standalone binary and any other host call it; a host adds only its own
 * framework-integration services on top.
 *
 * @phpstan-import-type BundleConfigArray from BundleConfiguration
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class CoreCompositionRoot
{
    /**
     * @param array<array-key, mixed> $config the processed configuration
     *
     * @throws JsonException
     * @throws InvalidAuditExecutionConfigurationException
     * @throws InvalidRateLimitConfigurationException
     * @throws MissingCliAgentBridgeException
     * @throws NonLocalPlatformEndpointException
     * @throws TypedNodeEnvPlaceholderException
     */
    public function register(ContainerConfigurator $containerConfigurator, ContainerBuilder $containerBuilder, array $config): void
    {
        $this->assertNoEnvPlaceholderOnTypedSetting($config, $containerBuilder);

        $this->registerForAutoconfiguration($containerBuilder);
        $containerConfigurator->import(\sprintf('%s/../../config/services.php', __DIR__));

        $cliAgent = CliAgentPlatforms::agentIn($config);
        if (null !== $cliAgent) {
            $config = CliAgentPlatforms::withToolFreeAudit($config);
            CliAgentPlatforms::register($containerBuilder, [$cliAgent => $config['cli_agent']]);
        }

        $platformServiceId = null === $cliAgent ? PlatformInterface::class : CliAgentPlatforms::serviceIdOf($cliAgent);
        $containerBuilder->setParameter(PulledModelNoticePass::PLATFORM_SERVICE_PARAMETER, $platformServiceId);

        $newerModelsByKey = NewerModelNoticeConfig::modelsByKey($config);

        /** @var BundleConfigArray $config */
        $bundleConfiguration = BundleConfiguration::fromArray($config);
        $this->assertCliAgentAllowed($bundleConfiguration, $cliAgent);

        (new ContainerParameterRegistrar())->register($bundleConfiguration, $containerBuilder);

        $servicesConfigurator = $containerConfigurator->services();
        foreach ($this->registrars($config, $bundleConfiguration, $cliAgent, $platformServiceId, $newerModelsByKey) as $serviceRegistrar) {
            $serviceRegistrar->register($servicesConfigurator, $bundleConfiguration);
        }
    }

    /**
     * @param BundleConfigArray      $config
     * @param ?array<string, string> $newerModelsByKey
     *
     * @return list<ServiceRegistrarInterface>
     */
    private function registrars(array $config, BundleConfiguration $bundleConfiguration, ?string $cliAgent, string $platformServiceId, ?array $newerModelsByKey): array
    {
        $reviewerModelSetting = ModelSetting::ReviewerModel->ifSet($config['reviewer_model']);
        $configuredOutputCaps = ConfiguredOutputCaps::in($config);
        $llmClientDefinitionFactory = new LlmClientDefinitionFactory($platformServiceId);

        return [
            new SubscriptionPricingRegistrar($cliAgent),
            new NewerModelNoticeRegistrar($newerModelsByKey),
            new SubscriptionAccountGuardRegistrar($cliAgent, CliAgentPlatforms::cliBinaryIn($config)),
            new BudgetRegistrar(),
            new RateLimiterRegistrar(),
            new LlmClientRegistrar($llmClientDefinitionFactory, new LlmClientRole(ModelSetting::AttackerModel->ifSet($config['attacker_model']), $configuredOutputCaps->attacker), new LlmClientRole($reviewerModelSetting, $configuredOutputCaps->reviewer)),
            new ImplementationAliasRegistrar(),
            new TrackedIgnoredFilesRegistrar(),
            new CustomSkillRegistrar(),
            new EscalationRegistrar($llmClientDefinitionFactory, new LlmClientRole(ModelSetting::CheapModel->ifSet($bundleConfiguration->audit->escalationCheapModel, $reviewerModelSetting), $configuredOutputCaps->attacker)),
        ];
    }

    /**
     * @throws NonLocalPlatformEndpointException
     */
    private function assertCliAgentAllowed(BundleConfiguration $bundleConfiguration, ?string $cliAgent): void
    {
        if (null !== $cliAgent && $bundleConfiguration->privacy->offlineOnly) {
            (new OfflineOnlyPlatformGuard())->assertIsNoCliAgent($cliAgent);
        }
    }

    /**
     * @param array<array-key, mixed> $config
     *
     * @throws TypedNodeEnvPlaceholderException
     */
    private function assertNoEnvPlaceholderOnTypedSetting(array $config, ContainerBuilder $containerBuilder): void
    {
        $paths = (new TypedNodeEnvPlaceholderFinder())->pathsIn($config, $containerBuilder->getParameterBag());

        if ([] !== $paths) {
            throw TypedNodeEnvPlaceholderException::forPaths($paths);
        }
    }

    /**
     * Every autoconfigured service implementing an extension point joins its
     * tagged iterator, the application's own services included.
     */
    private function registerForAutoconfiguration(ContainerBuilder $containerBuilder): void
    {
        $containerBuilder->registerForAutoconfiguration(StageInterface::class)
            ->addTag('symfony_security_auditor.pipeline_stage');
        $containerBuilder->registerForAutoconfiguration(ProviderTokenEstimatorInterface::class)
            ->addTag('symfony_security_auditor.token_estimator');
    }
}
