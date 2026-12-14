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

namespace VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\Registrar;

use Override;
use Symfony\Component\DependencyInjection\Loader\Configurator\ServicesConfigurator;
use Symfony\Component\Filesystem\Filesystem;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AttackerAgent;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AttackerAgentInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\EscalatingAttackerAgent;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\BundleConfiguration;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Cache\FilesystemAttackerCache;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Cache\NullAttackerCache;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\AttackerAgentDefinitionFactory;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\LlmClientRole;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\SymfonyAiLLMClient;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\ClientUsageBooking;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\LlmClientDefinitionFactory;

use function Symfony\Component\DependencyInjection\Loader\Configurator\param;
use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

/**
 * Swaps the attacker for one that runs a cheap model first and escalates
 * only the files it flags, when `audit.escalation` is on.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class EscalationRegistrar implements ServiceRegistrarInterface
{
    public function __construct(
        private LlmClientDefinitionFactory $llmClientDefinitionFactory,
        private LlmClientRole $cheapAttacker,
        private ClientUsageBooking $clientUsageBooking = new ClientUsageBooking(),
    ) {}

    #[Override]
    public function register(ServicesConfigurator $servicesConfigurator, BundleConfiguration $bundleConfiguration): void
    {
        if (!$bundleConfiguration->audit->escalationEnabled) {
            return;
        }

        $cheapModel = $bundleConfiguration->audit->escalationCheapModel ?? $bundleConfiguration->llm->reviewerModel();

        $servicesConfigurator->set('security_auditor.cheap_attacker_client', SymfonyAiLLMClient::class)
            ->private()
            ->args($this->llmClientDefinitionFactory->args(
                $bundleConfiguration,
                $cheapModel,
                $bundleConfiguration->llm->attackerMaxOutputTokens(),
                $this->cheapAttacker,
            ));
        $this->clientUsageBooking->bookUsageOf($servicesConfigurator, 'security_auditor.cheap_attacker_client');

        $this->registerCheapAttackerCache($servicesConfigurator, $bundleConfiguration);

        $servicesConfigurator->set('security_auditor.cheap_attacker', AttackerAgent::class)
            ->private()
            ->args((new AttackerAgentDefinitionFactory())->args(
                'security_auditor.cheap_attacker_client',
                'security_auditor.cheap_attacker_cache',
            ));

        $servicesConfigurator->set(EscalatingAttackerAgent::class)
            ->private()
            ->args([
                service('security_auditor.cheap_attacker'),
                service(AttackerAgent::class),
                service('logger'),
            ]);

        $servicesConfigurator->alias(AttackerAgentInterface::class, EscalatingAttackerAgent::class);
    }

    /**
     * The cheap attacker never shares cache entries with the primary one,
     * which would otherwise be served a cheap model's empty result as its own
     * analysis.
     */
    private function registerCheapAttackerCache(ServicesConfigurator $servicesConfigurator, BundleConfiguration $bundleConfiguration): void
    {
        if (!$bundleConfiguration->cache->enabled) {
            $servicesConfigurator->alias('security_auditor.cheap_attacker_cache', NullAttackerCache::class);

            return;
        }

        $servicesConfigurator->set('security_auditor.cheap_attacker_cache', FilesystemAttackerCache::class)
            ->private()
            ->args([
                param('symfony_security_auditor.cache.dir'),
                service(Filesystem::class),
                service('logger'),
                param('symfony_security_auditor.cache.cheap_attacker_key_salt'),
            ]);
    }
}
