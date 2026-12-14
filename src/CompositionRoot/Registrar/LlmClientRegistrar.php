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
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\CostCalculator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\BundleConfiguration;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditBudget;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\LLMClientInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\PricingProviderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\LlmClientRole;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\RateLimit\RetryAfterHeaderParser;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\SymfonyAiLLMClient;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\UnpricedCostCapWarning;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\ClientUsageBooking;
use VinceAmstoutz\SymfonySecurityAuditor\CompositionRoot\LlmClientDefinitionFactory;

use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

/**
 * Registers the attacker and reviewer clients and books the usage of each.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class LlmClientRegistrar implements ServiceRegistrarInterface
{
    public function __construct(
        private LlmClientDefinitionFactory $llmClientDefinitionFactory,
        private LlmClientRole $attacker,
        private LlmClientRole $reviewer,
        private ClientUsageBooking $clientUsageBooking = new ClientUsageBooking(),
    ) {}

    #[Override]
    public function register(ServicesConfigurator $servicesConfigurator, BundleConfiguration $bundleConfiguration): void
    {
        $servicesConfigurator->set(RetryAfterHeaderParser::class)->private();

        $servicesConfigurator->set('security_auditor.attacker_client', SymfonyAiLLMClient::class)
            ->private()
            ->args($this->llmClientDefinitionFactory->args(
                $bundleConfiguration,
                $bundleConfiguration->llm->attackerModel(),
                $bundleConfiguration->llm->attackerMaxOutputTokens(),
                $this->attacker,
            ));

        $servicesConfigurator->set('security_auditor.reviewer_client', SymfonyAiLLMClient::class)
            ->private()
            ->args($this->llmClientDefinitionFactory->args(
                $bundleConfiguration,
                $bundleConfiguration->llm->reviewerModel(),
                $bundleConfiguration->llm->reviewerMaxOutputTokens(),
                $this->reviewer,
            ));

        $servicesConfigurator->alias(LLMClientInterface::class, 'security_auditor.attacker_client');

        $this->bookUsageOfReplacedClients($servicesConfigurator);
    }

    /**
     * Books the usage of a client the application wires in place of either one
     * exactly once: this decorator wraps it before any of the application's.
     */
    private function bookUsageOfReplacedClients(ServicesConfigurator $servicesConfigurator): void
    {
        $servicesConfigurator->set(UnpricedCostCapWarning::class)
            ->private()
            ->args([
                service(AuditBudget::class),
                service(CostCalculator::class),
                service(PricingProviderInterface::class),
                service('logger'),
            ]);

        $this->clientUsageBooking->bookUsageOf($servicesConfigurator, 'security_auditor.attacker_client');
        $this->clientUsageBooking->bookUsageOf($servicesConfigurator, 'security_auditor.reviewer_client');
    }
}
