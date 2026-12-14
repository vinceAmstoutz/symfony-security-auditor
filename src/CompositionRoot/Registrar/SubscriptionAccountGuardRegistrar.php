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
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\BundleConfiguration;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\ProcessCliAgentAccountProbe;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\SubscriptionCliInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\SubscriptionClis;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\BilledSubscriptionHolder;
use VinceAmstoutz\SymfonySecurityAuditor\Command\SubscriptionAccountGuard;
use VinceAmstoutz\SymfonySecurityAuditor\Command\UnpricedModelBudgetGuardInterface;

use function Symfony\Component\DependencyInjection\Loader\Configurator\inline_service;
use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

/**
 * Refuses a run whose coding agent CLI is not logged in to a subscription.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class SubscriptionAccountGuardRegistrar implements ServiceRegistrarInterface
{
    public function __construct(
        private ?string $cliAgent,
        private ?string $cliBinary,
    ) {}

    #[Override]
    public function register(ServicesConfigurator $servicesConfigurator, BundleConfiguration $bundleConfiguration): void
    {
        $subscriptionCli = null === $this->cliAgent ? null : SubscriptionClis::bundled()->of($this->cliAgent);
        if (!$subscriptionCli instanceof SubscriptionCliInterface) {
            return;
        }

        $servicesConfigurator->set(SubscriptionAccountGuard::class)
            ->decorate(UnpricedModelBudgetGuardInterface::class)
            ->args([service('.inner'), inline_service($subscriptionCli::class), $this->cliBinary, inline_service(ProcessCliAgentAccountProbe::class), service(BilledSubscriptionHolder::class)]);
    }
}
