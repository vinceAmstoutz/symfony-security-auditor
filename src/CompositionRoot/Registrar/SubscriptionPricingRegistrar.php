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
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\NullPricingProvider;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\PricingProviderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\SubscriptionClis;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\ConsoleReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\HtmlReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\MarkdownReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditPresenter;
use VinceAmstoutz\SymfonySecurityAuditor\Command\UnpricedModelBudgetGuard;

/**
 * Prices a coding agent's subscription run at nothing and tells the
 * presenter and the reports which subscription billed it.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class SubscriptionPricingRegistrar implements ServiceRegistrarInterface
{
    public function __construct(
        private ?string $cliAgent,
    ) {}

    #[Override]
    public function register(ServicesConfigurator $servicesConfigurator, BundleConfiguration $bundleConfiguration): void
    {
        if (null === $this->cliAgent) {
            return;
        }

        $servicesConfigurator->set(NullPricingProvider::class);
        $servicesConfigurator->alias(PricingProviderInterface::class, NullPricingProvider::class);
        $servicesConfigurator->get(UnpricedModelBudgetGuard::class)->arg('$cliAgent', $this->cliAgent);
        $servicesConfigurator->get(AuditPresenter::class)->arg('$cliAgent', $this->cliAgent);
        foreach ([ConsoleReportRenderer::class, MarkdownReportRenderer::class, HtmlReportRenderer::class] as $renderer) {
            $servicesConfigurator->get($renderer)->arg('$subscription', SubscriptionClis::bundled()->of($this->cliAgent)?->subscription());
        }
    }
}
