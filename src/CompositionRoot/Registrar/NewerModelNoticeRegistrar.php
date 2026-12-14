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
use Symfony\Component\Clock\Clock;
use Symfony\Component\DependencyInjection\Loader\Configurator\ServicesConfigurator;
use Symfony\Component\Filesystem\Filesystem;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\BundleConfiguration;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\PricingPlatformPass;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\FilesystemNewerModelAnnouncementStore;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevNewerModelFinder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevPricingProvider;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ThrottledNewerModelNotice;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditCommand;

use function Symfony\Component\DependencyInjection\Loader\Configurator\inline_service;
use function Symfony\Component\DependencyInjection\Loader\Configurator\param;
use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

/**
 * Tells the audit command about a newer model of a configured one.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class NewerModelNoticeRegistrar implements ServiceRegistrarInterface
{
    /**
     * @param ?array<string, string> $newerModelsByKey
     */
    public function __construct(
        private ?array $newerModelsByKey,
    ) {}

    #[Override]
    public function register(ServicesConfigurator $servicesConfigurator, BundleConfiguration $bundleConfiguration): void
    {
        if (null === $this->newerModelsByKey) {
            return;
        }

        $servicesConfigurator->get(AuditCommand::class)->arg('$newerModelNotice', inline_service(ThrottledNewerModelNotice::class)->args([
            inline_service(ModelsDevNewerModelFinder::class)->args([service(ModelsDevPricingProvider::class)]),
            inline_service(FilesystemNewerModelAnnouncementStore::class)->args([param('symfony_security_auditor.cache.dir'), service(Filesystem::class), service('logger')]),
            service(Clock::class),
            param(PricingPlatformPass::PARAMETER),
            $this->newerModelsByKey,
        ]));
    }
}
