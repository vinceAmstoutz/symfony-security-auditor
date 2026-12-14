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

use Symfony\Component\DependencyInjection\Loader\Configurator\ServicesConfigurator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\BudgetTracker;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Telemetry\TokenUsageRecorder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\LLMClientInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\UnpricedCostCapWarning;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\UsageBookingClientFactory;

use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

/**
 * Books the usage of an LLM client exactly once: the decorator wraps it
 * before any the application adds.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class ClientUsageBooking
{
    public function bookUsageOf(ServicesConfigurator $servicesConfigurator, string $clientId): void
    {
        $servicesConfigurator->set(\sprintf('%s.usage_booking', $clientId), LLMClientInterface::class)
            ->private()
            ->decorate($clientId, null, \PHP_INT_MAX)
            ->factory([UsageBookingClientFactory::class, 'around'])
            ->args([
                service('.inner'),
                service(TokenUsageRecorder::class),
                service(BudgetTracker::class),
                service(UnpricedCostCapWarning::class),
            ]);
    }
}
