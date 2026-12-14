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

use Symfony\AI\Platform\PlatformInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\BudgetTracker;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Telemetry\TokenUsageRecorder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\BundleConfiguration;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\RateLimiterInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\TokenEstimatorInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\PricingPlatformPass;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\UnselectedPlatformsPass;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Delay\SleeperInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\LlmClientRole;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\PlatformAccountingConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\PlatformBinding;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\PlatformRequestConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\PlatformResilienceConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\RateLimit\RetryAfterHeaderParser;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\RetryPolicy;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\SymfonyAiLLMClient;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\TransientFailureClassifier;

use function Symfony\Component\DependencyInjection\Loader\Configurator\inline_service;
use function Symfony\Component\DependencyInjection\Loader\Configurator\param;
use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

/**
 * The arguments of a `SymfonyAiLLMClient` definition, shared by the attacker,
 * reviewer and escalation clients so they cannot drift apart.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class LlmClientDefinitionFactory
{
    public function __construct(
        private string $platformServiceId,
    ) {}

    /**
     * @return list<mixed>
     */
    public function args(BundleConfiguration $bundleConfiguration, string $model, ?int $maxOutputTokens, LlmClientRole $llmClientRole): array
    {
        return [
            inline_service(PlatformBinding::class)->args([
                service($this->platformServiceId)->nullOnInvalid(),
                $model,
                service('logger'),
                $maxOutputTokens,
                param(UnselectedPlatformsPass::PARAMETER),
                $llmClientRole->modelSetting,
            ]),
            inline_service(PlatformRequestConfig::class)->args([
                SymfonyAiLLMClient::DEFAULT_TEMPERATURE,
                $bundleConfiguration->llm->providerJsonMode,
                service(TokenEstimatorInterface::class),
                param(PricingPlatformPass::PARAMETER),
                $this->streamsCalls(),
                $llmClientRole->capsEveryModel,
            ]),
            inline_service(PlatformResilienceConfig::class)->args([
                service(RetryPolicy::class),
                service(TransientFailureClassifier::class),
                service(RetryAfterHeaderParser::class),
                service(SleeperInterface::class),
                service(RateLimiterInterface::class),
            ]),
            inline_service(PlatformAccountingConfig::class)->args([
                service(TokenUsageRecorder::class),
                service(BudgetTracker::class),
            ]),
        ];
    }

    /**
     * Streams only the calls to the application's own platform: a coding
     * agent's CLI answers in one piece.
     */
    private function streamsCalls(): bool
    {
        return PlatformInterface::class === $this->platformServiceId;
    }
}
