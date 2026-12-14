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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration;

use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\Notice\ConcurrentAttackerHasNoEffectNotice;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\Notice\ConcurrentReviewsHaveNoEffectNotice;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\Notice\ConfigurationNoticeInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\Notice\EscalationSavesNothingNotice;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Configuration\Notice\LeanModeHasNoEffectNotice;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\ProjectFileType;

/**
 * The notices `audit:run` prints for configuration combinations that silently
 * disable a cost saver.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class ConfigurationNotices
{
    private const string UNKNOWN_RISK_PATTERN_BUCKET = 'scan.custom_risk_patterns.%s names no file type, so its patterns never run. Key them by one of: %s. A bucket that names no file type is deprecated and will be refused in 2.0.';

    /**
     * @param array<array-key, mixed> $customRiskPatterns
     *
     * @return list<string>
     */
    public static function of(AuditExecutionConfiguration $auditExecutionConfiguration, LLMConfiguration $lLMConfiguration, array $customRiskPatterns = []): array
    {
        $notices = [];
        foreach (self::defaultNotices() as $configurationNotice) {
            foreach ($configurationNotice->noticesFor($auditExecutionConfiguration, $lLMConfiguration) as $message) {
                $notices[] = $message;
            }
        }

        return [...$notices, ...self::ofRiskPatternBuckets($customRiskPatterns)];
    }

    /**
     * Returns a notice per bucket that names no file type exactly
     * (`controlers`, `Controller`): such a bucket never runs.
     *
     * @param array<array-key, mixed> $customRiskPatterns
     *
     * @return array<int, string>
     */
    public static function ofRiskPatternBuckets(array $customRiskPatterns): array
    {
        $fileTypes = array_map(static fn (ProjectFileType $projectFileType): string => $projectFileType->value, ProjectFileType::cases());

        return array_map(
            static fn (int|string $bucket): string => \sprintf(self::UNKNOWN_RISK_PATTERN_BUCKET, $bucket, implode(', ', $fileTypes)),
            array_diff(array_keys($customRiskPatterns), $fileTypes),
        );
    }

    /**
     * @return list<ConfigurationNoticeInterface>
     */
    private static function defaultNotices(): array
    {
        return [
            new EscalationSavesNothingNotice(),
            new ConcurrentReviewsHaveNoEffectNotice(),
            new ConcurrentAttackerHasNoEffectNotice(),
            new LeanModeHasNoEffectNotice(),
        ];
    }
}
