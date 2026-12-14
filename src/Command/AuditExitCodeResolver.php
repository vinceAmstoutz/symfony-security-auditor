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

namespace VinceAmstoutz\SymfonySecurityAuditor\Command;

use Override;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditReport;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\RiskLevel;

/**
 * Exits `AuditFailed` for a run with no verdict (its scan found no file, or it
 * analyzed none of its files and found nothing) whatever the thresholds, so a
 * tripped gate stays distinct from an audit that examined nothing. A `--since`
 * run whose diff left nothing changed still passes. An incomplete report exits
 * with its own code only when asked to. A tripped gate wins over it.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class AuditExitCodeResolver implements AuditExitCodeResolverInterface
{
    #[Override]
    public function resolve(AuditReport $auditReport, RiskLevel $riskLevel, ?int $minimumScore = null, bool $failOnIncomplete = false): int
    {
        if ($this->hasNoVerdict($auditReport)) {
            return ExitCode::AuditFailed->value;
        }

        $failed = $auditReport->riskLevelEnum()->isAtLeast($riskLevel)
            || $this->scoreIsBelow($auditReport, $minimumScore);

        if ($failed) {
            return ExitCode::Failure->value;
        }

        return $failOnIncomplete && !$auditReport->isComplete() ? ExitCode::Incomplete->value : ExitCode::Success->value;
    }

    #[Override]
    public function hasNoVerdict(AuditReport $auditReport): bool
    {
        return $auditReport->isWithoutVerdict();
    }

    private function scoreIsBelow(AuditReport $auditReport, ?int $minimumScore): bool
    {
        return null !== $minimumScore && $auditReport->normalizedScore() < $minimumScore;
    }
}
