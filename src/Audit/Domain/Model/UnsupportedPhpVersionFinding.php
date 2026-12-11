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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model;

use DateTimeImmutable;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidCodeLocationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidVulnerabilityClassificationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidVulnerabilityNarrativeException;

/** @internal not part of the BC promise, see docs/versioning.md */
final readonly class UnsupportedPhpVersionFinding
{
    private const float CERTAIN = 1.0;

    /**
     * A validated finding when every PHP version `$phpVersionRequirement`
     * allows is past its security support on `$today`. Returns null when the
     * constraint allows a supported branch, has no upper bound or cannot be
     * read.
     *
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public static function for(PhpVersionRequirement $phpVersionRequirement, DateTimeImmutable $today): ?Vulnerability
    {
        $ceiling = PhpVersionCeiling::of($phpVersionRequirement->constraint);
        $oldestSupported = PhpSecuritySupport::oldestSupportedBranchOn($today);
        if (!$ceiling instanceof PhpVersionCeiling || !$oldestSupported instanceof PhpVersion || $ceiling->admits($oldestSupported)) {
            return null;
        }

        $newestAllowed = PhpSecuritySupport::newestBranchAllowedBy($ceiling);
        if (!$newestAllowed instanceof PhpVersion) {
            return null;
        }

        return self::finding($phpVersionRequirement, $newestAllowed, $oldestSupported, $today);
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    private static function finding(PhpVersionRequirement $phpVersionRequirement, PhpVersion $newestAllowed, PhpVersion $oldestSupported, DateTimeImmutable $today): Vulnerability
    {
        $securitySupportEnd = PhpSecuritySupport::securitySupportEndOf($newestAllowed);

        return Vulnerability::of(
            new VulnerabilityClassification(
                VulnerabilityType::UNSUPPORTED_PHP_VERSION,
                VulnerabilitySeverity::CRITICAL,
                \sprintf('PHP %s no longer receives security fixes', $newestAllowed->branch()),
                self::CERTAIN,
            ),
            new CodeLocation($phpVersionRequirement->filePath, $phpVersionRequirement->line, $phpVersionRequirement->line),
            new VulnerabilityNarrative(
                \sprintf(
                    'The project declares PHP "%s" in `%s` of %s. Every version it allows is past its security support: PHP %s stopped receiving security fixes on %s. The oldest branch still supported is PHP %s.',
                    $phpVersionRequirement->constraint,
                    $phpVersionRequirement->setting,
                    $phpVersionRequirement->filePath,
                    $newestAllowed->branch(),
                    $securitySupportEnd,
                    $oldestSupported->branch(),
                ),
                'Every vulnerability PHP fixed after this branch closed stays in the runtime, whatever the application code does.',
                \sprintf('%s:%d declares PHP "%s". PHP %s security support ended on %s (https://www.php.net/eol.php).', $phpVersionRequirement->filePath, $phpVersionRequirement->line, $phpVersionRequirement->constraint, $newestAllowed->branch(), $securitySupportEnd),
                \sprintf('Upgrade the project to PHP %s or newer and raise `%s` in %s to match.', $oldestSupported->branch(), $phpVersionRequirement->setting, $phpVersionRequirement->filePath),
            ),
            \sprintf('"php": "%s"', $phpVersionRequirement->constraint),
            $today,
        )->withReviewerValidation(true);
    }
}
