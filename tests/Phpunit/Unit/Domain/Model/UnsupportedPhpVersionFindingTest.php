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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Domain\Model;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidCodeLocationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidVulnerabilityClassificationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidVulnerabilityNarrativeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\PhpVersionRequirement;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\UnsupportedPhpVersionFinding;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\Vulnerability;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\VulnerabilitySeverity;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\VulnerabilityType;

final class UnsupportedPhpVersionFindingTest extends TestCase
{
    private const string TODAY = '2026-12-11';

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_a_constraint_allowing_only_end_of_life_branches_is_a_validated_critical_finding(): void
    {
        $finding = $this->findingFor('^7.4');

        self::assertSame(
            [VulnerabilityType::UNSUPPORTED_PHP_VERSION, VulnerabilitySeverity::CRITICAL, 1.0, true],
            [$finding->type(), $finding->severity(), $finding->confidence(), $finding->isReviewerValidated()],
        );
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_the_finding_points_at_the_setting_that_declares_the_version(): void
    {
        $finding = $this->findingFor('^7.4');

        self::assertSame(['composer.json', 12, 12, '"php": "^7.4"'], [$finding->filePath(), $finding->lineStart(), $finding->lineEnd(), $finding->vulnerableCode()]);
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_the_finding_names_the_newest_allowed_branch_its_end_and_the_oldest_supported_one(): void
    {
        $finding = $this->findingFor('^7.4');

        self::assertSame(
            [
                'PHP 7.4 no longer receives security fixes',
                'The project declares PHP "^7.4" in `require.php` of composer.json. Every version it allows is past its security support: PHP 7.4 stopped receiving security fixes on 2022-11-28. The oldest branch still supported is PHP 8.2.',
                'Every vulnerability PHP fixed after this branch closed stays in the runtime, whatever the application code does.',
                'composer.json:12 declares PHP "^7.4". PHP 7.4 security support ended on 2022-11-28 (https://www.php.net/eol.php).',
                'Upgrade the project to PHP 8.2 or newer and raise `require.php` in composer.json to match.',
            ],
            [$finding->title(), $finding->description(), $finding->attackVector(), $finding->proof(), $finding->remediation()],
        );
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_the_finding_is_dated_the_day_it_was_checked(): void
    {
        self::assertSame(self::TODAY, $this->findingFor('8.0.30')->detectedAt()->format('Y-m-d'));
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    #[DataProvider('noFinding')]
    public function test_no_finding_without_proof_that_every_allowed_version_is_unsupported(string $constraint, string $today): void
    {
        self::assertNull(UnsupportedPhpVersionFinding::for(new PhpVersionRequirement($constraint, 'composer.json', 'require.php', 12), new DateTimeImmutable($today)));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function noFinding(): iterable
    {
        yield 'a supported branch is allowed' => ['^8.1', self::TODAY];
        yield 'the last day of security support' => ['8.1.*', '2025-12-31'];
        yield 'no upper bound' => ['>=7.4', self::TODAY];
        yield 'unreadable constraint' => ['7.4 - 8.0', self::TODAY];
        yield 'every listed branch has ended' => ['^7.4', '2031-01-01'];
        yield 'older than every listed branch' => ['<3.0', self::TODAY];
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_a_branch_is_reported_the_day_after_its_security_support_ends(): void
    {
        self::assertInstanceOf(Vulnerability::class, UnsupportedPhpVersionFinding::for(new PhpVersionRequirement('8.1.*', 'composer.json', 'require.php', 12), new DateTimeImmutable('2026-01-01')));
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    private function findingFor(string $constraint): Vulnerability
    {
        $finding = UnsupportedPhpVersionFinding::for(new PhpVersionRequirement($constraint, 'composer.json', 'require.php', 12), new DateTimeImmutable(self::TODAY));
        self::assertInstanceOf(Vulnerability::class, $finding);

        return $finding;
    }
}
