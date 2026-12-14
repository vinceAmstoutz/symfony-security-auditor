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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Command;

use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Command\Command;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidAuditContextException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidCodeLocationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidProjectFileException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidVulnerabilityClassificationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidVulnerabilityNarrativeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditContext;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditReport;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\CodeLocation;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\ProjectFile;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\RiskLevel;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\Vulnerability;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\VulnerabilityClassification;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\VulnerabilityNarrative;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\VulnerabilitySeverity;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\VulnerabilityType;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditExitCodeResolver;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ExitCode;

final class AuditExitCodeResolverTest extends TestCase
{
    private AuditExitCodeResolver $auditExitCodeResolver;

    private string $tmpDir;

    #[Override]
    protected function setUp(): void
    {
        $this->auditExitCodeResolver = new AuditExitCodeResolver();
        $this->tmpDir = sys_get_temp_dir().'/resolver_test_'.uniqid('', true);
        mkdir($this->tmpDir, 0o777, true);
    }

    #[Override]
    protected function tearDown(): void
    {
        rmdir($this->tmpDir);
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidAuditContextException
     * @throws InvalidVulnerabilityNarrativeException
     * @throws InvalidProjectFileException
     */
    #[DataProvider('thresholdCases')]
    public function test_it_fails_only_when_risk_level_meets_the_threshold(int $criticalFindings, RiskLevel $riskLevel, int $expectedExitCode): void
    {
        $auditReport = $this->reportWith($criticalFindings);

        self::assertSame($expectedExitCode, $this->auditExitCodeResolver->resolve($auditReport, $riskLevel));
    }

    /**
     * Each critical finding scores 10, so the count maps to a risk level:
     * 0 → SAFE, 1 → LOW (10), 2 → MEDIUM (20), 4 → HIGH (40), 5 → CRITICAL (50).
     *
     * @return iterable<string, array{int, RiskLevel, int}>
     */
    public static function thresholdCases(): iterable
    {
        yield 'critical risk fails an explicit critical gate' => [5, RiskLevel::Critical, Command::FAILURE];
        yield 'high risk passes an explicit critical gate' => [4, RiskLevel::Critical, Command::SUCCESS];
        yield 'safe risk passes an explicit critical gate' => [0, RiskLevel::Critical, Command::SUCCESS];

        yield 'high risk fails the high gate' => [4, RiskLevel::High, Command::FAILURE];
        yield 'critical risk fails the high gate' => [5, RiskLevel::High, Command::FAILURE];
        yield 'medium risk passes the high gate' => [2, RiskLevel::High, Command::SUCCESS];

        yield 'medium risk fails the medium gate' => [2, RiskLevel::Medium, Command::FAILURE];
        yield 'low risk passes the medium gate' => [1, RiskLevel::Medium, Command::SUCCESS];

        yield 'low risk fails the low gate' => [1, RiskLevel::Low, Command::FAILURE];
        yield 'safe risk passes the low gate' => [0, RiskLevel::Low, Command::SUCCESS];

        yield 'safe risk fails the safe gate' => [0, RiskLevel::Safe, Command::FAILURE];
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidAuditContextException
     * @throws InvalidVulnerabilityNarrativeException
     * @throws InvalidProjectFileException
     */
    #[DataProvider('minimumScoreCases')]
    public function test_it_fails_when_the_normalized_score_is_below_the_minimum(int $criticalFindings, int $minimumScore, int $expectedExitCode): void
    {
        $auditReport = $this->reportWith($criticalFindings);

        self::assertSame(
            $expectedExitCode,
            $this->auditExitCodeResolver->resolve($auditReport, RiskLevel::Critical, $minimumScore),
        );
    }

    /**
     * Each critical finding costs 10 points, so the count maps to a score:
     * 0 → 100, 1 → 90, 2 → 80, 4 → 60.
     *
     * @return iterable<string, array{int, int, int}>
     */
    public static function minimumScoreCases(): iterable
    {
        yield 'a score below the minimum fails' => [2, 90, Command::FAILURE];
        yield 'a score exactly at the minimum passes' => [1, 90, Command::SUCCESS];
        yield 'a score above the minimum passes' => [0, 90, Command::SUCCESS];
        yield 'a high-risk report the risk gate lets through still fails the score gate' => [4, 70, Command::FAILURE];
        yield 'a minimum of zero can never fail' => [4, 0, Command::SUCCESS];
        yield 'a minimum just above the highest score fails even a perfect score' => [0, 101, Command::FAILURE];
        yield 'a minimum far above the highest score fails even a perfect score' => [0, 150, Command::FAILURE];
        yield 'a minimum just below zero can never fail' => [4, -1, Command::SUCCESS];
        yield 'a minimum far below zero can never fail' => [4, -50, Command::SUCCESS];
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidAuditContextException
     * @throws InvalidVulnerabilityNarrativeException
     * @throws InvalidProjectFileException
     */
    public function test_the_risk_gate_still_fails_on_its_own_when_the_score_gate_passes(): void
    {
        self::assertSame(
            Command::FAILURE,
            $this->auditExitCodeResolver->resolve($this->reportWith(5), RiskLevel::Critical, 0),
        );
    }

    /**
     * @throws InvalidAuditContextException
     */
    public function test_a_run_that_found_no_files_to_audit_reports_no_verdict_rather_than_a_tripped_gate(): void
    {
        $auditReport = AuditReport::fromContext(AuditContext::forProject($this->tmpDir));

        self::assertSame(ExitCode::AuditFailed->value, $this->auditExitCodeResolver->resolve($auditReport, RiskLevel::Critical));
    }

    /**
     * @throws InvalidAuditContextException
     */
    public function test_an_empty_scan_outranks_a_score_gate_it_would_otherwise_pass(): void
    {
        $auditReport = AuditReport::fromContext(AuditContext::forProject($this->tmpDir));

        self::assertSame(ExitCode::AuditFailed->value, $this->auditExitCodeResolver->resolve($auditReport, RiskLevel::Critical, 100));
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    #[DataProvider('failOnIncompleteSettings')]
    public function test_it_fails_a_run_that_analyzed_none_of_its_files(bool $failOnIncomplete): void
    {
        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditContext->setProjectFiles([ProjectFile::create('src/Failed.php', $this->tmpDir.'/src/Failed.php', '<?php')]);
        $auditContext->recordCoverage('attacker', 'src/Failed.php', 'errored');

        self::assertSame(ExitCode::AuditFailed->value, $this->auditExitCodeResolver->resolve(AuditReport::fromContext($auditContext), RiskLevel::Critical, null, $failOnIncomplete));
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    #[DataProvider('partialRunExitCodes')]
    public function test_a_run_that_analyzed_no_file_yet_holds_a_finding_keeps_the_exit_code_of_a_partial_run(bool $failOnIncomplete, int $expectedExitCode): void
    {
        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditContext->setProjectFiles([ProjectFile::create('src/Failed.php', $this->tmpDir.'/src/Failed.php', '<?php')]);
        $auditContext->recordCoverage('attacker', 'src/Failed.php', 'errored');
        $auditContext->addVulnerability(Vulnerability::of(
            new VulnerabilityClassification(VulnerabilityType::SQL_INJECTION, VulnerabilitySeverity::LOW, 'Kept from a response cut short', 0.9),
            new CodeLocation('src/Failed.php', 1, 5),
            new VulnerabilityNarrative('desc', 'inject', "' OR 1", 'fix'),
            '$q',
        )->withReviewerValidation(true));

        self::assertSame($expectedExitCode, $this->auditExitCodeResolver->resolve(AuditReport::fromContext($auditContext), RiskLevel::Critical, null, $failOnIncomplete));
    }

    /**
     * @return iterable<string, array{bool, int}>
     */
    public static function partialRunExitCodes(): iterable
    {
        yield 'by default' => [false, Command::SUCCESS];
        yield 'under --fail-on-incomplete' => [true, 3];
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function failOnIncompleteSettings(): iterable
    {
        yield 'by default' => [false];
        yield 'under --fail-on-incomplete' => [true];
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_it_passes_a_diff_run_whose_reference_left_no_changed_file_to_audit(): void
    {
        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditContext->setMappingFiles([ProjectFile::create('src/Untouched.php', $this->tmpDir.'/src/Untouched.php', '<?php')]);
        $auditContext->setProjectFiles([]);

        $auditReport = AuditReport::fromContext($auditContext);

        self::assertSame(Command::SUCCESS, $this->auditExitCodeResolver->resolve($auditReport, RiskLevel::Critical));
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_an_incomplete_report_fails_with_its_own_code_when_asked_to(): void
    {
        self::assertSame(3, $this->auditExitCodeResolver->resolve($this->reportWith(0, incomplete: true), RiskLevel::Critical, null, true));
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_an_incomplete_report_passes_when_not_asked_to_fail(): void
    {
        self::assertSame(Command::SUCCESS, $this->auditExitCodeResolver->resolve($this->reportWith(0, incomplete: true), RiskLevel::Critical));
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_a_complete_report_passes_when_asked_to_fail_on_an_incomplete_one(): void
    {
        self::assertSame(Command::SUCCESS, $this->auditExitCodeResolver->resolve($this->reportWith(0), RiskLevel::Critical, null, true));
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_a_report_whose_scan_left_a_file_out_passes_when_asked_to_fail_on_an_incomplete_one(): void
    {
        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditContext->setProjectFiles([ProjectFile::create('src/Audited.php', $this->tmpDir.'/src/Audited.php', '<?php')]);
        $auditContext->recordCoverage('scan', 'src/Big.php', 'skipped');
        $auditContext->recordCoverage('attacker', 'src/Audited.php', 'analyzed');

        self::assertSame(Command::SUCCESS, $this->auditExitCodeResolver->resolve(AuditReport::fromContext($auditContext), RiskLevel::Critical, null, true));
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_a_tripped_gate_keeps_its_code_on_an_incomplete_report(): void
    {
        self::assertSame(Command::FAILURE, $this->auditExitCodeResolver->resolve($this->reportWith(5, incomplete: true), RiskLevel::Critical, null, true));
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    private function reportWith(int $criticalFindings, bool $incomplete = false): AuditReport
    {
        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditContext->setProjectFiles([
            ProjectFile::create('src/Audited.php', $this->tmpDir.'/src/Audited.php', '<?php'),
            ProjectFile::create('src/Failed.php', $this->tmpDir.'/src/Failed.php', '<?php'),
        ]);
        $auditContext->recordCoverage('attacker', 'src/Audited.php', 'analyzed');
        $auditContext->recordCoverage('attacker', 'src/Failed.php', $incomplete ? 'errored' : 'analyzed');
        for ($i = 1; $i <= $criticalFindings; ++$i) {
            $auditContext->addVulnerability(
                Vulnerability::of(
                    new VulnerabilityClassification(
                        VulnerabilityType::SQL_INJECTION,
                        VulnerabilitySeverity::CRITICAL,
                        'Critical vuln '.$i,
                        0.9,
                    ),
                    new CodeLocation('src/File'.$i.'.php', 1, 5),
                    new VulnerabilityNarrative('desc', 'inject', "' OR 1", 'fix'),
                    '$q',
                )->withReviewerValidation(true),
            );
        }

        return AuditReport::fromContext($auditContext);
    }
}
