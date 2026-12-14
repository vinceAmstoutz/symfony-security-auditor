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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\EndToEnd;

use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use RuntimeException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\Validator\Validation;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AttackerAgent;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AttackerAnalysisSettings;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AttackerLlmCollaborators;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AttackerScanCollaborators;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AuditLoopSettings;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\AuditOrchestrator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\Chunking\FileChunker;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\ReviewerAgent;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\ReviewerAgentCollaborators;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\ReviewerModeConfiguration;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Agent\VulnerabilityFactory;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\CostCalculator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Budget\Exception\BudgetExceededException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Pipeline\AuditPipeline;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Pipeline\Stage\AuditStage;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Pipeline\Stage\IngestionStage;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\Pipeline\Stage\MappingStage;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\UseCase\EstimateAuditCostUseCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\UseCase\ListScannedFilesUseCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Application\UseCase\RunAuditUseCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidTokenUsageException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\RiskLevel;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\TokenUsageSnapshot;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\Vulnerability;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\LLMClientInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\LLMResponse;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\NullCodeSlicer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\NullControllerAccessControlParser;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\NullFormBindingParser;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\NullSecurityConfigParser;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\NullStaticPreScanner;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\NullVoterCapabilityParser;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\Tool\ToolRegistry;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Advisory\AuditedProjectPathHolder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Cache\NullAttackerCache;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\FileSystem\ProjectFileScanner;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\TokenEstimator\ResolvingTokenEstimator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevPricingProvider;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Progress\ProgressReporterHolder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Prompt\AttackerPromptBuilder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Prompt\Reviewer\ReviewerFeedbackHolder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Prompt\ReviewerPromptBuilder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Prompt\Skill\AttackerSkillRegistry;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\ConsoleReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\ExecutiveSummaryReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\GithubAnnotationsReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\GithubCommentReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\HtmlReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\JsonReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\JunitReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\MarkdownReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\SarifReportRenderer;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditExitCodeResolver;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditPresenter;
use VinceAmstoutz\SymfonySecurityAuditor\Command\Baseline;
use VinceAmstoutz\SymfonySecurityAuditor\Command\BaselineFilePathsHolder;
use VinceAmstoutz\SymfonySecurityAuditor\Command\BaselineMerger;
use VinceAmstoutz\SymfonySecurityAuditor\Command\BaselineProcessor;
use VinceAmstoutz\SymfonySecurityAuditor\Command\Exception\MalformedBaselineFileException;
use VinceAmstoutz\SymfonySecurityAuditor\Command\Exception\MalformedReportFileException;
use VinceAmstoutz\SymfonySecurityAuditor\Command\Exception\ReportFileNotReadableException;
use VinceAmstoutz\SymfonySecurityAuditor\Command\Exception\UnsafeBaselineWriteException;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ExitCode;
use VinceAmstoutz\SymfonySecurityAuditor\Command\FindingTypeFilter;
use VinceAmstoutz\SymfonySecurityAuditor\Command\OutputFormat;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ReportFindingsLoader;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ReportWriter;
use VinceAmstoutz\SymfonySecurityAuditor\Command\UnpricedModelBudgetGuard;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Command\Fixture\DiscardDevice;

final class AuditCommandEndToEndTest extends TestCase
{
    private string $fixtureDir;

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_exits_success_for_safe_project(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
    }

    /**
     * A project directory with no PHP file at all: the scan discovers nothing,
     * so the report's SAFE/100/grade-A is about no code whatsoever. That must
     * read as a failed run, not as a clean bill of health.
     *
     * @throws InvalidTokenUsageException
     */
    public function test_command_reports_no_verdict_when_the_scan_discovers_no_file(): void
    {
        mkdir($this->fixtureDir.'/src', 0o777, true);

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        self::assertSame(ExitCode::AuditFailed->value, $commandTester->getStatusCode());
        self::assertStringContainsString('The scan found no file to audit, so the run has no verdict.', $commandTester->getDisplay());
        self::assertStringNotContainsString('Audit complete. Risk:', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_an_output_file_ending_in_html_gets_an_html_report_without_a_format(): void
    {
        $this->createProjectDir();
        $reportFile = $this->fixtureDir.'/report.html';

        $this->makeCommandTester('[]', '{}')->execute(['project-path' => $this->fixtureDir, '--output' => $reportFile]);

        self::assertStringStartsWith('<!doctype html>', (string) file_get_contents($reportFile));
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_an_output_file_without_extension_gets_the_console_report_with_a_deprecation_warning_when_no_format_is_chosen(): void
    {
        $this->createProjectDir();
        $commandTester = $this->makeCommandTester('[]', '{}');

        $commandTester->execute(['project-path' => $this->fixtureDir, '--output' => $this->fixtureDir.'/csv']);

        self::assertSame([Command::SUCCESS, true, true], [
            $commandTester->getStatusCode(),
            file_exists($this->fixtureDir.'/csv'),
            str_contains((string) preg_replace('/\s+/', ' ', $commandTester->getDisplay()), 'Such a name is deprecated and will be refused in 2.0'),
        ]);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_output_contains_risk_level(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        self::assertStringContainsString('SAFE', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_streams_a_coherent_attacker_then_reviewer_then_report_narrative(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}');
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        $display = $commandTester->getDisplay();
        self::assertStringContainsString('Auditing', $display);
        self::assertStringContainsString('[CRITICAL] sql_injection', $display);
        self::assertStringContainsString('[VALIDATED] sql_injection', $display);
        self::assertStringContainsString('5 validated, 0 rejected', $display);
        self::assertStringContainsString('SYMFONY LLM AUDIT REPORT', $display);

        $attackerStreamPosition = mb_strpos($display, '[CRITICAL] sql_injection');
        $reviewerStreamPosition = mb_strpos($display, '[VALIDATED] sql_injection');
        $reportPosition = mb_strpos($display, 'SYMFONY LLM AUDIT REPORT');
        self::assertIsInt($attackerStreamPosition);
        self::assertIsInt($reviewerStreamPosition);
        self::assertIsInt($reportPosition);
        self::assertLessThan($reviewerStreamPosition, $attackerStreamPosition);
        self::assertLessThan($reportPosition, $reviewerStreamPosition);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_streams_rejected_verdicts_in_the_output_when_the_reviewer_rejects(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": false}');
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        $display = $commandTester->getDisplay();
        self::assertStringContainsString('[CRITICAL] sql_injection', $display);
        self::assertStringContainsString('[REJECTED] sql_injection', $display);
        self::assertStringContainsString('0 validated, 5 rejected', $display);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_emits_secret_scrubbing_warning_when_scrubbing_disabled(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}', ['secretScrubbingEnabled' => false]);
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        self::assertStringContainsString('Secret scrubbing is disabled', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_is_silent_about_scrubbing_when_enabled(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}', ['secretScrubbingEnabled' => true]);
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        self::assertStringNotContainsString('Secret scrubbing is disabled', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_fails_closed_when_a_cost_budget_is_set_but_the_model_is_unpriced(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}', ['maxCostUsd' => 10.0]);
        $commandTester->execute(['project-path' => $this->fixtureDir], ['interactive' => false]);

        self::assertSame(ExitCode::BudgetAborted->value, $commandTester->getStatusCode());
        self::assertStringContainsString('non-interactive', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_warns_on_a_real_run_when_a_configured_model_is_unpriced(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        self::assertStringContainsString('No published pricing', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_still_emits_scrubbing_warning_for_machine_readable_output_on_stderr(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}', ['secretScrubbingEnabled' => false]);
        $commandTester->execute(
            [
                'project-path' => $this->fixtureDir,
                '--format' => 'json',
            ],
            ['capture_stderr_separately' => true],
        );

        self::assertStringContainsString('Secret scrubbing is disabled', $commandTester->getErrorOutput());
        self::assertStringNotContainsString('Secret scrubbing is disabled', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_exits_audit_failed_for_nonexistent_project_path(): void
    {
        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => '/nonexistent/path/that/does/not/exist']);

        self::assertSame(ExitCode::AuditFailed->value, $commandTester->getStatusCode());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_json_format_outputs_valid_json(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--format' => 'json',
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        $output = $commandTester->getDisplay();
        preg_match('/(\{.*\})/s', $output, $matches);
        $decoded = json_decode($matches[1] ?? '', true);
        self::assertIsArray($decoded);
        self::assertArrayHasKey('audit_id', $decoded);
        self::assertArrayHasKey('risk_level', $decoded);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_sarif_format_outputs_valid_sarif(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--format' => 'sarif',
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        $output = $commandTester->getDisplay();
        preg_match('/(\{.*\})/s', $output, $matches);
        $decoded = json_decode($matches[1] ?? '', true);
        self::assertIsArray($decoded);
        self::assertArrayHasKey('version', $decoded);
        self::assertSame('2.1.0', $decoded['version']);
        self::assertArrayHasKey('runs', $decoded);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_html_format_outputs_an_html_document(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--format' => 'html',
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        $output = $commandTester->getDisplay();
        self::assertStringContainsString('<!doctype html>', $output);
        self::assertStringContainsString('Security Audit Report', $output);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_markdown_format_outputs_a_markdown_report(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--format' => 'markdown',
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        self::assertStringContainsString('# Security Audit Report', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_github_format_outputs_workflow_command_annotations(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--format' => 'github',
        ]);

        self::assertStringContainsString('::error file=src/Repo1.php,line=1,endLine=5,title=Critical SQL Injection', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_generate_baseline_writes_fingerprints_and_exits_zero_despite_critical_findings(): void
    {
        $this->createProjectDir();
        $baselineFile = $this->fixtureDir.'/baseline.json';

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--generate-baseline' => $baselineFile,
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        self::assertFileExists($baselineFile);
        $fingerprints = json_decode((string) file_get_contents($baselineFile), true);
        self::assertIsArray($fingerprints);
        self::assertCount(5, $fingerprints);

        $display = $commandTester->getDisplay();
        self::assertStringContainsString('Baseline written to', $display);
        self::assertStringContainsString('SYMFONY LLM AUDIT REPORT', $display);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_output_and_generate_baseline_to_a_character_device_discard_the_files_and_leave_the_device_in_place(): void
    {
        $this->createProjectDir();
        $deviceDirectory = sys_get_temp_dir().'/cmd_e2e_device_'.uniqid('', true);
        mkdir($deviceDirectory, 0o777, true);
        $device = DiscardDevice::in($deviceDirectory);

        try {
            $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}');
            $commandTester->execute([
                'project-path' => $this->fixtureDir,
                '--format' => 'json',
                '--output' => $device,
                '--generate-baseline' => $device,
            ]);

            self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
            self::assertSame('char', filetype($device));
            self::assertStringContainsString(\sprintf('Report saved to %s', $device), $commandTester->getDisplay());
            self::assertStringContainsString('Baseline written to', $commandTester->getDisplay());
        } finally {
            (new Filesystem())->remove($deviceDirectory);
        }
    }

    /**
     * @throws InvalidTokenUsageException
     * @throws MalformedBaselineFileException
     * @throws UnsafeBaselineWriteException
     */
    public function test_generate_baseline_collects_every_finding_even_when_a_baseline_is_already_configured(): void
    {
        $this->createProjectDir();
        $seedBaseline = $this->fixtureDir.'/configured.json';
        $regenerated = $this->fixtureDir.'/regenerated.json';

        $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}')->execute([
            'project-path' => $this->fixtureDir,
            '--generate-baseline' => $seedBaseline,
        ]);
        $seedEntries = json_decode((string) file_get_contents($seedBaseline), true);
        self::assertIsArray($seedEntries);
        $firstEntry = $seedEntries[0];
        self::assertIsArray($firstEntry);
        $firstFingerprint = $firstEntry['fingerprint'] ?? null;
        self::assertIsString($firstFingerprint);
        (new Baseline())->save($seedBaseline, [['fingerprint' => $firstFingerprint]]);

        $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}', ['configuredBaseline' => $seedBaseline])->execute([
            'project-path' => $this->fixtureDir,
            '--generate-baseline' => $regenerated,
        ]);

        $regeneratedEntries = json_decode((string) file_get_contents($regenerated), true);
        self::assertIsArray($regeneratedEntries);
        self::assertCount(5, $regeneratedEntries);
    }

    /**
     * @throws InvalidTokenUsageException
     * @throws MalformedBaselineFileException
     * @throws UnsafeBaselineWriteException
     */
    public function test_baseline_reports_the_exact_number_of_suppressed_findings(): void
    {
        $this->createProjectDir();
        $baselineFile = $this->fixtureDir.'/baseline.json';

        $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}')->execute([
            'project-path' => $this->fixtureDir,
            '--generate-baseline' => $baselineFile,
        ]);

        $entries = json_decode((string) file_get_contents($baselineFile), true);
        self::assertIsArray($entries);
        $partialBaseline = [];
        foreach ([$entries[0], $entries[1]] as $entry) {
            self::assertIsArray($entry);
            $fingerprint = $entry['fingerprint'] ?? null;
            self::assertIsString($fingerprint);
            $partialBaseline[] = ['fingerprint' => $fingerprint];
        }

        (new Baseline())->save($baselineFile, $partialBaseline);

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--baseline' => $baselineFile,
        ]);

        self::assertSame(2, substr_count($commandTester->getDisplay(), '[BASELINE-SKIPPED]'));
    }

    /**
     * @throws InvalidTokenUsageException
     * @throws MalformedBaselineFileException
     * @throws UnsafeBaselineWriteException
     */
    public function test_cli_baseline_option_overrides_the_configured_baseline_path(): void
    {
        $this->createProjectDir();
        $fullBaseline = $this->fixtureDir.'/full.json';
        $emptyBaseline = $this->fixtureDir.'/empty.json';

        $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}')->execute([
            'project-path' => $this->fixtureDir,
            '--generate-baseline' => $fullBaseline,
        ]);
        (new Baseline())->save($emptyBaseline, []);

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}', ['configuredBaseline' => $emptyBaseline]);
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--baseline' => $fullBaseline,
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_configured_baseline_path_is_used_when_no_cli_option_is_given(): void
    {
        $this->createProjectDir();
        $baselineFile = $this->fixtureDir.'/configured.json';

        $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}')->execute([
            'project-path' => $this->fixtureDir,
            '--generate-baseline' => $baselineFile,
        ]);

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}', ['configuredBaseline' => $baselineFile]);
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        self::assertSame(5, substr_count($commandTester->getDisplay(), '[BASELINE-SKIPPED]'));
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_baseline_suppresses_matching_findings_and_clears_the_exit_code(): void
    {
        $this->createProjectDir();
        $baselineFile = $this->fixtureDir.'/baseline.json';

        $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}')->execute([
            'project-path' => $this->fixtureDir,
            '--generate-baseline' => $baselineFile,
        ]);

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--baseline' => $baselineFile,
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        self::assertSame(5, substr_count($commandTester->getDisplay(), '[BASELINE-SKIPPED]'));
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_baseline_skips_findings_whose_type_the_reviewer_corrected(): void
    {
        $this->createProjectDir();
        $baselineFile = $this->fixtureDir.'/baseline.json';
        $correctingVerdict = '{"accepted": true, "corrected_type": "ssrf"}';

        $this->makeCommandTester($this->criticalAttackerPayload(), $correctingVerdict)->execute([
            'project-path' => $this->fixtureDir,
            '--generate-baseline' => $baselineFile,
        ]);

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), $correctingVerdict);
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--baseline' => $baselineFile,
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        self::assertSame(5, substr_count($commandTester->getDisplay(), '[BASELINE-SKIPPED]'));
    }

    /**
     * @throws InvalidTokenUsageException
     * @throws MalformedBaselineFileException
     * @throws MalformedReportFileException
     * @throws ReportFileNotReadableException
     */
    public function test_prune_keeps_every_accepted_entry_of_a_report_written_under_the_baseline(): void
    {
        $this->createProjectDir();
        $baselineFile = $this->fixtureDir.'/baseline.json';
        $reportFile = $this->fixtureDir.'/report.json';

        $attackerPayload = $this->criticalAttackerPayload('src/Controller/HomeController.php');

        $this->makeCommandTester($attackerPayload, '{"accepted": true}')->execute([
            'project-path' => $this->fixtureDir,
            '--generate-baseline' => $baselineFile,
        ]);
        $this->makeCommandTester($attackerPayload, '{"accepted": true}')->execute([
            'project-path' => $this->fixtureDir,
            '--baseline' => $baselineFile,
            '--format' => 'json',
            '--output' => $reportFile,
        ]);

        $baselineMergePlan = (new BaselineMerger(new ReportFindingsLoader(), new Baseline()))->plan($reportFile, $baselineFile, true);

        self::assertSame(0, $baselineMergePlan->prunedCount);
        self::assertCount(1, $baselineMergePlan->keptEntries);
        self::assertSame([], $baselineMergePlan->newFindings);
    }

    /**
     * @throws InvalidTokenUsageException
     * @throws MalformedBaselineFileException
     * @throws MalformedReportFileException
     * @throws ReportFileNotReadableException
     */
    public function test_prune_keeps_every_accepted_entry_of_a_type_the_report_was_muted_for(): void
    {
        $this->createProjectDir();
        $baselineFile = $this->fixtureDir.'/baseline.json';
        $reportFile = $this->fixtureDir.'/report.json';

        $attackerPayload = $this->criticalAttackerPayload('src/Controller/HomeController.php');

        $this->makeCommandTester($attackerPayload, '{"accepted": true}')->execute([
            'project-path' => $this->fixtureDir,
            '--generate-baseline' => $baselineFile,
        ]);
        $this->makeCommandTester($attackerPayload, '{"accepted": true}', ['excludedTypes' => ['sql_injection']])->execute([
            'project-path' => $this->fixtureDir,
            '--format' => 'json',
            '--output' => $reportFile,
        ]);

        $baselineMergePlan = (new BaselineMerger(new ReportFindingsLoader(), new Baseline()))->plan($reportFile, $baselineFile, true);

        self::assertSame(0, $baselineMergePlan->prunedCount);
        self::assertCount(1, $baselineMergePlan->keptEntries);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    #[DataProvider('everyReportFormat')]
    public function test_a_baseline_entry_without_a_fingerprint_is_refused_before_any_model_call_whatever_the_format(string $format): void
    {
        $this->createProjectDir();
        $baselineFile = $this->fixtureDir.'/baseline.json';
        file_put_contents($baselineFile, '[{"fingerprints": "SSA-AAAAAAAAAAAA"}]');

        $attackerLLM = $this->createMock(LLMClientInterface::class);
        $attackerLLM->expects(self::never())->method('complete');
        $attackerLLM->expects(self::never())->method('completeWithTools');
        $reviewerLLM = $this->createMock(LLMClientInterface::class);
        $reviewerLLM->expects(self::never())->method('complete');
        $reviewerLLM->expects(self::never())->method('completeWithTools');

        $commandTester = $this->makeCommandTesterWithLLM($attackerLLM, $reviewerLLM);
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--baseline' => $baselineFile,
            '--format' => $format,
        ]);

        self::assertSame(ExitCode::AuditFailed->value, $commandTester->getStatusCode());
        self::assertStringContainsString('fingerprint strings', $commandTester->getDisplay());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function everyReportFormat(): iterable
    {
        yield 'json' => ['json'];
        yield 'sarif' => ['sarif'];
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_sarif_format_marks_baselined_findings_as_suppressed_results_and_clears_the_exit_code(): void
    {
        $this->createProjectDir();
        $baselineFile = $this->fixtureDir.'/baseline.json';

        $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}')->execute([
            'project-path' => $this->fixtureDir,
            '--generate-baseline' => $baselineFile,
        ]);

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--baseline' => $baselineFile,
            '--format' => 'sarif',
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());

        $output = $commandTester->getDisplay();
        preg_match('/(\{.*\})/s', $output, $matches);
        $decoded = json_decode($matches[1] ?? '', true);
        self::assertIsArray($decoded);
        $runs = $decoded['runs'] ?? null;
        self::assertIsArray($runs);
        $firstRun = $runs[0] ?? null;
        self::assertIsArray($firstRun);

        $results = $firstRun['results'] ?? null;
        self::assertIsArray($results);
        self::assertNotSame([], $results);
        foreach ($results as $result) {
            self::assertIsArray($result);
            self::assertSame(
                [['kind' => 'external', 'justification' => 'Accepted via audit baseline']],
                $result['suppressions'] ?? null,
            );
        }
    }

    /**
     * @throws InvalidTokenUsageException
     */
    #[DataProvider('everyOutputFormat')]
    public function test_a_baseline_entry_written_under_the_path_spelling_the_model_echoed_accepts_the_finding_whatever_the_format(string $format): void
    {
        $this->createProjectDir();
        $baselineFile = $this->baselineAccepting('SSA-8C9F6BEB1695', './src/Controller/HomeController.php');

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayloadAt('./src/Controller/HomeController.php'), '{"accepted": true}', ['riskLevel' => RiskLevel::Low]);
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--baseline' => $baselineFile,
            '--format' => $format,
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function everyOutputFormat(): iterable
    {
        foreach (OutputFormat::cases() as $outputFormat) {
            yield $outputFormat->value => [$outputFormat->value];
        }
    }

    /**
     * @throws InvalidTokenUsageException
     * @throws MalformedBaselineFileException
     * @throws MalformedReportFileException
     * @throws ReportFileNotReadableException
     */
    #[DataProvider('spellingsOfTheControllerPathWithTheFingerprintTheyHadBefore')]
    public function test_a_baseline_entry_written_under_the_path_spelling_the_model_echoed_is_reported_suppressed_and_kept_by_a_prune(string $echoedPath, string $fingerprintOfTheEchoedSpelling): void
    {
        $this->createProjectDir();
        $baselineFile = $this->baselineAccepting($fingerprintOfTheEchoedSpelling, $echoedPath);
        $reportFile = $this->fixtureDir.'/report.json';

        $this->makeCommandTester($this->criticalAttackerPayloadAt($echoedPath), '{"accepted": true}')->execute([
            'project-path' => $this->fixtureDir,
            '--baseline' => $baselineFile,
            '--format' => 'json',
            '--output' => $reportFile,
        ]);

        $report = json_decode((string) file_get_contents($reportFile), true);
        self::assertIsArray($report);
        self::assertSame(
            [[], [Vulnerability::fingerprintOf('sql_injection', 'src/Controller/HomeController.php', 'Critical SQL Injection')], [$fingerprintOfTheEchoedSpelling]],
            [$report['vulnerabilities'] ?? null, $report['suppressed_fingerprints'] ?? null, $report['suppressed_baseline_fingerprints'] ?? null],
        );

        $baselineMergePlan = (new BaselineMerger(new ReportFindingsLoader(), new Baseline()))->plan($reportFile, $baselineFile, true);
        self::assertSame([0, 1, []], [$baselineMergePlan->prunedCount, \count($baselineMergePlan->keptEntries), $baselineMergePlan->newFindings]);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    #[DataProvider('spellingsOfTheControllerPathWithTheFingerprintTheyHadBefore')]
    public function test_a_sarif_report_marks_the_finding_named_by_the_project_file_suppressed_by_a_baseline_entry_written_under_the_echoed_spelling(string $echoedPath, string $fingerprintOfTheEchoedSpelling): void
    {
        $this->createProjectDir();
        $baselineFile = $this->baselineAccepting($fingerprintOfTheEchoedSpelling, $echoedPath);

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayloadAt($echoedPath), '{"accepted": true}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--baseline' => $baselineFile,
            '--format' => 'sarif',
        ]);

        self::assertSame(
            [[
                ['symfonySecurityAuditor/v1' => 'SSA-2C08A47E5035'],
                'src/Controller/HomeController.php',
                [['kind' => 'external', 'justification' => 'Accepted via audit baseline']],
            ]],
            $this->sarifResultSummaries($commandTester->getDisplay()),
        );
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function spellingsOfTheControllerPathWithTheFingerprintTheyHadBefore(): iterable
    {
        yield 'as the project spells it' => ['src/Controller/HomeController.php', 'SSA-2C08A47E5035'];
        yield 'with a leading dot slash' => ['./src/Controller/HomeController.php', 'SSA-8C9F6BEB1695'];
        yield 'with backslashes' => ['src\Controller\HomeController.php', 'SSA-78C070241F61'];
        yield 'with a leading slash' => ['/src/Controller/HomeController.php', 'SSA-D3F19A8AE4F9'];
    }

    /**
     * @throws InvalidTokenUsageException
     * @throws MalformedBaselineFileException
     * @throws MalformedReportFileException
     * @throws ReportFileNotReadableException
     */
    public function test_a_baseline_entry_written_under_the_absolute_path_the_model_echoed_accepts_the_finding_and_is_kept_by_a_prune(): void
    {
        $this->createProjectDir();
        $absolutePath = $this->fixtureDir.'/src/Controller/HomeController.php';
        $fingerprintOfTheAbsolutePath = Vulnerability::fingerprintOf('sql_injection', $absolutePath, 'Critical SQL Injection');
        $baselineFile = $this->baselineAccepting($fingerprintOfTheAbsolutePath, $absolutePath);
        $reportFile = $this->fixtureDir.'/report.json';

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayloadAt($absolutePath), '{"accepted": true}');
        $commandTester->execute(['project-path' => $this->fixtureDir, '--baseline' => $baselineFile, '--format' => 'sarif']);
        $this->makeCommandTester($this->criticalAttackerPayloadAt($absolutePath), '{"accepted": true}')->execute([
            'project-path' => $this->fixtureDir,
            '--baseline' => $baselineFile,
            '--format' => 'json',
            '--output' => $reportFile,
        ]);

        $report = json_decode((string) file_get_contents($reportFile), true);
        self::assertIsArray($report);
        self::assertSame(
            [[], [Vulnerability::fingerprintOf('sql_injection', 'src/Controller/HomeController.php', 'Critical SQL Injection')], [$fingerprintOfTheAbsolutePath]],
            [$report['vulnerabilities'] ?? null, $report['suppressed_fingerprints'] ?? null, $report['suppressed_baseline_fingerprints'] ?? null],
        );
        self::assertSame(
            [[
                ['symfonySecurityAuditor/v1' => 'SSA-2C08A47E5035'],
                'src/Controller/HomeController.php',
                [['kind' => 'external', 'justification' => 'Accepted via audit baseline']],
            ]],
            $this->sarifResultSummaries($commandTester->getDisplay()),
        );
        self::assertSame(0, (new BaselineMerger(new ReportFindingsLoader(), new Baseline()))->plan($reportFile, $baselineFile, true)->prunedCount);
    }

    /**
     * @throws InvalidTokenUsageException
     * @throws MalformedBaselineFileException
     * @throws MalformedReportFileException
     * @throws ReportFileNotReadableException
     * @throws UnsafeBaselineWriteException
     */
    #[DataProvider('respelledControllerPaths')]
    public function test_a_baseline_entry_written_under_the_path_spelling_the_model_echoed_keeps_its_reason_through_a_prune_of_a_report_written_without_the_baseline(string $echoedPathFormat): void
    {
        $this->createProjectDir();
        $echoedPath = \sprintf($echoedPathFormat, $this->fixtureDir);
        $entry = [
            'fingerprint' => Vulnerability::fingerprintOf('sql_injection', $echoedPath, 'Critical SQL Injection'),
            'type' => 'sql_injection',
            'file' => $echoedPath,
            'title' => 'Critical SQL Injection',
            'added_at' => '2026-10-04',
            'reason' => 'The query is built from a constant',
        ];
        $baselineFile = $this->fixtureDir.'/baseline.json';
        file_put_contents($baselineFile, (string) json_encode([$entry]));
        $reportFile = $this->fixtureDir.'/report.json';

        $this->makeCommandTester($this->criticalAttackerPayloadAt($echoedPath), '{"accepted": true}')->execute([
            'project-path' => $this->fixtureDir,
            '--format' => 'json',
            '--output' => $reportFile,
        ]);

        $baselineMerger = new BaselineMerger(new ReportFindingsLoader(), new Baseline());
        $baselineMergePlan = $baselineMerger->plan($reportFile, $baselineFile, true);
        $baselineMerger->commit($baselineFile, $baselineMergePlan, []);

        self::assertSame([0, []], [$baselineMergePlan->prunedCount, $baselineMergePlan->newFindings]);
        self::assertSame([$entry], json_decode((string) file_get_contents($baselineFile), true));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function respelledControllerPaths(): iterable
    {
        yield 'with a leading dot slash' => ['./src/Controller/HomeController.php'];
        yield 'with backslashes' => ['src\\Controller\\HomeController.php'];
        yield 'with a leading slash' => ['/src/Controller/HomeController.php'];
        yield 'as an absolute path inside the project' => ['%s/src/Controller/HomeController.php'];
    }

    /**
     * @throws InvalidTokenUsageException
     */
    #[DataProvider('respelledControllerPathsInEveryOutputFormat')]
    public function test_a_baseline_entry_written_under_another_spelling_of_the_path_accepts_the_finding_the_model_now_names_by_its_project_file(string $entryPathFormat, string $format): void
    {
        $this->createProjectDir();
        $entryPath = \sprintf($entryPathFormat, $this->fixtureDir);
        $baselineFile = $this->baselineAccepting(Vulnerability::fingerprintOf('sql_injection', $entryPath, 'Critical SQL Injection'), $entryPath);

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayloadAt('src/Controller/HomeController.php'), '{"accepted": true}', ['riskLevel' => RiskLevel::Low]);
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--baseline' => $baselineFile,
            '--format' => $format,
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function respelledControllerPathsInEveryOutputFormat(): iterable
    {
        foreach (self::respelledControllerPaths() as $spelling => [$entryPathFormat]) {
            foreach (OutputFormat::cases() as $outputFormat) {
                yield \sprintf('%s, %s', $spelling, $outputFormat->value) => [$entryPathFormat, $outputFormat->value];
            }
        }
    }

    /**
     * @throws InvalidTokenUsageException
     */
    #[DataProvider('respelledControllerPaths')]
    public function test_a_baseline_entry_written_under_another_spelling_of_the_path_is_reported_suppressed_when_the_model_names_the_project_file(string $entryPathFormat): void
    {
        $this->createProjectDir();
        $entryPath = \sprintf($entryPathFormat, $this->fixtureDir);
        $entryFingerprint = Vulnerability::fingerprintOf('sql_injection', $entryPath, 'Critical SQL Injection');
        $baselineFile = $this->baselineAccepting($entryFingerprint, $entryPath);
        $reportFile = $this->fixtureDir.'/report.json';

        $this->makeCommandTester($this->criticalAttackerPayloadAt('src/Controller/HomeController.php'), '{"accepted": true}')->execute([
            'project-path' => $this->fixtureDir,
            '--baseline' => $baselineFile,
            '--format' => 'json',
            '--output' => $reportFile,
        ]);
        $commandTester = $this->makeCommandTester($this->criticalAttackerPayloadAt('src/Controller/HomeController.php'), '{"accepted": true}');
        $commandTester->execute(['project-path' => $this->fixtureDir, '--baseline' => $baselineFile, '--format' => 'sarif']);

        $report = json_decode((string) file_get_contents($reportFile), true);
        self::assertIsArray($report);
        self::assertSame(
            [[], [Vulnerability::fingerprintOf('sql_injection', 'src/Controller/HomeController.php', 'Critical SQL Injection')], [$entryFingerprint]],
            [$report['vulnerabilities'] ?? null, $report['suppressed_fingerprints'] ?? null, $report['suppressed_baseline_fingerprints'] ?? null],
        );
        self::assertSame(
            [[
                ['symfonySecurityAuditor/v1' => 'SSA-2C08A47E5035'],
                'src/Controller/HomeController.php',
                [['kind' => 'external', 'justification' => 'Accepted via audit baseline']],
            ]],
            $this->sarifResultSummaries($commandTester->getDisplay()),
        );
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_json_output_written_to_file(): void
    {
        $this->createProjectDir();
        $outputFile = $this->fixtureDir.'/report.json';

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--format' => 'json',
            '--output' => $outputFile,
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        self::assertFileExists($outputFile);
        $content = file_get_contents($outputFile);
        self::assertIsString($content);
        self::assertIsArray(json_decode($content, true));
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_exits_failure_for_critical_risk_level(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}');
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        self::assertSame(Command::FAILURE, $commandTester->getStatusCode());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_shows_caution_message_for_critical_risk_level(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}');
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        $output = $commandTester->getDisplay();
        self::assertStringContainsString('CRITICAL', $output);
        self::assertStringContainsString('vulnerabilities found', $output);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_shows_success_message_for_non_critical_project(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        $output = $commandTester->getDisplay();
        self::assertStringContainsString('Audit complete', $output);
        self::assertStringContainsString('Risk:', $output);
        self::assertStringContainsString('Vulnerabilities:', $output);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_suppresses_success_message_for_machine_readable_json(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--format' => 'json',
        ]);

        $output = $commandTester->getDisplay();
        self::assertStringNotContainsString('Audit complete', $output);
        self::assertStringNotContainsString('Risk:', $output);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_displays_title_and_pipeline_header_when_verbose(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir], ['verbosity' => OutputInterface::VERBOSITY_VERBOSE]);

        $output = $commandTester->getDisplay();
        self::assertStringContainsString('SECURITY AUDITOR', $output);
        self::assertStringContainsString('Pipeline:', $output);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_displays_running_audit_pipeline_section(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        self::assertStringContainsString('Running audit pipeline', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_exits_audit_failed_and_shows_error_for_invalid_directory(): void
    {
        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => '/nonexistent/path/that/does/not/exist']);

        self::assertSame(ExitCode::AuditFailed->value, $commandTester->getStatusCode());
        self::assertStringContainsString('[ERROR]', $commandTester->getDisplay());
        self::assertStringContainsString('Project path', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_an_invalid_project_path_is_refused_before_any_scan_or_warning(): void
    {
        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => '/nonexistent/src/Command', '--show-scanned' => true]);

        self::assertSame(ExitCode::AuditFailed->value, $commandTester->getStatusCode());
        self::assertStringContainsString('Project path "/nonexistent/src/Command" is not a valid directory', $commandTester->getDisplay());
        self::assertStringNotContainsString('No files matched', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_an_absolute_path_inside_the_project_scans_that_directory(): void
    {
        $this->createProjectDir();
        mkdir($this->fixtureDir.'/src/Entity', 0o777, true);
        file_put_contents($this->fixtureDir.'/src/Entity/User.php', '<?php class User {}');

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir, '--path' => [$this->fixtureDir.'/src/Controller'], '--show-scanned' => true]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        self::assertStringContainsString('src/Controller/HomeController.php', $commandTester->getDisplay());
        self::assertStringNotContainsString('src/Entity/User.php', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_an_absolute_path_outside_the_project_is_refused_naming_it(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir, '--path' => ['/somewhere/else'], '--show-scanned' => true]);

        self::assertSame(ExitCode::AuditFailed->value, $commandTester->getStatusCode());
        self::assertStringContainsString('The --path "/somewhere/else" lies outside the project', $commandTester->getDisplay());
        self::assertStringNotContainsString('No files matched', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_a_scan_that_matches_nothing_names_the_project_and_the_paths_it_applied(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir, '--path' => ['src/Missing', 'lib'], '--show-scanned' => true]);

        $display = preg_replace('/\s+/', ' ', $commandTester->getDisplay());
        self::assertIsString($display);
        self::assertStringContainsString('No files matched under "'.$this->fixtureDir.'" for --path src/Missing, lib.', $display);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_defaults_project_path_to_cwd_when_argument_omitted(): void
    {
        $this->createProjectDir();
        $previousCwd = getcwd();
        self::assertNotFalse($previousCwd);
        chdir($this->fixtureDir);

        try {
            $commandTester = $this->makeCommandTester('[]', '{}');
            $commandTester->execute([]);

            self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
            self::assertStringContainsString('SAFE', $commandTester->getDisplay());
        } finally {
            chdir($previousCwd);
        }
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_header_contains_resolved_cwd_when_argument_omitted(): void
    {
        $this->createProjectDir();
        $previousCwd = getcwd();
        self::assertNotFalse($previousCwd);
        chdir($this->fixtureDir);

        try {
            $commandTester = $this->makeCommandTester('[]', '{}');
            $commandTester->execute([]);

            self::assertStringContainsString($this->fixtureDir, $commandTester->getDisplay());
        } finally {
            chdir($previousCwd);
        }
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_fail_on_default_critical_does_not_fail_high_risk_project(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->highAttackerPayload(), '{"accepted": true}');
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_cli_fail_on_high_fails_a_high_risk_project(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->highAttackerPayload(), '{"accepted": true}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--fail-on' => 'high',
        ]);

        self::assertSame(Command::FAILURE, $commandTester->getStatusCode());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_configured_fail_on_high_fails_a_high_risk_project_without_a_cli_option(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->highAttackerPayload(), '{"accepted": true}', ['riskLevel' => RiskLevel::High]);
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        self::assertSame(Command::FAILURE, $commandTester->getStatusCode());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_cli_fail_on_overrides_a_stricter_configured_fail_on(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->highAttackerPayload(), '{"accepted": true}', ['riskLevel' => RiskLevel::High]);
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--fail-on' => 'critical',
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_cli_min_score_fails_a_project_the_risk_gate_lets_through(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->highAttackerPayload(), '{"accepted": true}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--min-score' => '100',
        ]);

        self::assertSame(Command::FAILURE, $commandTester->getStatusCode());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_cli_min_score_passes_when_the_score_meets_the_threshold(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->highAttackerPayload(), '{"accepted": true}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--min-score' => '1',
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    #[DataProvider('minScoresOutsideTheNormalizedRange')]
    public function test_cli_min_score_outside_the_normalized_range_still_gates_the_run_and_warns(string $minScore, int $expectedExitCode, string $expectedWarning): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->highAttackerPayload(), '{"accepted": true}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--min-score' => $minScore,
        ]);

        $display = preg_replace('/\s+/', ' ', str_replace('!', '', $commandTester->getDisplay())) ?? '';
        self::assertSame($expectedExitCode, $commandTester->getStatusCode());
        self::assertStringContainsString(\sprintf('--min-score %s %s', $minScore, $expectedWarning), $display);
        self::assertStringContainsString('Use a value from 0 to 100.', $display);
        self::assertStringContainsString('Running audit pipeline', $display);
    }

    /**
     * @return iterable<string, array{string, int, string}>
     */
    public static function minScoresOutsideTheNormalizedRange(): iterable
    {
        yield 'just below the floor never gates' => ['-1', Command::SUCCESS, 'is below 0, the lowest normalized score, so it never fails a run.'];
        yield 'far below the floor never gates' => ['-50', Command::SUCCESS, 'is below 0, the lowest normalized score, so it never fails a run.'];
        yield 'just above the ceiling always gates' => ['101', Command::FAILURE, 'is above 100, the highest normalized score, so it fails every run.'];
        yield 'far above the ceiling always gates' => ['150', Command::FAILURE, 'is above 100, the highest normalized score, so it fails every run.'];
    }

    /**
     * @throws InvalidTokenUsageException
     */
    #[DataProvider('minScoresOutsideTheNormalizedRange')]
    public function test_cli_min_score_outside_the_normalized_range_warns_on_standard_error(string $minScore, int $expectedExitCode, string $expectedWarning): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->highAttackerPayload(), '{"accepted": true}');
        $commandTester->execute(['project-path' => $this->fixtureDir, '--min-score' => $minScore], ['capture_stderr_separately' => true]);

        self::assertSame($expectedExitCode, $commandTester->getStatusCode());
        self::assertStringContainsString(\sprintf('--min-score %s %s', $minScore, $expectedWarning), preg_replace('/\s+/', ' ', str_replace('!', '', $commandTester->getErrorOutput())) ?? '');
        self::assertStringNotContainsString('--min-score', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    #[DataProvider('minScoresWithinTheNormalizedRange')]
    public function test_cli_min_score_within_the_normalized_range_runs_without_a_warning(string $minScore): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->highAttackerPayload(), '{"accepted": true}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--min-score' => $minScore,
        ]);

        self::assertStringContainsString('Running audit pipeline', $commandTester->getDisplay());
        self::assertStringNotContainsString('--min-score', $commandTester->getDisplay());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function minScoresWithinTheNormalizedRange(): iterable
    {
        yield 'the floor' => ['0'];
        yield 'a middle score' => ['50'];
        yield 'the ceiling' => ['100'];
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_excluded_type_is_dropped_from_report_and_clears_the_exit_code(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}', ['excludedTypes' => ['sql_injection']]);
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--format' => 'json',
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        $output = $commandTester->getDisplay();
        preg_match('/(\{.*\})/s', $output, $matches);
        $decoded = json_decode($matches[1] ?? '', true);
        self::assertIsArray($decoded);
        self::assertSame(0, $decoded['total_vulnerabilities']);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_included_types_allowlist_drops_unlisted_types(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}', ['includedTypes' => ['ssrf']]);
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
    }

    private function highAttackerPayload(): string
    {
        $vulns = [];
        for ($i = 1; $i <= 5; ++$i) {
            $vulns[] = [
                'type' => 'sql_injection',
                'severity' => 'high',
                'title' => \sprintf('High SQL Injection #%d', $i),
                'description' => 'Raw query with user input',
                'file_path' => \sprintf('src/Repo%d.php', $i),
                'line_start' => 1,
                'line_end' => 5,
                'vulnerable_code' => '$q',
                'attack_vector' => 'SQL injection via query param',
                'proof' => "' OR 1=1--",
                'remediation' => 'Use prepared statements',
                'confidence' => 0.95,
            ];
        }

        return (string) json_encode($vulns);
    }

    private function criticalAttackerPayloadAt(string $filePath): string
    {
        return (string) json_encode([[
            'type' => 'sql_injection',
            'severity' => 'critical',
            'title' => 'Critical SQL Injection',
            'description' => 'Raw query with user input',
            'file_path' => $filePath,
            'line_start' => 1,
            'line_end' => 5,
            'vulnerable_code' => '$q',
            'attack_vector' => 'SQL injection via query param',
            'proof' => "' OR 1=1--",
            'remediation' => 'Use prepared statements',
            'confidence' => 0.95,
        ]]);
    }

    private function baselineAccepting(string $fingerprint, string $file): string
    {
        $baselineFile = $this->fixtureDir.'/baseline.json';
        file_put_contents($baselineFile, (string) json_encode([[
            'fingerprint' => $fingerprint,
            'type' => 'sql_injection',
            'file' => $file,
            'title' => 'Critical SQL Injection',
            'added_at' => '2026-10-04',
        ]], \JSON_PRETTY_PRINT | \JSON_UNESCAPED_SLASHES));

        return $baselineFile;
    }

    /**
     * @return list<array{mixed, mixed, mixed}>
     */
    private function sarifResultSummaries(string $output): array
    {
        preg_match('/(\{.*\})/s', $output, $matches);
        $results = $this->valueAt(json_decode($matches[1] ?? '', true), 'runs', 0, 'results');
        self::assertIsArray($results);

        return array_map(
            fn (mixed $result): array => [
                $this->valueAt($result, 'partialFingerprints'),
                $this->valueAt($result, 'locations', 0, 'physicalLocation', 'artifactLocation', 'uri'),
                $this->valueAt($result, 'suppressions'),
            ],
            array_values($results),
        );
    }

    private function valueAt(mixed $node, int|string ...$keys): mixed
    {
        foreach ($keys as $key) {
            self::assertIsArray($node);
            $node = $node[$key] ?? null;
        }

        return $node;
    }

    private function criticalAttackerPayload(string $filePathFormat = 'src/Repo%d.php'): string
    {
        $vulns = [];
        for ($i = 1; $i <= 5; ++$i) {
            $vulns[] = [
                'type' => 'sql_injection',
                'severity' => 'critical',
                'title' => \sprintf('Critical SQL Injection #%d', $i),
                'description' => 'Raw query with user input',
                'file_path' => \sprintf($filePathFormat, $i),
                'line_start' => 1,
                'line_end' => 5,
                'vulnerable_code' => '$q',
                'attack_vector' => 'SQL injection via query param',
                'proof' => "' OR 1=1--",
                'remediation' => 'Use prepared statements',
                'confidence' => 0.95,
            ];
        }

        return (string) json_encode($vulns);
    }

    #[Override]
    protected function setUp(): void
    {
        $this->fixtureDir = sys_get_temp_dir().'/cmd_e2e_'.uniqid('', true);
    }

    #[Override]
    protected function tearDown(): void
    {
        (new Filesystem())->remove($this->fixtureDir);
    }

    private function createProjectDir(): void
    {
        mkdir($this->fixtureDir.'/src/Controller', 0o777, true);
        file_put_contents(
            $this->fixtureDir.'/src/Controller/HomeController.php',
            '<?php class HomeController { public function index() {} }',
        );
    }

    /**
     * @param array{secretScrubbingEnabled?: bool, configuredBaseline?: string|null, riskLevel?: RiskLevel, excludedTypes?: list<string>, includedTypes?: list<string>, maxCostUsd?: float|null} $overrides
     *
     * @throws InvalidTokenUsageException
     */
    private function makeCommandTester(string $attackerResponse, string $reviewerResponse, array $overrides = []): CommandTester
    {
        $attackerLLM = self::createStub(LLMClientInterface::class);
        $attackerLLM->method('complete')->willReturn(
            LLMResponse::of($attackerResponse, 'stub', 'end_turn', TokenUsageSnapshot::of(0, 0)),
        );

        $reviewerLLM = self::createStub(LLMClientInterface::class);
        $reviewerLLM->method('complete')->willReturn(
            LLMResponse::of($reviewerResponse, 'stub', 'end_turn', TokenUsageSnapshot::of(0, 0)),
        );

        return $this->makeCommandTesterWithLLM($attackerLLM, $reviewerLLM, $overrides);
    }

    /**
     * @param array{secretScrubbingEnabled?: bool, configuredBaseline?: string|null, riskLevel?: RiskLevel, excludedTypes?: list<string>, includedTypes?: list<string>, maxCostUsd?: float|null, pocSynthesisEnabled?: bool, fixSynthesisEnabled?: bool} $overrides
     */
    private function makeCommandTesterWithLLM(LLMClientInterface $attackerLLM, LLMClientInterface $reviewerLLM, array $overrides = []): CommandTester
    {
        $secretScrubbingEnabled = $overrides['secretScrubbingEnabled'] ?? true;
        $configuredBaseline = $overrides['configuredBaseline'] ?? null;
        $riskLevel = $overrides['riskLevel'] ?? RiskLevel::Critical;
        $excludedTypes = $overrides['excludedTypes'] ?? [];
        $includedTypes = $overrides['includedTypes'] ?? [];
        $maxCostUsd = $overrides['maxCostUsd'] ?? null;
        $pocSynthesisEnabled = $overrides['pocSynthesisEnabled'] ?? false;
        $fixSynthesisEnabled = $overrides['fixSynthesisEnabled'] ?? false;

        $progressReporterHolder = new ProgressReporterHolder(new NullLogger());
        $baselineFilePathsHolder = new BaselineFilePathsHolder();
        $auditOrchestrator = new AuditOrchestrator(
            new AttackerAgent(
                new AttackerLlmCollaborators($attackerLLM, new AttackerPromptBuilder(), new VulnerabilityFactory(new NullLogger(), Validation::createValidator(), $baselineFilePathsHolder), new NullCodeSlicer()),
                new AttackerScanCollaborators(new NullAttackerCache(), new NullStaticPreScanner(), progressReporter: $progressReporterHolder),
                new AttackerAnalysisSettings(),
                new NullLogger(),
            ),
            new ReviewerAgent(
                new ReviewerAgentCollaborators(
                    $reviewerLLM,
                    new ReviewerPromptBuilder(),
                    new NullLogger(),
                    progressReporter: $progressReporterHolder,
                ),
                new ReviewerModeConfiguration(),
            ),
            new NullLogger(),
            new AuditLoopSettings(),
            progressReporter: $progressReporterHolder,
        );
        $auditPipeline = new AuditPipeline(
            [
                new IngestionStage(new ProjectFileScanner(new NullLogger()), new NullLogger()),
                new MappingStage(new NullLogger(), new NullControllerAccessControlParser(), new NullVoterCapabilityParser(), new NullFormBindingParser(), new NullSecurityConfigParser()),
                new AuditStage($auditOrchestrator, new NullLogger()),
            ],
            new NullLogger(),
            $progressReporterHolder,
        );

        $projectFileScanner = new ProjectFileScanner(new NullLogger());
        $estimateAuditCostUseCase = new EstimateAuditCostUseCase(
            $projectFileScanner,
            new ResolvingTokenEstimator(),
            new CostCalculator(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/pricing-catalog.json')),
            new NullLogger(),
            new FileChunker(),
            new AttackerSkillRegistry(),
            'stub',
            1,
        );
        $auditCommand = new AuditCommand(
            new RunAuditUseCase($auditPipeline, new NullLogger()),
            new ReportWriter([
                new ConsoleReportRenderer(),
                new JsonReportRenderer(),
                new SarifReportRenderer(),
                new HtmlReportRenderer(),
                new MarkdownReportRenderer(),
                new JunitReportRenderer(),
                new GithubAnnotationsReportRenderer(),
                new ExecutiveSummaryReportRenderer(),
                new GithubCommentReportRenderer(),
            ], new Filesystem()),
            new AuditExitCodeResolver(),
            new AuditPresenter(new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/pricing-catalog.json')),
            $estimateAuditCostUseCase,
            new ListScannedFilesUseCase($projectFileScanner),
            $progressReporterHolder,
            new AuditedProjectPathHolder('/app'),
            new BaselineProcessor(new Baseline(), $configuredBaseline),
            new UnpricedModelBudgetGuard(
                new ModelsDevPricingProvider(new NullLogger(), __DIR__.'/Fixture/pricing-catalog.json'),
                ['stub'],
                $maxCostUsd,
            ),
            new ReviewerFeedbackHolder(),
            secretScrubbingEnabled: $secretScrubbingEnabled,
            findingTypeFilter: new FindingTypeFilter($includedTypes, $excludedTypes),
            riskLevel: $riskLevel,
            pocSynthesisEnabled: $pocSynthesisEnabled,
            fixSynthesisEnabled: $fixSynthesisEnabled,
            baselineFilePathsHolder: $baselineFilePathsHolder,
        );

        return new CommandTester($auditCommand);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_exits_with_budget_exit_code_when_audit_is_aborted_by_budget(): void
    {
        $this->createProjectDir();

        $abortingAttacker = self::createStub(LLMClientInterface::class);
        $abortingAttacker->method('complete')->willThrowException(
            BudgetExceededException::forCost(1.5, 1.0),
        );
        $abortingAttacker->method('completeWithTools')->willThrowException(
            BudgetExceededException::forCost(1.5, 1.0),
        );
        $reviewerLLM = self::createStub(LLMClientInterface::class);
        $reviewerLLM->method('complete')->willReturn(LLMResponse::of('{}', 'stub', 'end_turn', TokenUsageSnapshot::of(0, 0)));

        $commandTester = $this->makeCommandTesterWithLLM($abortingAttacker, $reviewerLLM);
        $outputFile = $this->fixtureDir.'/partial.json';
        $exitCode = $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--format' => 'json',
            '--output' => $outputFile,
        ]);

        self::assertSame(2, $exitCode);
        self::assertFileExists($outputFile);
        $decoded = json_decode((string) file_get_contents($outputFile), true);
        self::assertIsArray($decoded);
        self::assertArrayHasKey('audit_id', $decoded);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_dry_run_with_console_format_shows_success_message(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--dry-run' => true,
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        self::assertStringContainsString('Estimating audit cost', $commandTester->getDisplay());
        self::assertStringContainsString('Dry run complete', $commandTester->getDisplay());
        self::assertStringContainsString('Dry run', $commandTester->getDisplay());
        self::assertStringNotContainsString('Audit complete', $commandTester->getDisplay());
        self::assertStringNotContainsString('RISK LEVEL', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_dry_run_caveats_the_reviewer_estimate_as_a_flat_heuristic(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--dry-run' => true,
        ]);

        self::assertMatchesRegularExpression('/The reviewer figure assumes ~\\d+% of the attacker input\\./', (string) preg_replace('/[\\s\\/]+/', ' ', $commandTester->getDisplay()));
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_dry_run_warns_when_configured_model_is_unsupported(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--dry-run' => true,
        ]);

        self::assertStringContainsString('No published pricing', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_dry_run_warns_that_poc_synthesis_cost_is_not_included(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}', ['pocSynthesisEnabled' => true]);
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--dry-run' => true,
        ]);

        self::assertStringContainsString('PoC synthesis', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_dry_run_warns_that_fix_synthesis_cost_is_not_included(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}', ['fixSynthesisEnabled' => true]);
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--dry-run' => true,
        ]);

        self::assertStringContainsString('Fix synthesis', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_dry_run_does_not_warn_about_synthesis_cost_when_neither_stage_is_enabled(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--dry-run' => true,
        ]);

        self::assertStringNotContainsString('synthesis', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_a_dry_run_json_report_never_claims_the_audit_complete(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir, '--dry-run' => true, '--format' => 'json'], ['capture_stderr_separately' => true]);

        $decoded = json_decode($commandTester->getDisplay(), true);
        self::assertIsArray($decoded);
        self::assertFalse($decoded['complete'] ?? null);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_a_dry_run_console_report_never_reads_clean(): void
    {
        $this->createProjectDir();
        $reportFile = $this->fixtureDir.'/dry-run.txt';

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir, '--dry-run' => true, '--output' => $reportFile]);

        $report = (string) file_get_contents($reportFile);
        self::assertStringContainsString('Audit incomplete: none of the 1 file(s) in scope was analyzed', $report);
        self::assertStringNotContainsString('No validated vulnerabilities found', $report);
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_a_run_whose_every_llm_call_failed_fails_with_no_verdict(): void
    {
        $this->createProjectDir();
        $failingAttacker = self::createStub(LLMClientInterface::class);
        $failingAttacker->method('complete')->willThrowException(new RuntimeException('Connection reset by peer'));

        $commandTester = $this->makeCommandTesterWithLLM($failingAttacker, self::createStub(LLMClientInterface::class));

        self::assertSame(ExitCode::AuditFailed->value, $commandTester->execute(['project-path' => $this->fixtureDir]));
        self::assertStringContainsString('none of the 1 file(s) in scope could be analyzed, so the run has no verdict', (string) preg_replace('/\s+/', ' ', $commandTester->getDisplay()));
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_dry_run_model_warning_is_emitted_on_stderr_for_machine_readable_output(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(
            [
                'project-path' => $this->fixtureDir,
                '--dry-run' => true,
                '--format' => 'json',
            ],
            ['capture_stderr_separately' => true],
        );

        self::assertStringContainsString('No published pricing', $commandTester->getErrorOutput());
        self::assertStringNotContainsString('No published pricing', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_renders_progress_bar_in_decorated_console_output(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir], ['decorated' => true]);

        self::assertStringContainsString('3/3', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_renders_plain_progress_without_a_bar_in_non_decorated_output(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir], ['decorated' => false]);

        self::assertStringNotContainsString('3/3', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_streams_findings_in_non_decorated_output(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester($this->criticalAttackerPayload(), '{"accepted": true}');
        $commandTester->execute(['project-path' => $this->fixtureDir], ['decorated' => false]);

        self::assertStringContainsString('[CRITICAL] sql_injection', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_suppresses_progress_bar_in_machine_readable_stdout(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--format' => 'json',
        ]);

        self::assertStringNotContainsString('3/3', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_shows_audit_iteration_progress_in_decorated_console_output(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir], ['decorated' => true]);

        self::assertStringContainsString('audit · iteration 1/3', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_shows_audit_iteration_progress_in_non_decorated_output(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir], ['decorated' => false]);

        self::assertStringContainsString('Iteration 1/3', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_shows_long_run_notice_in_console_format(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        self::assertStringContainsString('20+ on large projects', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_command_suppresses_long_run_notice_in_machine_readable_stdout(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--format' => 'json',
        ]);

        self::assertStringNotContainsString('20+ minutes', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_dry_run_with_machine_readable_json_format_suppresses_success_message(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--dry-run' => true,
            '--format' => 'json',
        ]);

        self::assertSame(Command::SUCCESS, $commandTester->getStatusCode());
        self::assertStringNotContainsString('Audit complete', $commandTester->getDisplay());
        self::assertStringNotContainsString('Risk:', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_budget_aborted_command_renders_error_message_to_display(): void
    {
        $this->createProjectDir();

        $abortingAttacker = self::createStub(LLMClientInterface::class);
        $abortingAttacker->method('complete')->willThrowException(
            BudgetExceededException::forCost(1.5, 1.0),
        );
        $abortingAttacker->method('completeWithTools')->willThrowException(
            BudgetExceededException::forCost(1.5, 1.0),
        );
        $reviewerLLM = self::createStub(LLMClientInterface::class);
        $reviewerLLM->method('complete')->willReturn(LLMResponse::of('{}', 'stub', 'end_turn', TokenUsageSnapshot::of(0, 0)));

        $commandTester = $this->makeCommandTesterWithLLM($abortingAttacker, $reviewerLLM);
        $commandTester->execute(['project-path' => $this->fixtureDir]);

        self::assertStringContainsString('[ERROR]', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_budget_aborted_command_with_machine_readable_stdout_keeps_the_document_valid(): void
    {
        $this->createProjectDir();

        $abortingAttacker = self::createStub(LLMClientInterface::class);
        $abortingAttacker->method('complete')->willThrowException(
            BudgetExceededException::forCost(1.5, 1.0),
        );
        $abortingAttacker->method('completeWithTools')->willThrowException(
            BudgetExceededException::forCost(1.5, 1.0),
        );
        $reviewerLLM = self::createStub(LLMClientInterface::class);
        $reviewerLLM->method('complete')->willReturn(LLMResponse::of('{}', 'stub', 'end_turn', TokenUsageSnapshot::of(0, 0)));

        $commandTester = $this->makeCommandTesterWithLLM($abortingAttacker, $reviewerLLM);
        $commandTester->execute(
            ['project-path' => $this->fixtureDir, '--format' => 'json'],
            ['capture_stderr_separately' => true],
        );

        self::assertSame(ExitCode::BudgetAborted->value, $commandTester->getStatusCode());
        json_decode($commandTester->getDisplay(), true, flags: \JSON_THROW_ON_ERROR);
        self::assertStringContainsString('[ERROR]', $commandTester->getErrorOutput());
        self::assertStringNotContainsString('[ERROR]', $commandTester->getDisplay());
    }

    public function test_dry_run_emits_estimated_cost_without_invoking_llm(): void
    {
        $this->createProjectDir();
        mkdir($this->fixtureDir.'/src/Controller', 0o777, true);
        file_put_contents($this->fixtureDir.'/src/Controller/UserController.php', '<?php class UserController { public function indexAction() {} }');

        $throwingLLM = new class implements LLMClientInterface {
            #[Override]
            public function complete(string $systemPrompt, string $userMessage): LLMResponse
            {
                throw new RuntimeException('platform must not be invoked during --dry-run');
            }

            #[Override]
            public function completeWithTools(
                string $systemPrompt,
                string $userMessage,
                ToolRegistry $toolRegistry,
                int $maxToolIterations,
            ): LLMResponse {
                throw new RuntimeException('platform must not be invoked during --dry-run');
            }

            #[Override]
            public function model(): string
            {
                return 'stub';
            }
        };

        $commandTester = $this->makeCommandTesterWithLLM($throwingLLM, $throwingLLM);

        $exitCode = $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--dry-run' => true,
            '--format' => 'json',
            '--output' => $this->fixtureDir.'/report.json',
        ]);

        self::assertSame(Command::SUCCESS, $exitCode);
        $reportPath = $this->fixtureDir.'/report.json';
        self::assertFileExists($reportPath);
        $decoded = json_decode((string) file_get_contents($reportPath), true, flags: \JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertArrayHasKey('cost', $decoded);
        $cost = $decoded['cost'];
        self::assertIsArray($cost);
        self::assertGreaterThan(0, $cost['input_tokens']);
        self::assertGreaterThan(0, $cost['output_tokens']);
        self::assertSame('stub', $cost['primary_model']);
    }

    public function test_dry_run_with_console_format_still_writes_to_the_requested_output_file(): void
    {
        $this->createProjectDir();
        mkdir($this->fixtureDir.'/src/Controller', 0o777, true);
        file_put_contents($this->fixtureDir.'/src/Controller/UserController.php', '<?php class UserController { public function indexAction() {} }');

        $throwingLLM = new class implements LLMClientInterface {
            #[Override]
            public function complete(string $systemPrompt, string $userMessage): LLMResponse
            {
                throw new RuntimeException('platform must not be invoked during --dry-run');
            }

            #[Override]
            public function completeWithTools(
                string $systemPrompt,
                string $userMessage,
                ToolRegistry $toolRegistry,
                int $maxToolIterations,
            ): LLMResponse {
                throw new RuntimeException('platform must not be invoked during --dry-run');
            }

            #[Override]
            public function model(): string
            {
                return 'stub';
            }
        };

        $commandTester = $this->makeCommandTesterWithLLM($throwingLLM, $throwingLLM);

        $reportPath = $this->fixtureDir.'/report.txt';
        $exitCode = $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--dry-run' => true,
            '--output' => $reportPath,
        ]);

        self::assertSame(Command::SUCCESS, $exitCode);
        self::assertFileExists($reportPath);
    }

    public function test_show_scanned_lists_files_and_exits_success_without_invoking_llm(): void
    {
        $this->createProjectDir();

        $llmClient = $this->throwingLLMClient();
        $commandTester = $this->makeCommandTesterWithLLM($llmClient, $llmClient);
        $exitCode = $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--show-scanned' => true,
        ]);

        self::assertSame(Command::SUCCESS, $exitCode);
        $display = $commandTester->getDisplay();
        self::assertStringContainsString('Scanned files', $display);
        self::assertStringContainsString('HomeController.php', $display);
        self::assertStringContainsString('file(s) in scope', $display);
        self::assertStringNotContainsString('Running audit pipeline', $display);
    }

    public function test_show_scanned_alone_creates_no_directory_for_the_report_it_does_not_write(): void
    {
        $this->createProjectDir();
        $reportDirectory = $this->fixtureDir.'/reports';

        $llmClient = $this->throwingLLMClient();
        $commandTester = $this->makeCommandTesterWithLLM($llmClient, $llmClient);
        $exitCode = $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--show-scanned' => true,
            '--output' => $reportDirectory.'/report.json',
        ]);

        self::assertSame(Command::SUCCESS, $exitCode);
        self::assertDirectoryDoesNotExist($reportDirectory);
    }

    public function test_show_scanned_with_dry_run_still_writes_the_report_it_estimates(): void
    {
        $this->createProjectDir();
        $reportPath = $this->fixtureDir.'/reports/report.json';

        $llmClient = $this->throwingLLMClient();
        $commandTester = $this->makeCommandTesterWithLLM($llmClient, $llmClient);
        $exitCode = $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--show-scanned' => true,
            '--dry-run' => true,
            '--format' => 'json',
            '--output' => $reportPath,
        ]);

        self::assertSame(Command::SUCCESS, $exitCode);
        self::assertFileExists($reportPath);
    }

    public function test_show_scanned_honors_the_path_filter(): void
    {
        $this->createProjectDir();

        $llmClient = $this->throwingLLMClient();
        $commandTester = $this->makeCommandTesterWithLLM($llmClient, $llmClient);
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--show-scanned' => true,
            '--path' => ['nonexistent'],
        ]);

        self::assertStringContainsString('No files matched', $commandTester->getDisplay());
    }

    public function test_show_scanned_keeps_machine_readable_stdout_parseable(): void
    {
        $this->createProjectDir();

        $llmClient = $this->throwingLLMClient();
        $commandTester = $this->makeCommandTesterWithLLM($llmClient, $llmClient);
        $exitCode = $commandTester->execute(
            [
                'project-path' => $this->fixtureDir,
                '--show-scanned' => true,
                '--dry-run' => true,
                '--format' => 'json',
            ],
            ['capture_stderr_separately' => true],
        );

        self::assertSame(Command::SUCCESS, $exitCode);
        self::assertIsArray(json_decode($commandTester->getDisplay(), true));
        self::assertStringContainsString('file(s) in scope', $commandTester->getErrorOutput());
    }

    public function test_show_scanned_with_dry_run_lists_files_before_the_cost_estimate(): void
    {
        $this->createProjectDir();

        $llmClient = $this->throwingLLMClient();
        $commandTester = $this->makeCommandTesterWithLLM($llmClient, $llmClient);
        $exitCode = $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--show-scanned' => true,
            '--dry-run' => true,
        ]);

        self::assertSame(Command::SUCCESS, $exitCode);
        $display = $commandTester->getDisplay();
        $scannedPosition = mb_strpos($display, 'file(s) in scope');
        $dryRunPosition = mb_strpos($display, 'Dry run complete');
        self::assertIsInt($scannedPosition);
        self::assertIsInt($dryRunPosition);
        self::assertLessThan($dryRunPosition, $scannedPosition);
    }

    public function test_show_scanned_with_dry_run_omits_the_show_scanned_tip(): void
    {
        $this->createProjectDir();

        $llmClient = $this->throwingLLMClient();
        $commandTester = $this->makeCommandTesterWithLLM($llmClient, $llmClient);
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--show-scanned' => true,
            '--dry-run' => true,
        ]);

        self::assertStringNotContainsString('Tip: run with --show-scanned', $commandTester->getDisplay());
    }

    /**
     * @throws InvalidTokenUsageException
     */
    public function test_dry_run_alone_emits_the_show_scanned_tip(): void
    {
        $this->createProjectDir();

        $commandTester = $this->makeCommandTester('[]', '{}');
        $commandTester->execute([
            'project-path' => $this->fixtureDir,
            '--dry-run' => true,
        ]);

        self::assertStringContainsString('Tip: run with --show-scanned', $commandTester->getDisplay());
    }

    private function throwingLLMClient(): LLMClientInterface
    {
        return new class implements LLMClientInterface {
            #[Override]
            public function complete(string $systemPrompt, string $userMessage): LLMResponse
            {
                throw new RuntimeException('the LLM platform must not be invoked for --show-scanned');
            }

            #[Override]
            public function completeWithTools(
                string $systemPrompt,
                string $userMessage,
                ToolRegistry $toolRegistry,
                int $maxToolIterations,
            ): LLMResponse {
                throw new RuntimeException('the LLM platform must not be invoked for --show-scanned');
            }

            #[Override]
            public function model(): string
            {
                return 'stub';
            }
        };
    }
}
