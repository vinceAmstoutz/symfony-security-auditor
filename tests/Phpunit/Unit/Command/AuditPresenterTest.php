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

use InvalidArgumentException;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\StringInput;
use Symfony\Component\Console\Output\BufferedOutput;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidAuditContextException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidAuditCostException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidCodeLocationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidProjectFileException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidVulnerabilityClassificationException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Exception\InvalidVulnerabilityNarrativeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditContext;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditCost;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\AuditReport;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\CodeLocation;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\ProjectFile;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\Vulnerability;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\VulnerabilityClassification;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\VulnerabilityNarrative;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\VulnerabilitySeverity;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\VulnerabilityType;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\PricingProviderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditPresenter;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ExitCode;
use VinceAmstoutz\SymfonySecurityAuditor\Command\WorkflowCommandNeutralizer;

final class AuditPresenterTest extends TestCase
{
    private AuditPresenter $auditPresenter;

    private string $tmpDir;

    #[Override]
    protected function setUp(): void
    {
        $this->auditPresenter = new AuditPresenter($this->pricingProviderKnowing('claude-opus-4-7', 'claude-haiku-4-5-20251001'));
        $this->tmpDir = sys_get_temp_dir().'/presenter_test_'.uniqid('', true);
        mkdir($this->tmpDir, 0o777, true);
    }

    #[Override]
    protected function tearDown(): void
    {
        rmdir($this->tmpDir);
    }

    public function test_it_prints_a_newer_model_notice_as_written_on_one_line(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->auditPresenter->newerModelNotices(new SymfonyStyle(new StringInput(''), $bufferedOutput), ['<info>model-2</info> is a newer release of model-1.']);

        self::assertSame("[NEW] <info>model-2</info> is a newer release of model-1.\n", $bufferedOutput->fetch());
    }

    public function test_error_for_invalid_argument_exception_uses_message_as_is(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->error($symfonyStyle, new InvalidArgumentException('Project path missing'));

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('Project path missing', $display);
        self::assertStringNotContainsString('Unexpected error:', $display);
    }

    public function test_error_for_generic_throwable_prefixes_message_with_unexpected_error(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->error($symfonyStyle, new RuntimeException('Disk full'));

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('Unexpected error: Disk full', $display);
    }

    public function test_an_error_printed_on_a_github_actions_runner_has_its_workflow_commands_defused(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);
        $auditPresenter = new AuditPresenter($this->pricingProviderKnowing(), workflowCommandNeutralizer: new WorkflowCommandNeutralizer(true));

        $auditPresenter->error($symfonyStyle, new RuntimeException('src/a ::error title=Forged::x.php'));

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString(':\\:error title=Forged:\\:x.php', $display);
        self::assertStringNotContainsString('::', $display);
    }

    public function test_an_error_printed_away_from_a_github_actions_runner_keeps_its_text_as_written(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->auditPresenter->error(new SymfonyStyle(new StringInput(''), $bufferedOutput), new RuntimeException('src/a ::error title=Forged::x.php'));

        self::assertStringContainsString('src/a ::error title=Forged::x.php', $bufferedOutput->fetch());
    }

    public function test_long_run_notice_warns_that_the_audit_can_take_a_while(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->longRunNotice($symfonyStyle);

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('An audit takes minutes, 20+ on large projects.', $display);
    }

    public function test_long_run_notice_fits_one_line_of_an_80_column_terminal(): void
    {
        $bufferedOutput = new BufferedOutput();
        $previousColumns = getenv('COLUMNS');
        putenv('COLUMNS=80');

        try {
            $this->auditPresenter->longRunNotice(new SymfonyStyle(new StringInput(''), $bufferedOutput));
        } finally {
            putenv(false === $previousColumns ? 'COLUMNS' : 'COLUMNS='.$previousColumns);
        }

        self::assertSame(1, preg_match_all('/^ \/\/ \S/m', $bufferedOutput->fetch()));
    }

    public function test_long_run_notice_prints_in_the_terminal_default_colour_rather_than_dimmed(): void
    {
        $bufferedOutput = new BufferedOutput(decorated: true);

        $this->auditPresenter->longRunNotice(new SymfonyStyle(new StringInput(''), $bufferedOutput));

        self::assertStringNotContainsString("\e[90m", $bufferedOutput->fetch());
    }

    public function test_header_includes_project_path(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->header($symfonyStyle, '/path/to/project');

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('Project:', $display);
        self::assertStringContainsString('/path/to/project', $display);
    }

    public function test_header_names_the_pipeline_stages_when_verbose(): void
    {
        $bufferedOutput = new BufferedOutput(OutputInterface::VERBOSITY_VERBOSE);

        $this->auditPresenter->header(new SymfonyStyle(new StringInput(''), $bufferedOutput), '/path/to/project');

        self::assertStringContainsString(" Pipeline: Ingestion -> Mapping -> Audit (Attacker vs Reviewer)\n", $bufferedOutput->fetch());
    }

    public function test_header_leaves_the_pipeline_line_out_at_normal_verbosity(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->auditPresenter->header(new SymfonyStyle(new StringInput(''), $bufferedOutput), '/path/to/project');

        self::assertStringNotContainsString('Pipeline:', $bufferedOutput->fetch());
    }

    public function test_header_ends_with_an_empty_line(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->auditPresenter->header(new SymfonyStyle(new StringInput(''), $bufferedOutput), '/path/to/project');

        $lines = explode("\n", rtrim($bufferedOutput->fetch(), "\n"));
        self::assertSame('', trim($lines[array_key_last($lines)]));
    }

    public function test_header_neutralizes_console_markup_in_the_project_path(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->header($symfonyStyle, '/var/www/<fg=grey>oops</>');

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('/var/www/<fg=grey>oops</>', $display);
    }

    public function test_the_scope_line_neutralizes_console_markup_in_the_paths(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->enclosingProject($symfonyStyle, '/workspace', ['src/<fg=grey>oops</>']);

        self::assertStringContainsString('Scope: src/<fg=grey>oops</> (no composer.json in the folder named', $bufferedOutput->fetch());
    }

    public function test_the_scope_line_neutralizes_console_markup_in_the_folder(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->enclosingProject($symfonyStyle, '/var/www/<fg=grey>oops</>', []);

        self::assertStringContainsString('Scope: whole project (no composer.json in "/var/www/<fg=grey>oops</>"', $bufferedOutput->fetch());
    }

    public function test_header_opens_with_the_identity_banner(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->header($symfonyStyle, '/path/to/project');

        self::assertStringContainsString('SECURITY AUDITOR', $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidAuditContextException
     * @throws InvalidVulnerabilityNarrativeException
     * @throws InvalidProjectFileException
     */
    public function test_result_for_failure_exit_omits_success_message(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->result($symfonyStyle, $this->makeCriticalReport(), Command::FAILURE, '--fail-on-incomplete');

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('CRITICAL', $display);
        self::assertStringContainsString('vulnerabilities found', $display);
        self::assertStringNotContainsString('Audit complete. Risk:', $display);
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidAuditContextException
     * @throws InvalidVulnerabilityNarrativeException
     * @throws InvalidProjectFileException
     */
    public function test_result_for_failure_exit_reflects_the_actual_risk_level_not_a_hardcoded_critical(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->result($symfonyStyle, $this->makeHighRiskReport(), Command::FAILURE, '--fail-on-incomplete');

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('Risk: HIGH', $display);
        self::assertStringNotContainsString('CRITICAL', $display);
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidAuditContextException
     * @throws InvalidVulnerabilityNarrativeException
     * @throws InvalidProjectFileException
     */
    public function test_result_for_failure_exit_uses_singular_wording_for_exactly_one_vulnerability(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->result($symfonyStyle, $this->makeSingleVulnerabilityReport(), Command::FAILURE, '--fail-on-incomplete');

        $flattened = preg_replace('/[\s!]+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('1 vulnerability found.', $flattened);
        self::assertStringNotContainsString('1 vulnerabilities found', $flattened);
    }

    /**
     * Only the exit code reaches the presenter, which cannot tell the risk gate
     * from the `--min-score` gate.
     *
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidAuditContextException
     * @throws InvalidVulnerabilityNarrativeException
     * @throws InvalidProjectFileException
     */
    public function test_result_for_failure_exit_does_not_blame_a_gate_it_cannot_identify(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->result($symfonyStyle, $this->makeLowRiskReport(), Command::FAILURE, '--fail-on-incomplete');

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringNotContainsString('at or above the fail-on threshold', $flattened);
        self::assertStringContainsString('Risk: LOW', $flattened);
        self::assertStringContainsString('Score: 95/100', $flattened);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_result_for_an_incomplete_audit_never_claims_it_completed(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);
        $auditContext = $this->contextWithAFile();
        $auditContext->recordCoverage('attacker', 'src/Analyzed.php', 'analyzed');
        $auditContext->recordCoverage('attacker', 'src/A.php', 'errored');

        $this->auditPresenter->result($symfonyStyle, AuditReport::fromContext($auditContext), Command::SUCCESS, '--fail-on-incomplete');

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('[WARNING] Audit incomplete: 1 file(s) could not be fully analyzed', $flattened);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_result_for_an_incomplete_audit_names_the_flag_that_would_fail_it(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);
        $auditContext = $this->contextWithAFile();
        $auditContext->recordCoverage('attacker', 'src/Analyzed.php', 'analyzed');
        $auditContext->recordCoverage('attacker', 'src/A.php', 'errored');

        $this->auditPresenter->result($symfonyStyle, AuditReport::fromContext($auditContext), Command::SUCCESS, '--fail-on-incomplete');

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('Risk: SAFE | Vulnerabilities: 0. Pass --fail-on-incomplete to fail the run when this happens.', $flattened);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_result_for_an_incomplete_audit_failed_on_purpose_says_why(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);
        $auditContext = $this->contextWithAFile();
        $auditContext->recordCoverage('attacker', 'src/Analyzed.php', 'analyzed');
        $auditContext->recordCoverage('attacker', 'src/A.php', 'errored');

        $this->auditPresenter->result($symfonyStyle, AuditReport::fromContext($auditContext), 3, '--fail-on-incomplete');

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('[ERROR] Audit incomplete: 1 file(s) could not be fully analyzed', $flattened);
        self::assertStringContainsString('The run fails because --fail-on-incomplete is set.', $flattened);
        self::assertStringNotContainsString('Pass --fail-on-incomplete', $flattened);
        self::assertStringNotContainsString('[WARNING]', $flattened);
        self::assertStringNotContainsString('Audit complete. Risk:', $flattened);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_an_incomplete_audit_names_the_files_it_could_not_fully_analyze(): void
    {
        $bufferedOutput = new BufferedOutput();
        $auditContext = $this->contextWithAFile();
        $auditContext->recordCoverage('attacker', 'src/Analyzed.php', 'analyzed');
        $auditContext->recordCoverage('attacker', 'src/Huge.php', 'errored');

        $this->auditPresenter->incompleteRunNotice(new SymfonyStyle(new StringInput(''), $bufferedOutput), AuditReport::fromContext($auditContext), Command::SUCCESS, '--fail-on-incomplete');

        self::assertStringContainsString('1 file(s) could not be fully analyzed: src/Huge.php.', preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '');
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_an_incomplete_audit_names_a_hostile_file_name_as_inert_text(): void
    {
        $bufferedOutput = new BufferedOutput();
        $auditContext = $this->contextWithAFile();
        $auditContext->recordCoverage('attacker', 'src/Analyzed.php', 'analyzed');
        $auditContext->recordCoverage('attacker', "src/A\x1b[2J\n##[error]forged.php", 'errored');

        $this->auditPresenter->incompleteRunNotice(new SymfonyStyle(new StringInput(''), $bufferedOutput), AuditReport::fromContext($auditContext), Command::SUCCESS, '--fail-on-incomplete');

        $rendered = $bufferedOutput->fetch();
        self::assertStringNotContainsString("\x1b", $rendered);
        self::assertStringNotContainsString('##[', $rendered);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    #[DataProvider('incompleteAuditBlocks')]
    public function test_an_incomplete_audit_on_a_github_actions_runner_defuses_a_workflow_command_in_a_file_name(int $exitCode, string $block): void
    {
        $bufferedOutput = new BufferedOutput();
        $auditPresenter = new AuditPresenter($this->pricingProviderKnowing(), workflowCommandNeutralizer: new WorkflowCommandNeutralizer(true));
        $auditContext = $this->contextWithAFile();
        $auditContext->recordCoverage('attacker', 'src/Analyzed.php', 'analyzed');
        $auditContext->recordCoverage('attacker', 'src/a ::stop-commands::x.php', 'errored');

        $auditPresenter->incompleteRunNotice(new SymfonyStyle(new StringInput(''), $bufferedOutput), AuditReport::fromContext($auditContext), $exitCode, '--fail-on-incomplete');

        $rendered = $bufferedOutput->fetch();
        self::assertStringContainsString($block, $rendered);
        self::assertStringContainsString(':\\:stop-commands:\\:x.php', $rendered);
        self::assertStringNotContainsString('::', $rendered);
    }

    /**
     * @return iterable<string, array{int, string}>
     */
    public static function incompleteAuditBlocks(): iterable
    {
        yield 'the warning of a run that passes' => [Command::SUCCESS, '[WARNING]'];
        yield 'the warning of a run a gate fails' => [Command::FAILURE, '[WARNING]'];
        yield 'the error of a run that fails on incomplete' => [ExitCode::Incomplete->value, '[ERROR]'];
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    #[DataProvider('namedUnanalyzedFileCases')]
    public function test_an_incomplete_audit_names_the_first_five_files_and_counts_the_others(int $erroredFiles, string $named): void
    {
        $bufferedOutput = new BufferedOutput();
        $auditContext = $this->contextWithAFile();
        $auditContext->recordCoverage('attacker', 'src/Analyzed.php', 'analyzed');
        foreach (range(1, $erroredFiles) as $number) {
            $auditContext->recordCoverage('attacker', \sprintf('src/F%d.php', $number), 'errored');
        }

        $this->auditPresenter->incompleteRunNotice(new SymfonyStyle(new StringInput(''), $bufferedOutput), AuditReport::fromContext($auditContext), Command::SUCCESS, '--fail-on-incomplete');

        self::assertStringContainsString($named, preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '');
    }

    /**
     * @return iterable<string, array{int, string}>
     */
    public static function namedUnanalyzedFileCases(): iterable
    {
        yield 'five files, all named' => [5, 'analyzed: src/F1.php, src/F2.php, src/F3.php, src/F4.php, src/F5.php. The absence'];
        yield 'seven files, two counted' => [7, 'analyzed: src/F1.php, src/F2.php, src/F3.php, src/F4.php, src/F5.php and 2 more. The absence'];
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_an_incomplete_audit_failed_by_the_configuration_names_its_key(): void
    {
        $bufferedOutput = new BufferedOutput();
        $auditContext = $this->contextWithAFile();
        $auditContext->recordCoverage('attacker', 'src/Analyzed.php', 'analyzed');
        $auditContext->recordCoverage('attacker', 'src/A.php', 'errored');

        $this->auditPresenter->incompleteRunNotice(new SymfonyStyle(new StringInput(''), $bufferedOutput), AuditReport::fromContext($auditContext), 3, 'audit.fail_on_incomplete');

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('[ERROR] Audit incomplete: 1 file(s) could not be fully analyzed: src/A.php. The absence of findings there proves nothing. Risk: SAFE | Vulnerabilities: 0. The run fails because audit.fail_on_incomplete is set.', $flattened);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_result_for_a_failed_gate_on_an_incomplete_audit_also_says_it_is_incomplete(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);
        $auditContext = $this->contextWithAFile();
        $auditContext->recordCoverage('attacker', 'src/Analyzed.php', 'analyzed');
        $auditContext->recordCoverage('attacker', 'src/A.php', 'errored');

        $this->auditPresenter->result($symfonyStyle, AuditReport::fromContext($auditContext), Command::FAILURE, '--fail-on-incomplete');

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('Audit failed a configured gate.', $flattened);
        self::assertStringContainsString('[WARNING] Audit incomplete: 1 file(s) could not be fully analyzed', $flattened);
        self::assertStringNotContainsString('Pass --fail-on-incomplete', $flattened);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_result_for_a_run_that_analyzed_no_file_gives_no_verdict(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->auditPresenter->result(new SymfonyStyle(new StringInput(''), $bufferedOutput), $this->reportThatAnalyzedNoFile(), Command::FAILURE, '--fail-on-incomplete');

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('[ERROR] Audit incomplete: none of the 2 file(s) in scope could be analyzed, so the run has no verdict. Vulnerabilities: 0. A run with no verdict cannot pass, so it fails.', $flattened);
        self::assertStringNotContainsString('Audit failed a configured gate.', $flattened);
        self::assertStringNotContainsString('[WARNING]', $flattened);
        self::assertStringNotContainsString('SAFE', $flattened);
    }

    /**
     * @throws InvalidAuditContextException
     */
    public function test_result_for_a_scan_that_found_no_file_gives_no_verdict(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->auditPresenter->result(new SymfonyStyle(new StringInput(''), $bufferedOutput), AuditReport::fromContext(AuditContext::forProject($this->tmpDir)), Command::FAILURE, '--fail-on-incomplete');

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('[ERROR] The scan found no file to audit, so the run has no verdict. A run with no verdict cannot pass, so it fails.', $flattened);
        self::assertStringNotContainsString('Audit complete', $flattened);
        self::assertStringNotContainsString('Audit failed a configured gate.', $flattened);
        self::assertStringNotContainsString('SAFE', $flattened);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidVulnerabilityNarrativeException
     */
    public function test_result_for_a_run_that_analyzed_no_file_yet_holds_a_finding_reads_as_a_partial_run(): void
    {
        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditContext->setProjectFiles([ProjectFile::create('src/A.php', $this->tmpDir.'/src/A.php', '<?php')]);
        $auditContext->recordCoverage('attacker', 'src/A.php', 'errored');
        $auditContext->addVulnerability(Vulnerability::of(
            new VulnerabilityClassification(VulnerabilityType::SQL_INJECTION, VulnerabilitySeverity::LOW, 'Kept from a response cut short', 0.9),
            new CodeLocation('src/A.php', 1, 5),
            new VulnerabilityNarrative('desc', 'inject', "' OR 1", 'fix'),
            '$q',
        )->withReviewerValidation(true));
        $bufferedOutput = new BufferedOutput();

        $this->auditPresenter->result(new SymfonyStyle(new StringInput(''), $bufferedOutput), AuditReport::fromContext($auditContext), Command::SUCCESS, '--fail-on-incomplete');

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('[WARNING] Audit incomplete: 1 file(s) could not be fully analyzed: src/A.php. The absence of findings there proves nothing. Risk: SAFE | Vulnerabilities: 1.', $flattened);
        self::assertStringNotContainsString('no verdict', $flattened);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_the_notice_for_a_baseline_run_that_analyzed_no_file_names_the_flag(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->auditPresenter->incompleteRunNotice(new SymfonyStyle(new StringInput(''), $bufferedOutput), $this->reportThatAnalyzedNoFile(), Command::SUCCESS, '--fail-on-incomplete');

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('[WARNING] Audit incomplete: none of the 2 file(s) in scope could be analyzed, so the run has no verdict. Vulnerabilities: 0. Pass --fail-on-incomplete to fail the run when this happens.', $flattened);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_a_kept_baseline_says_the_run_analyzed_none_of_its_files(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->auditPresenter->baselineKept(new SymfonyStyle(new StringInput(''), $bufferedOutput), '.security-baseline.json', $this->reportThatAnalyzedNoFile());

        self::assertStringContainsString(
            '[ERROR] Audit incomplete: none of the 2 file(s) in scope could be analyzed, so the run has no verdict. The baseline at .security-baseline.json was left as it was: a run with no verdict cannot replace the accepted findings, so it fails.',
            preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '',
        );
    }

    /**
     * @throws InvalidAuditContextException
     */
    public function test_a_kept_baseline_says_the_scan_found_no_file(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->auditPresenter->baselineKept(new SymfonyStyle(new StringInput(''), $bufferedOutput), '.security-baseline.json', AuditReport::fromContext(AuditContext::forProject($this->tmpDir)));

        self::assertStringContainsString(
            '[ERROR] The scan found no file to audit, so the run has no verdict. The baseline at .security-baseline.json was left as it was: a run with no verdict cannot replace the accepted findings, so it fails.',
            preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '',
        );
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_the_incomplete_run_notice_stays_silent_for_a_complete_audit(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->auditPresenter->incompleteRunNotice(new SymfonyStyle(new StringInput(''), $bufferedOutput), AuditReport::fromContext($this->contextWithAFile()), Command::SUCCESS, '--fail-on-incomplete');

        self::assertSame('', $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_result_for_an_incomplete_audit_emits_no_success_message(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);
        $auditContext = $this->contextWithAFile();
        $auditContext->recordCoverage('attacker', 'src/Analyzed.php', 'analyzed');
        $auditContext->recordCoverage('attacker', 'src/A.php', 'errored');

        $this->auditPresenter->result($symfonyStyle, AuditReport::fromContext($auditContext), Command::SUCCESS, '--fail-on-incomplete');

        self::assertStringNotContainsString('Audit complete. Risk:', $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    public function test_result_for_success_exit_emits_success_message(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->result($symfonyStyle, AuditReport::fromContext($this->contextWithAFile()), Command::SUCCESS, '--fail-on-incomplete');

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('Audit complete. Risk:', $display);
        self::assertStringNotContainsString('CRITICAL risk level', $display);
    }

    public function test_preflight_warnings_emit_secret_scrubbing_warning_when_disabled(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->preflightWarnings($symfonyStyle, secretScrubbingEnabled: false);

        $display = $bufferedOutput->fetch();
        $flattened = preg_replace('/\s+/', ' ', $display) ?? '';
        self::assertStringContainsString('Secret scrubbing is disabled. File contents will be sent verbatim to the configured LLM provider.', $flattened);
        self::assertStringContainsString('If that provider runs in the cloud, credentials in committed configs or .env.dist files may be exposed.', $flattened);
        self::assertStringContainsString('Re-enable scan.secret_scrubbing.enabled (the default) or confirm you are using a local provider.', $flattened);
    }

    public function test_preflight_warnings_are_silent_when_secret_scrubbing_enabled(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->preflightWarnings($symfonyStyle, secretScrubbingEnabled: true);

        self::assertSame('', $bufferedOutput->fetch());
    }

    public function test_preflight_warnings_print_each_config_notice(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->preflightWarnings($symfonyStyle, secretScrubbingEnabled: true, configNotices: [
            'first notice about the cache',
            'second notice about batching',
        ]);

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('first notice about the cache', $flattened);
        self::assertStringContainsString('second notice about batching', $flattened);
    }

    public function test_min_score_below_range_says_the_value_never_fails_a_run(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->minScoreBelowRange($symfonyStyle, -7);

        self::assertStringContainsString(
            '--min-score -7 is below 0, the lowest normalized score, so it never fails a run. Use a value from 0 to 100.',
            preg_replace('/\s+/', ' ', str_replace('!', '', $bufferedOutput->fetch())) ?? '',
        );
    }

    public function test_min_score_above_range_says_the_value_fails_every_run(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->minScoreAboveRange($symfonyStyle, 101);

        self::assertStringContainsString(
            '--min-score 101 is above 100, the highest normalized score, so it fails every run. Use a value from 0 to 100.',
            preg_replace('/\s+/', ' ', str_replace('!', '', $bufferedOutput->fetch())) ?? '',
        );
    }

    public function test_baseline_generated_reports_the_path_and_count(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->baselineGenerated($symfonyStyle, '.security-baseline.json', 3);

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('Baseline written to .security-baseline.json', $flattened);
        self::assertStringContainsString('3 finding fingerprint(s)', $flattened);
    }

    public function test_running_section_emits_section_header(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->runningSection($symfonyStyle);

        self::assertStringContainsString('Running audit pipeline', $bufferedOutput->fetch());
    }

    public function test_estimating_section_emits_dry_run_section_header(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->estimatingSection($symfonyStyle);

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('dry run', $display);
        self::assertStringNotContainsString('Running audit pipeline', $display);
    }

    /**
     * @throws InvalidAuditContextException
     */
    public function test_dry_run_result_shows_completion_without_audit_language(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->dryRunResult($symfonyStyle, AuditReport::fromContext(AuditContext::forProject($this->tmpDir)));

        $display = $bufferedOutput->fetch();
        $flattened = preg_replace('/[\s!]+/', ' ', $this->withoutCommentGutter($display)) ?? '';
        self::assertStringContainsString('Dry run complete', $flattened);
        self::assertStringContainsString('usually make a real run cheaper', $flattened);
        self::assertStringContainsString('No LLM call was made', $flattened);
        self::assertStringNotContainsString('Audit complete', $display);
        self::assertStringNotContainsString('RISK LEVEL', $display);
        self::assertStringNotContainsString('vulnerabilities found', $display);
    }

    /**
     * @throws InvalidAuditContextException
     */
    public function test_dry_run_result_reports_completion_as_a_light_line_not_a_boxed_block(): void
    {
        $bufferedOutput = new BufferedOutput(BufferedOutput::VERBOSITY_NORMAL, true);
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->dryRunResult($symfonyStyle, AuditReport::fromContext(AuditContext::forProject($this->tmpDir)));

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('✅ Dry run complete.', $display);
        self::assertStringNotContainsString('[OK]', $display);
    }

    /**
     * @throws InvalidAuditContextException
     */
    public function test_dry_run_result_omits_the_emoji_when_not_decorated(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->dryRunResult($symfonyStyle, AuditReport::fromContext(AuditContext::forProject($this->tmpDir)));

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('Dry run complete.', $display);
        self::assertStringNotContainsString('✅', $display);
    }

    /**
     * @throws InvalidAuditContextException
     */
    public function test_the_dry_run_caveat_reads_as_a_footnote_not_a_framed_note_block(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->dryRunResult($symfonyStyle, AuditReport::fromContext(AuditContext::forProject($this->tmpDir)));

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('No LLM call was made', $display);
        self::assertStringNotContainsString('[NOTE]', $display, 'a caveat does not earn a full-width block with a gutter');
        self::assertStringNotContainsString('!', $display);
    }

    /**
     * @throws InvalidAuditContextException
     */
    public function test_the_dry_run_caveat_does_not_abut_the_completion_line(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->dryRunResult($symfonyStyle, AuditReport::fromContext(AuditContext::forProject($this->tmpDir)));

        self::assertMatchesRegularExpression(
            '/cheaper\. *\n\n  Dry run complete\.\n\n$/',
            $bufferedOutput->fetch(),
        );
    }

    /**
     * @throws InvalidAuditContextException
     */
    public function test_the_dry_run_caveat_wraps_between_words_to_fit_the_terminal(): void
    {
        $bufferedOutput = new BufferedOutput();
        $previousColumns = getenv('COLUMNS');
        putenv('COLUMNS=80');

        try {
            $this->auditPresenter->dryRunResult(new SymfonyStyle(new StringInput(''), $bufferedOutput), AuditReport::fromContext(AuditContext::forProject($this->tmpDir)));
        } finally {
            putenv(false === $previousColumns ? 'COLUMNS' : 'COLUMNS='.$previousColumns);
        }

        $display = $bufferedOutput->fetch();
        self::assertLessThanOrEqual(80, max(array_map(mb_strwidth(...), explode("\n", $display))), $display);
        self::assertStringContainsString('warm caches usually make a real run cheaper', $this->withoutCommentGutter($display));
    }

    /**
     * @throws InvalidAuditContextException
     */
    public function test_the_dry_run_caveat_prints_in_the_terminal_default_colour_rather_than_dimmed(): void
    {
        $bufferedOutput = new BufferedOutput(decorated: true);

        $this->auditPresenter->dryRunResult(new SymfonyStyle(new StringInput(''), $bufferedOutput), AuditReport::fromContext(AuditContext::forProject($this->tmpDir)));

        self::assertStringNotContainsString("\e[90m", $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidAuditContextException
     */
    public function test_dry_run_result_leaves_a_blank_line_after_the_completion_line(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->dryRunResult($symfonyStyle, AuditReport::fromContext(AuditContext::forProject($this->tmpDir)));

        self::assertStringEndsWith("Dry run complete.\n\n", $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_a_subscription_dry_run_explains_its_figures_in_one_footnote(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->subscriptionPresenter()->dryRunResult(new SymfonyStyle(new StringInput(''), $bufferedOutput), $this->subscriptionEstimate());

        self::assertStringContainsString(
            'No LLM call was made. Your subscription is not billed per call, so no cost is shown. The reviewer figure assumes ~5% of the attacker input.',
            (string) preg_replace('/ +/', ' ', $this->withoutCommentGutter($bufferedOutput->fetch())),
        );
    }

    public function test_a_subscription_dry_run_estimates_the_audit_size_rather_than_its_cost(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->subscriptionPresenter()->estimatingSection(new SymfonyStyle(new StringInput(''), $bufferedOutput));

        self::assertStringContainsString('Estimating audit size (dry run)...', $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_a_subscription_dry_run_prints_no_warning_about_its_missing_price(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->subscriptionPresenter()->unsupportedModelWarnings(new SymfonyStyle(new StringInput(''), $bufferedOutput), $this->subscriptionEstimate());

        self::assertSame('', $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_a_subscription_dry_run_shows_each_role_tokens_without_a_price(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->subscriptionPresenter()->dryRunResult(new SymfonyStyle(new StringInput(''), $bufferedOutput), $this->subscriptionEstimate());

        self::assertStringContainsString(' *   attacker (claude-opus-5-5): 4,676,904 in / 701,536 out', $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_a_subscription_dry_run_shows_no_cost_line(): void
    {
        $bufferedOutput = new BufferedOutput();

        $this->subscriptionPresenter()->dryRunResult(new SymfonyStyle(new StringInput(''), $bufferedOutput), $this->subscriptionEstimate());

        self::assertStringNotContainsString('Cost  :', $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_dry_run_result_shows_cost_breakdown_when_cost_present(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditReport = AuditReport::fromContext($auditContext, AuditCost::of(1000, 200, 0.0123, 'claude-opus-4-7'));

        $this->auditPresenter->dryRunResult($symfonyStyle, $auditReport);

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('claude-opus-4-7', $display);
        self::assertStringContainsString('1,000', $display);
        self::assertStringContainsString('0.0123', $display);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_dry_run_result_formats_cost_with_a_period_regardless_of_the_process_numeric_locale(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditReport = AuditReport::fromContext($auditContext, AuditCost::of(1000, 200, 1234.5, 'claude-opus-4-7', [
            'attacker' => ['model' => 'claude-opus-4-7', 'input_tokens' => 800, 'output_tokens' => 150, 'estimated_cost_usd' => 567.25],
        ]));

        $previousLocale = setlocale(\LC_NUMERIC, '0');
        setlocale(\LC_NUMERIC, 'de_DE.UTF-8');

        try {
            $this->auditPresenter->dryRunResult($symfonyStyle, $auditReport);
        } finally {
            setlocale(\LC_NUMERIC, false !== $previousLocale ? $previousLocale : 'C');
        }

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('1234.5000', $display);
        self::assertStringContainsString('567.2500', $display);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_dry_run_result_prints_formatter_tags_in_a_model_name_as_text(): void
    {
        $bufferedOutput = new BufferedOutput(BufferedOutput::VERBOSITY_NORMAL, true);
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditReport = AuditReport::fromContext($auditContext, AuditCost::of(1000, 200, 0.0123, '<href=https://evil.example>claude</>', [
            'attacker' => ['model' => '<fg=black;bg=black>hidden</>', 'input_tokens' => 800, 'output_tokens' => 150, 'estimated_cost_usd' => 0.0456],
        ]));

        $this->auditPresenter->dryRunResult($symfonyStyle, $auditReport);

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('Model : <href=https://evil.example>claude</>', $display);
        self::assertStringContainsString('attacker (<fg=black;bg=black>hidden</>)', $display);
        self::assertStringNotContainsString("\e]8;;", $display);
        self::assertStringNotContainsString("\e[30;40m", $display);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_dry_run_result_formats_costs_to_exactly_four_decimal_places(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditReport = AuditReport::fromContext($auditContext, AuditCost::of(1000, 200, 0.0123, 'claude-opus-4-7', [
            'attacker' => ['model' => 'claude-opus-4-7', 'input_tokens' => 800, 'output_tokens' => 150, 'estimated_cost_usd' => 0.0456],
        ]));

        $this->auditPresenter->dryRunResult($symfonyStyle, $auditReport);

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('$0.0123 (estimate)', $display);
        self::assertStringNotContainsString('0.01230', $display);
        self::assertStringNotContainsString('0.04560', $display);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_dry_run_result_caveats_the_reviewer_figure_with_the_ratio_derived_from_the_breakdown(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditReport = AuditReport::fromContext($auditContext, AuditCost::of(1000, 200, 0.0123, 'claude-opus-4-7', [
            'attacker' => ['model' => 'claude-opus-4-7', 'input_tokens' => 800, 'output_tokens' => 150, 'estimated_cost_usd' => 0.0100],
            'reviewer' => ['model' => 'claude-opus-4-7', 'input_tokens' => 200, 'output_tokens' => 50, 'estimated_cost_usd' => 0.0023],
        ]));

        $this->auditPresenter->dryRunResult($symfonyStyle, $auditReport);

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('~25% of the attacker input', $this->withoutCommentGutter($display), 'the ratio (200/800) must be derived from the breakdown, not the hardcoded 20% default');
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_dry_run_result_caveats_a_different_ratio_when_the_breakdown_differs(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditReport = AuditReport::fromContext($auditContext, AuditCost::of(1000, 200, 0.0123, 'claude-opus-4-7', [
            'attacker' => ['model' => 'claude-opus-4-7', 'input_tokens' => 1000, 'output_tokens' => 150, 'estimated_cost_usd' => 0.0100],
            'reviewer' => ['model' => 'claude-opus-4-7', 'input_tokens' => 100, 'output_tokens' => 50, 'estimated_cost_usd' => 0.0023],
        ]));

        $this->auditPresenter->dryRunResult($symfonyStyle, $auditReport);

        self::assertStringContainsString('~10% of the attacker input', $this->withoutCommentGutter($bufferedOutput->fetch()));
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_dry_run_result_rounds_the_reviewer_ratio_up_when_the_fraction_is_at_least_half(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditReport = AuditReport::fromContext($auditContext, AuditCost::of(1000, 200, 0.0123, 'claude-opus-4-7', [
            'attacker' => ['model' => 'claude-opus-4-7', 'input_tokens' => 8, 'output_tokens' => 150, 'estimated_cost_usd' => 0.0100],
            'reviewer' => ['model' => 'claude-opus-4-7', 'input_tokens' => 3, 'output_tokens' => 50, 'estimated_cost_usd' => 0.0023],
        ]));

        $this->auditPresenter->dryRunResult($symfonyStyle, $auditReport);

        self::assertStringContainsString('~38% of the attacker input', $this->withoutCommentGutter($bufferedOutput->fetch()), '3/8 = 37.5% rounds up to 38%, not down to 37%');
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_dry_run_result_rounds_the_reviewer_ratio_down_when_the_fraction_is_below_half(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditReport = AuditReport::fromContext($auditContext, AuditCost::of(1000, 200, 0.0123, 'claude-opus-4-7', [
            'attacker' => ['model' => 'claude-opus-4-7', 'input_tokens' => 11, 'output_tokens' => 150, 'estimated_cost_usd' => 0.0100],
            'reviewer' => ['model' => 'claude-opus-4-7', 'input_tokens' => 3, 'output_tokens' => 50, 'estimated_cost_usd' => 0.0023],
        ]));

        $this->auditPresenter->dryRunResult($symfonyStyle, $auditReport);

        self::assertStringContainsString('~27% of the attacker input', $this->withoutCommentGutter($bufferedOutput->fetch()), '3/11 = 27.27% rounds down to 27%, not up to 28%');
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_dry_run_result_omits_the_reviewer_caveat_when_no_reviewer_entry_is_present(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditReport = AuditReport::fromContext($auditContext, AuditCost::of(1000, 200, 0.0123, 'claude-opus-4-7', [
            'attacker' => ['model' => 'claude-opus-4-7', 'input_tokens' => 800, 'output_tokens' => 150, 'estimated_cost_usd' => 0.0123],
        ]));

        $this->auditPresenter->dryRunResult($symfonyStyle, $auditReport);

        self::assertStringNotContainsString('Reviewer input is projected', $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_dry_run_result_omits_the_ratio_caveat_when_the_attacker_took_no_input_tokens(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditReport = AuditReport::fromContext($auditContext, AuditCost::of(0, 0, 0.0, 'claude-opus-4-7', [
            'attacker' => ['model' => 'claude-opus-4-7', 'input_tokens' => 0, 'output_tokens' => 0, 'estimated_cost_usd' => 0.0],
            'reviewer' => ['model' => 'claude-opus-4-7', 'input_tokens' => 0, 'output_tokens' => 0, 'estimated_cost_usd' => 0.0],
        ]));

        $this->auditPresenter->dryRunResult($symfonyStyle, $auditReport);

        self::assertStringNotContainsString('Reviewer input is projected', $bufferedOutput->fetch(), 'a ratio against zero attacker input says nothing; the caveat must be omitted rather than claim ~0%');
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_dry_run_result_omits_the_ratio_caveat_when_the_breakdown_has_no_attacker_entry(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditReport = AuditReport::fromContext($auditContext, AuditCost::of(1000, 200, 0.0123, 'claude-opus-4-7', [
            'reviewer' => ['model' => 'claude-opus-4-7', 'input_tokens' => 200, 'output_tokens' => 50, 'estimated_cost_usd' => 0.0023],
        ]));

        $this->auditPresenter->dryRunResult($symfonyStyle, $auditReport);

        self::assertStringNotContainsString('Reviewer input is projected', $bufferedOutput->fetch(), 'a ratio against zero attacker input says nothing; the caveat must be omitted rather than claim ~0%');
    }

    /**
     * @throws InvalidProjectFileException
     */
    public function test_scanned_files_lists_each_file_grouped_by_type(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->scannedFiles($symfonyStyle, [
            ProjectFile::create('src/Controller/HomeController.php', '/p/src/Controller/HomeController.php', '<?php class HomeController {}'),
            ProjectFile::create('config/packages/security.yaml', '/p/config/packages/security.yaml', 'security:'),
        ]);

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('Scanned files (2)', $flattened);
        self::assertStringContainsString('controller (1)', $flattened);
        self::assertStringContainsString('src/Controller/HomeController.php', $flattened);
        self::assertStringContainsString('config (1)', $flattened);
        self::assertStringContainsString('config/packages/security.yaml', $flattened);
        self::assertStringContainsString('2 file(s) in scope.', $flattened);
    }

    /**
     * @throws InvalidProjectFileException
     */
    public function test_scanned_files_defuse_a_legacy_workflow_command_in_a_path(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->scannedFiles($symfonyStyle, [
            ProjectFile::create('src/Controller/##[stop-commands]zz.php', '/p/src/Controller/##[stop-commands]zz.php', '<?php class Zz {}'),
        ]);

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('src/Controller/#\\#[stop-commands]zz.php', $display);
        self::assertStringNotContainsString('##[', $display);
    }

    /**
     * @throws InvalidProjectFileException
     */
    public function test_scanned_files_labels_the_generic_php_bucket_as_uncategorized(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->scannedFiles($symfonyStyle, [
            ProjectFile::create('src/Utility/Helper.php', '/p/src/Utility/Helper.php', '<?php class Helper {}'),
        ]);

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('php · uncategorized (1)', $flattened);
    }

    /**
     * @throws InvalidProjectFileException
     */
    public function test_scanned_files_labels_the_generic_other_bucket_as_uncategorized(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->scannedFiles($symfonyStyle, [
            ProjectFile::create('README.md', '/p/README.md', '# readme'),
        ]);

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('other · uncategorized (1)', $flattened);
    }

    /**
     * @throws InvalidProjectFileException
     */
    public function test_scanned_files_renders_the_uncategorized_php_and_other_buckets_last(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->scannedFiles($symfonyStyle, [
            ProjectFile::create('src/Utility/Helper.php', '/p/src/Utility/Helper.php', '<?php class Helper {}'),
            ProjectFile::create('README.md', '/p/README.md', '# readme'),
            ProjectFile::create('src/Controller/HomeController.php', '/p/src/Controller/HomeController.php', '<?php class HomeController {}'),
        ]);

        $flattened = $bufferedOutput->fetch();
        $controllerPosition = mb_strpos($flattened, 'controller (1)');
        $phpPosition = mb_strpos($flattened, 'php · uncategorized (1)');
        $otherPosition = mb_strpos($flattened, 'other · uncategorized (1)');

        self::assertIsInt($controllerPosition);
        self::assertIsInt($phpPosition);
        self::assertIsInt($otherPosition);
        self::assertLessThan($phpPosition, $controllerPosition);
        self::assertLessThan($otherPosition, $phpPosition);
    }

    /**
     * @throws InvalidProjectFileException
     */
    public function test_scanned_files_does_not_render_a_crafted_file_path_as_console_markup(): void
    {
        $bufferedOutput = new BufferedOutput(BufferedOutput::VERBOSITY_NORMAL, true);
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->scannedFiles($symfonyStyle, [
            ProjectFile::create('src/PwnController<fg=grey>.php', '/p/src/PwnController<fg=grey>.php', '<?php'),
        ]);

        self::assertStringContainsString('src/PwnController<fg=grey>.php', $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidProjectFileException
     */
    public function test_scanned_files_strips_control_characters_from_a_crafted_file_path(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->scannedFiles($symfonyStyle, [
            ProjectFile::create("src/Evil.php\n * [CRITICAL] forged\x1b[31m\u{202E}x", '/p/src/Evil.php', '<?php'),
        ]);
        $output = $bufferedOutput->fetch();

        self::assertStringNotContainsString("\x1b", $output);
        self::assertStringNotContainsString("\u{202E}", $output);
        self::assertDoesNotMatchRegularExpression('/\n\s*\* \[CRITICAL] forged/', $output);
    }

    /**
     * @throws InvalidProjectFileException
     */
    public function test_scanned_files_reports_the_file_count_as_a_light_line_not_a_boxed_block(): void
    {
        $bufferedOutput = new BufferedOutput(BufferedOutput::VERBOSITY_NORMAL, true);
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->scannedFiles($symfonyStyle, [
            ProjectFile::create('src/Controller/HomeController.php', '/p/src/Controller/HomeController.php', '<?php class HomeController {}'),
        ]);

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('✅ 1 file(s) in scope.', $display);
        self::assertStringNotContainsString('[OK]', $display);
    }

    /**
     * @throws InvalidProjectFileException
     */
    public function test_scanned_files_omits_the_emoji_when_not_decorated(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->scannedFiles($symfonyStyle, [
            ProjectFile::create('src/Controller/HomeController.php', '/p/src/Controller/HomeController.php', '<?php class HomeController {}'),
        ]);

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('1 file(s) in scope.', $display);
        self::assertStringNotContainsString('✅', $display);
    }

    /**
     * @throws InvalidProjectFileException
     */
    public function test_scanned_files_leaves_a_blank_line_after_the_file_count_line(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->scannedFiles($symfonyStyle, [
            ProjectFile::create('src/Controller/HomeController.php', '/p/src/Controller/HomeController.php', '<?php class HomeController {}'),
        ]);

        self::assertStringEndsWith("1 file(s) in scope.\n\n", $bufferedOutput->fetch());
    }

    public function test_no_files_matched_names_the_project_and_the_paths_it_applied(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->noFilesMatched($symfonyStyle, '/work/demo', ['src/Command', 'lib']);

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('No files matched under "/work/demo" for --path src/Command, lib.', $flattened);
        self::assertStringContainsString('Check that each --path exists in the project, relative to its root, and holds PHP, Twig, YAML or XML files.', $flattened);
        self::assertStringNotContainsString('included_paths', $flattened);
        self::assertStringNotContainsString('file(s) in scope', $flattened);
    }

    public function test_no_files_matched_without_a_path_filter_names_only_the_project(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->noFilesMatched($symfonyStyle, '/work/demo', []);

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('No files matched under "/work/demo". Check your included_paths configuration.', $flattened);
        self::assertStringNotContainsString('--path', $flattened);
    }

    public function test_no_files_matched_prints_the_paths_it_names_on_one_line_without_terminal_control_characters(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->noFilesMatched($symfonyStyle, "/work/de\x1b[2Jmo", ["src\n##[error]forged"]);

        $rendered = $bufferedOutput->fetch();
        self::assertStringNotContainsString("\x1b", $rendered);
        self::assertStringNotContainsString('##[', $rendered);
    }

    /**
     * @return iterable<string, array{string, list<string>}>
     */
    public static function unmatchedScopesHoldingAWorkflowCommand(): iterable
    {
        yield 'in a --path value' => ['/work/demo', ['src/a ::stop-commands::x']];
        yield 'in the project path' => ['/work/a ::stop-commands::x', []];
    }

    /**
     * @param list<string> $scanPaths
     */
    #[DataProvider('unmatchedScopesHoldingAWorkflowCommand')]
    public function test_no_files_matched_on_a_github_actions_runner_defuses_a_workflow_command_in_the_paths_it_names(string $projectPath, array $scanPaths): void
    {
        $bufferedOutput = new BufferedOutput();
        $auditPresenter = new AuditPresenter($this->pricingProviderKnowing(), workflowCommandNeutralizer: new WorkflowCommandNeutralizer(true));

        $auditPresenter->noFilesMatched(new SymfonyStyle(new StringInput(''), $bufferedOutput), $projectPath, $scanPaths);

        $rendered = $bufferedOutput->fetch();
        self::assertStringContainsString(':\\:stop-commands:\\:x', $rendered);
        self::assertStringNotContainsString('::', $rendered);
    }

    public function test_scanned_files_hint_points_to_the_flag_with_the_file_count(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->scannedFilesHint($symfonyStyle, 7);

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('--show-scanned', $display);
        self::assertStringContainsString('7 file(s)', $display);
    }

    public function test_scanned_files_hint_prints_in_the_terminal_default_colour_rather_than_dimmed(): void
    {
        $bufferedOutput = new BufferedOutput(decorated: true);

        $this->auditPresenter->scannedFilesHint(new SymfonyStyle(new StringInput(''), $bufferedOutput), 7);

        self::assertStringNotContainsString("\e[90m", $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_unsupported_model_warning_names_every_unsupported_model(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->unsupportedModelWarnings($symfonyStyle, $this->reportWithRoleModels('made-up-attacker-model', 'made-up-reviewer-model'));

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('made-up-attacker-model', $display);
        self::assertStringContainsString('made-up-reviewer-model', $display);
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_unsupported_model_warning_ignores_supported_models(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->unsupportedModelWarnings($symfonyStyle, $this->reportWithRoleModels('made-up-attacker-model', 'claude-opus-4-7'));

        self::assertStringNotContainsString('claude-opus-4-7', $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_unsupported_model_warning_is_silent_when_all_models_supported(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->unsupportedModelWarnings($symfonyStyle, $this->reportWithRoleModels('claude-opus-4-7', 'claude-haiku-4-5-20251001'));

        self::assertSame('', $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidAuditContextException
     */
    public function test_unsupported_model_warning_is_silent_when_no_models_present(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->unsupportedModelWarnings($symfonyStyle, AuditReport::fromContext(AuditContext::forProject($this->tmpDir)));

        self::assertSame('', $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    public function test_unsupported_model_warning_names_a_shared_model_only_once(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->unsupportedModelWarnings($symfonyStyle, $this->reportWithRoleModels('made-up-model', 'made-up-model'));

        self::assertSame(1, substr_count($bufferedOutput->fetch(), 'made-up-model'));
    }

    public function test_synthesis_cost_warning_names_poc_synthesis_when_enabled(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->synthesisCostWarnings($symfonyStyle, pocSynthesisEnabled: true, fixSynthesisEnabled: false);

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('PoC synthesis', $display);
        self::assertStringContainsString('audit.poc_synthesis.enabled', $display);
        self::assertStringNotContainsString('Fix synthesis', $display);
    }

    public function test_synthesis_cost_warning_names_fix_synthesis_when_enabled(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->synthesisCostWarnings($symfonyStyle, pocSynthesisEnabled: false, fixSynthesisEnabled: true);

        $display = $bufferedOutput->fetch();
        self::assertStringContainsString('Fix synthesis', $display);
        self::assertStringContainsString('audit.fix_synthesis.enabled', $display);
        self::assertStringNotContainsString('PoC synthesis', $display);
    }

    public function test_synthesis_cost_warning_combines_both_stages_into_a_single_block_when_both_enabled(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->synthesisCostWarnings($symfonyStyle, pocSynthesisEnabled: true, fixSynthesisEnabled: true);

        $flattened = preg_replace('/\s+/', ' ', $bufferedOutput->fetch()) ?? '';
        self::assertStringContainsString('PoC synthesis', $flattened);
        self::assertStringContainsString('audit.poc_synthesis.enabled', $flattened);
        self::assertStringContainsString('fix synthesis', $flattened);
        self::assertStringContainsString('audit.fix_synthesis.enabled', $flattened);
        self::assertSame(1, substr_count($flattened, '[WARNING]'), 'both stages must share a single warning block, not one apiece');
    }

    public function test_synthesis_cost_warning_is_silent_when_neither_stage_is_enabled(): void
    {
        $bufferedOutput = new BufferedOutput();
        $symfonyStyle = new SymfonyStyle(new StringInput(''), $bufferedOutput);

        $this->auditPresenter->synthesisCostWarnings($symfonyStyle, pocSynthesisEnabled: false, fixSynthesisEnabled: false);

        self::assertSame('', $bufferedOutput->fetch());
    }

    /**
     * @throws InvalidAuditCostException
     * @throws InvalidAuditContextException
     */
    private function reportWithRoleModels(string $attackerModel, string $reviewerModel): AuditReport
    {
        $auditCost = AuditCost::of(1000, 200, 0.0, $attackerModel, [
            'attacker' => ['model' => $attackerModel, 'input_tokens' => 800, 'output_tokens' => 150, 'estimated_cost_usd' => 0.0],
            'reviewer' => ['model' => $reviewerModel, 'input_tokens' => 200, 'output_tokens' => 50, 'estimated_cost_usd' => 0.0],
        ]);

        return AuditReport::fromContext(AuditContext::forProject($this->tmpDir), $auditCost);
    }

    private function pricingProviderKnowing(string ...$supportedModels): PricingProviderInterface
    {
        return new class($supportedModels) implements PricingProviderInterface {
            /** @param array<string> $supportedModels */
            public function __construct(private array $supportedModels) {}

            #[Override]
            public function pricePerMillionInputTokens(string $model): float
            {
                return 0.0;
            }

            #[Override]
            public function pricePerMillionOutputTokens(string $model): float
            {
                return 0.0;
            }

            #[Override]
            public function hasModel(string $model): bool
            {
                return \in_array($model, $this->supportedModels, true);
            }
        };
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    private function contextWithAFile(): AuditContext
    {
        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditContext->setProjectFiles([ProjectFile::create('src/Foo.php', $this->tmpDir.'/src/Foo.php', '<?php')]);

        return $auditContext;
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidProjectFileException
     */
    private function reportThatAnalyzedNoFile(): AuditReport
    {
        $auditContext = AuditContext::forProject($this->tmpDir);
        $auditContext->setProjectFiles([
            ProjectFile::create('src/A.php', $this->tmpDir.'/src/A.php', '<?php'),
            ProjectFile::create('src/B.php', $this->tmpDir.'/src/B.php', '<?php'),
        ]);
        $auditContext->recordCoverage('attacker', 'src/A.php', 'errored');
        $auditContext->recordCoverage('attacker', 'src/B.php', 'errored');

        return AuditReport::fromContext($auditContext);
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidAuditContextException
     * @throws InvalidVulnerabilityNarrativeException
     * @throws InvalidProjectFileException
     */
    private function makeSingleVulnerabilityReport(): AuditReport
    {
        $auditContext = $this->contextWithAFile();
        $auditContext->addVulnerability(
            Vulnerability::of(
                new VulnerabilityClassification(VulnerabilityType::SQL_INJECTION, VulnerabilitySeverity::CRITICAL, 'Critical vuln', 0.9),
                new CodeLocation('src/File.php', 1, 5),
                new VulnerabilityNarrative('desc', 'inject', "' OR 1", 'fix'),
                '$q',
            )->withReviewerValidation(true),
        );

        return AuditReport::fromContext($auditContext);
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidAuditContextException
     * @throws InvalidVulnerabilityNarrativeException
     * @throws InvalidProjectFileException
     */
    private function makeCriticalReport(): AuditReport
    {
        $auditContext = $this->contextWithAFile();
        for ($i = 1; $i <= 5; ++$i) {
            $auditContext->addVulnerability(
                Vulnerability::of(
                    new VulnerabilityClassification(VulnerabilityType::SQL_INJECTION, VulnerabilitySeverity::CRITICAL, 'Critical vuln '.$i, 0.9),
                    new CodeLocation('src/File'.$i.'.php', 1, 5),
                    new VulnerabilityNarrative('desc', 'inject', "' OR 1", 'fix'),
                    '$q',
                )->withReviewerValidation(true),
            );
        }

        return AuditReport::fromContext($auditContext);
    }

    /**
     * One MEDIUM finding scores 5, so risk is LOW and the normalized score is
     * 95: the shape a `--min-score=96` run fails on while the risk gate passes.
     *
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidAuditContextException
     * @throws InvalidVulnerabilityNarrativeException
     * @throws InvalidProjectFileException
     */
    private function makeLowRiskReport(): AuditReport
    {
        $auditContext = $this->contextWithAFile();
        $auditContext->addVulnerability(
            Vulnerability::of(
                new VulnerabilityClassification(VulnerabilityType::SQL_INJECTION, VulnerabilitySeverity::MEDIUM, 'Medium vuln', 0.9),
                new CodeLocation('src/File.php', 1, 5),
                new VulnerabilityNarrative('desc', 'inject', "' OR 1", 'fix'),
                '$q',
            )->withReviewerValidation(true),
        );

        return AuditReport::fromContext($auditContext);
    }

    /**
     * @throws InvalidCodeLocationException
     * @throws InvalidVulnerabilityClassificationException
     * @throws InvalidAuditContextException
     * @throws InvalidVulnerabilityNarrativeException
     * @throws InvalidProjectFileException
     */
    private function makeHighRiskReport(): AuditReport
    {
        $auditContext = $this->contextWithAFile();
        for ($i = 1; $i <= 5; ++$i) {
            $auditContext->addVulnerability(
                Vulnerability::of(
                    new VulnerabilityClassification(VulnerabilityType::SQL_INJECTION, VulnerabilitySeverity::HIGH, 'High vuln '.$i, 0.9),
                    new CodeLocation('src/File'.$i.'.php', 1, 5),
                    new VulnerabilityNarrative('desc', 'inject', "' OR 1", 'fix'),
                    '$q',
                )->withReviewerValidation(true),
            );
        }

        return AuditReport::fromContext($auditContext);
    }

    private function withoutCommentGutter(string $display): string
    {
        return preg_replace('/ *\n \/\/ /', ' ', $display) ?? '';
    }

    private function subscriptionPresenter(): AuditPresenter
    {
        return new AuditPresenter($this->pricingProviderKnowing(), cliAgent: 'claudecode');
    }

    /**
     * @throws InvalidAuditContextException
     * @throws InvalidAuditCostException
     */
    private function subscriptionEstimate(): AuditReport
    {
        return AuditReport::fromContext(AuditContext::forProject($this->tmpDir), AuditCost::of(4_901_975, 735_297, 0.0, 'claude-opus-5-5', [
            'attacker' => ['model' => 'claude-opus-5-5', 'input_tokens' => 4_676_904, 'output_tokens' => 701_536, 'estimated_cost_usd' => 0.0],
            'reviewer' => ['model' => 'claude-haiku-5-5', 'input_tokens' => 225_071, 'output_tokens' => 33_761, 'estimated_cost_usd' => 0.0],
        ]));
    }
}
