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

use Ergebnis\PHPUnit\SlowTestDetector\Attribute\MaximumDuration;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Input\StringInput;
use Symfony\Component\Console\Output\BufferedOutput;
use Symfony\Component\Console\Tester\ApplicationTester;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Filesystem\Filesystem;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\MissingEnvironmentVariableException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\MissingPlatformException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\UnreadableCredentialFileException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\UnresolvableConfigPathException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Exception\UnobtainableIdentityTokenException;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ExitCode;
use VinceAmstoutz\SymfonySecurityAuditor\Standalone\Exception\AmbiguousPlatformException;
use VinceAmstoutz\SymfonySecurityAuditor\Standalone\Exception\MissingBundleExtensionException;
use VinceAmstoutz\SymfonySecurityAuditor\Standalone\Exception\UnknownPlatformProviderException;
use VinceAmstoutz\SymfonySecurityAuditor\Standalone\Exception\UnresolvableAuditCommandException;
use VinceAmstoutz\SymfonySecurityAuditor\Standalone\StandaloneApplicationFactory;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Fixture\ExpectsExceptionMessageTrait;

final class StandaloneAuditEndToEndTest extends TestCase
{
    use ExpectsExceptionMessageTrait;

    private Filesystem $filesystem;

    private string $configHome;

    private string $cacheHome;

    private string $projectDir;

    #[Override]
    protected function setUp(): void
    {
        $this->filesystem = new Filesystem();
        $suffix = bin2hex(random_bytes(6));
        $this->configHome = sys_get_temp_dir().'/ssa-e2e-config-'.$suffix;
        $this->cacheHome = sys_get_temp_dir().'/ssa-e2e-cache-'.$suffix;
        $this->projectDir = sys_get_temp_dir().'/ssa-e2e-project-'.$suffix;

        $this->filesystem->dumpFile(
            $this->configHome.'/symfony-security-auditor/config.yaml',
            "platform:\n  generic:\n    default:\n      base_url: 'http://localhost'\nmodel: 'gpt-4'\n",
        );

        $this->filesystem->dumpFile(
            $this->projectDir.'/src/Controller/HomeController.php',
            '<?php class HomeController { public function index(): void {} }',
        );
    }

    #[Override]
    protected function tearDown(): void
    {
        $this->filesystem->remove([$this->configHome, $this->cacheHome, $this->projectDir]);
    }

    /**
     * @throws UnresolvableConfigPathException
     * @throws MissingPlatformException
     * @throws MissingEnvironmentVariableException
     * @throws MissingBundleExtensionException
     * @throws UnknownPlatformProviderException
     * @throws AmbiguousPlatformException
     * @throws UnresolvableAuditCommandException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_the_standalone_application_audits_a_project_end_to_end_in_dry_run(): void
    {
        $standaloneApplication = StandaloneApplicationFactory::fromEnvironment([
            'XDG_CONFIG_HOME' => $this->configHome,
            'XDG_CACHE_HOME' => $this->cacheHome,
        ])->create();

        $commandTester = new CommandTester($standaloneApplication->find(AuditCommand::NAME));

        $exitCode = $commandTester->execute(['project-path' => $this->projectDir, '--dry-run' => true]);

        self::assertSame(0, $exitCode);
        self::assertStringContainsString('Dry run complete.', $commandTester->getDisplay());
    }

    /**
     * @throws UnresolvableConfigPathException
     * @throws MissingPlatformException
     * @throws MissingEnvironmentVariableException
     * @throws MissingBundleExtensionException
     * @throws UnknownPlatformProviderException
     * @throws AmbiguousPlatformException
     * @throws UnresolvableAuditCommandException
     */
    #[DataProvider('auditCommandNames')]
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_an_option_value_the_console_rejects_exits_audit_failed_rather_than_the_gate_code(string $commandName): void
    {
        $standaloneApplication = StandaloneApplicationFactory::fromEnvironment([
            'XDG_CONFIG_HOME' => $this->configHome,
            'XDG_CACHE_HOME' => $this->cacheHome,
        ])->create();
        $standaloneApplication->setAutoExit(false);

        $applicationTester = new ApplicationTester($standaloneApplication);
        $exitCode = $applicationTester->run(
            ['command' => $commandName, 'project-path' => $this->projectDir, '--format' => 'not-a-format'],
            ['capture_stderr_separately' => true],
        );

        self::assertSame(ExitCode::AuditFailed->value, $exitCode);
    }

    /** @return iterable<string, array{string}> */
    public static function auditCommandNames(): iterable
    {
        yield 'canonical name' => [AuditCommand::NAME];
        yield 'alias' => [AuditCommand::ALIAS];
    }

    /**
     * @throws UnresolvableConfigPathException
     * @throws MissingPlatformException
     * @throws MissingEnvironmentVariableException
     * @throws MissingBundleExtensionException
     * @throws UnknownPlatformProviderException
     * @throws AmbiguousPlatformException
     * @throws UnresolvableAuditCommandException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_run_names_the_api_key_it_uses_without_printing_it(): void
    {
        $this->filesystem->dumpFile(
            $this->configHome.'/symfony-security-auditor/config.yaml',
            "platform:\n  generic:\n    default:\n      base_url: 'http://localhost'\n      api_key: 'openai-test-key-for-the-header'\nmodel: 'gpt-4'\n",
        );

        $standaloneApplication = StandaloneApplicationFactory::fromEnvironment([
            'XDG_CONFIG_HOME' => $this->configHome,
            'XDG_CACHE_HOME' => $this->cacheHome,
        ])->create();
        $commandTester = new CommandTester($standaloneApplication->find(AuditCommand::NAME));

        $commandTester->execute(['project-path' => $this->projectDir, '--dry-run' => true]);

        $display = $commandTester->getDisplay();

        self::assertStringContainsString('API key: openai…ader', $display);
        self::assertStringNotContainsString('openai-test-key-for-the-header', $display);
    }

    /**
     * @throws UnresolvableConfigPathException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_credential_holding_percent_signs_reaches_the_run_unaltered(): void
    {
        $this->filesystem->dumpFile(
            $this->configHome.'/symfony-security-auditor/config.yaml',
            "platform:\n  generic:\n    default:\n      base_url: 'http://localhost'\n      api_key: '%env(PROVIDER_API_KEY)%'\nmodel: 'gpt-4'\n",
        );

        $standaloneApplication = StandaloneApplicationFactory::fromEnvironment([
            'XDG_CONFIG_HOME' => $this->configHome,
            'XDG_CACHE_HOME' => $this->cacheHome,
            'PROVIDER_API_KEY' => 'sk-live-%kernel.secret%-0123456789-a%%b',
        ])->create();
        $commandTester = new CommandTester($standaloneApplication->find(AuditCommand::NAME));

        $commandTester->execute(['project-path' => $this->projectDir, '--dry-run' => true]);

        self::assertStringContainsString('API key: sk-liv…a%%b', $commandTester->getDisplay());
    }

    /**
     * @throws UnresolvableConfigPathException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_dry_run_estimates_cost_without_a_provider_credential(): void
    {
        self::assertSame(
            0,
            $this->runWithCredentialFromEnvironment(\sprintf('%s %s --dry-run', AuditCommand::NAME, $this->projectDir)),
        );
    }

    /**
     * @throws UnresolvableConfigPathException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_the_scanned_files_are_listed_without_a_provider_credential(): void
    {
        self::assertSame(
            0,
            $this->runWithCredentialFromEnvironment(\sprintf('%s %s --show-scanned', AuditCommand::NAME, $this->projectDir)),
        );
    }

    /**
     * @throws UnresolvableConfigPathException
     * @throws MissingPlatformException
     * @throws MissingEnvironmentVariableException
     * @throws MissingBundleExtensionException
     * @throws UnknownPlatformProviderException
     * @throws AmbiguousPlatformException
     * @throws UnresolvableAuditCommandException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_real_run_still_refuses_to_start_without_a_provider_credential(): void
    {
        $this->expectException(MissingEnvironmentVariableException::class);
        $this->expectExceptionMessageContaining('PROVIDER_API_KEY');

        $this->runWithCredentialFromEnvironment(\sprintf('%s %s', AuditCommand::NAME, $this->projectDir));
    }

    /**
     * @throws UnresolvableConfigPathException
     * @throws MissingPlatformException
     * @throws MissingEnvironmentVariableException
     * @throws UnreadableCredentialFileException
     * @throws MissingBundleExtensionException
     * @throws UnknownPlatformProviderException
     * @throws AmbiguousPlatformException
     * @throws UnresolvableAuditCommandException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_a_real_run_refuses_to_start_when_the_credential_file_cannot_be_read(): void
    {
        $missingCredentialFile = \sprintf('%s/absent-api-key', $this->configHome);

        $this->expectException(UnreadableCredentialFileException::class);
        $this->expectExceptionMessageContaining('through "PROVIDER_API_KEY_FILE"');

        $this->runWithCredentialFromFile(\sprintf('%s %s', AuditCommand::NAME, $this->projectDir), $missingCredentialFile);
    }

    /**
     * @throws UnresolvableConfigPathException
     * @throws UnobtainableIdentityTokenException
     */
    #[RunInSeparateProcess]
    #[MaximumDuration(4000)]
    public function test_workload_identity_federation_stands_in_for_an_unset_anthropic_api_key(): void
    {
        $this->filesystem->dumpFile($this->configHome.'/symfony-security-auditor/config.yaml', "platform:\n  anthropic:\n    api_key: '%env(ANTHROPIC_API_KEY)%'\nmodel: 'claude-opus-5-5'\n");
        $standaloneApplication = StandaloneApplicationFactory::fromEnvironment([
            'XDG_CONFIG_HOME' => $this->configHome,
            'XDG_CACHE_HOME' => $this->cacheHome,
            'ANTHROPIC_FEDERATION_RULE_ID' => 'fdrl_rule',
            'ANTHROPIC_ORGANIZATION_ID' => 'org-uuid',
        ])->create();
        $standaloneApplication->setAutoExit(false);
        $standaloneApplication->setCatchExceptions(false);

        $this->expectException(UnobtainableIdentityTokenException::class);
        $this->expectExceptionMessageContaining('run in a job with the "id-token: write" permission, or set ANTHROPIC_API_KEY.');

        $standaloneApplication->run(new StringInput(\sprintf('%s %s', AuditCommand::NAME, $this->projectDir)), new BufferedOutput());
    }

    /**
     * @throws UnresolvableConfigPathException
     */
    private function runWithCredentialFromEnvironment(string $commandLine): int
    {
        return $this->runWithPlatformCredential($commandLine, '%env(PROVIDER_API_KEY)%');
    }

    /**
     * @throws UnresolvableConfigPathException
     */
    private function runWithCredentialFromFile(string $commandLine, string $credentialFile): int
    {
        return $this->runWithPlatformCredential(
            $commandLine,
            '%env(file:PROVIDER_API_KEY_FILE)%',
            ['PROVIDER_API_KEY_FILE' => $credentialFile],
        );
    }

    /**
     * @param array<string, string> $extraEnvironment
     *
     * @throws UnresolvableConfigPathException
     */
    private function runWithPlatformCredential(string $commandLine, string $apiKeyExpression, array $extraEnvironment = []): int
    {
        $this->filesystem->dumpFile(
            $this->configHome.'/symfony-security-auditor/config.yaml',
            \sprintf("platform:\n  generic:\n    default:\n      base_url: 'http://localhost'\n      api_key: '%s'\nmodel: 'gpt-4'\n", $apiKeyExpression),
        );

        $standaloneApplication = StandaloneApplicationFactory::fromEnvironment([
            'XDG_CONFIG_HOME' => $this->configHome,
            'XDG_CACHE_HOME' => $this->cacheHome,
            ...$extraEnvironment,
        ])->create();
        $standaloneApplication->setAutoExit(false);
        $standaloneApplication->setCatchExceptions(false);

        return $standaloneApplication->run(new StringInput($commandLine), new BufferedOutput());
    }
}
