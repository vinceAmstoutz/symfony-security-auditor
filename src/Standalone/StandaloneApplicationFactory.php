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

namespace VinceAmstoutz\SymfonySecurityAuditor\Standalone;

use Psr\Log\NullLogger;
use Symfony\Component\Clock\NativeClock;
use Symfony\Component\Console\Application;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Command\LazyCommand;
use Symfony\Component\Console\ConsoleEvents;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpClient\HttpClient;
use Throwable;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Bridge\BridgeInstallerInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Bridge\BridgeTree;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Bridge\BundledAiPlatformVersion;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Bridge\ComposerBridgeInstaller;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Bridge\ComposerPhar;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Bridge\EmbeddedComposer;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Bridge\Exception\StaleBridgeTreeException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Bridge\SelfInvocation;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\AuditedProjectConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\ConfiguredCredentialVariable;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\CredentialStoreInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\MalformedProjectConfigException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\MissingEnvironmentVariableException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\MissingPlatformException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\NonLocalPlatformEndpointException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\ProjectConfigPlatformOverrideException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\ProjectConfigScanOverrideException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\ProjectConfigUserOnlyKeyException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\UnreadableCredentialFileException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\UnreadableCredentialStoreException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\UnresolvableConfigPathException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\Exception\UnsupportedEnvPlaceholderException;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\FilesystemCredentialStore;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\NullCredentialStore;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\StandaloneConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\StandaloneConfigFactory;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\StandaloneConfigFileReader;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\StandaloneConfigLoader;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\StandalonePlatformConfigResolver;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\XdgConfigPathResolver;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\YamlStandaloneConfigWriter;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\ProcessCliAgentAccountProbe;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\WorkloadIdentity\WorkloadIdentityFederation;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Ollama\OllamaPulledModelList;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevNewerModelFinder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevPricedModelList;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ModelsDevPricingProvider;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Report\ReportPackage;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\SelfUpdate\FilesystemUpdateCheckStore;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\SelfUpdate\GitHubBinaryAssetResolver;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\SelfUpdate\ModelsDevCatalogRefresher;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\SelfUpdate\NullPricingCatalogRefresher;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\SelfUpdate\PendingBinarySwap;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\SelfUpdate\PricingCatalogRefresherInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\SelfUpdate\ProcessReleaseClient;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\SelfUpdate\ReleasedBinary;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\SelfUpdate\RunningBinaryLocator;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\SelfUpdate\SelfUpdater;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\SelfUpdate\ThrottledUpdateAvailabilityNotifier;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditCommandInput;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditFailureExitCodeListener;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuditTarget;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuthRemoveCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuthSetCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuthStatusCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\AuthTestCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\Baseline;
use VinceAmstoutz\SymfonySecurityAuditor\Command\BaselineCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\BaselineMerger;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ComposerAvailabilityCheckerInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ConfiguredModelCheck;
use VinceAmstoutz\SymfonySecurityAuditor\Command\DiffCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\DiffPresenter;
use VinceAmstoutz\SymfonySecurityAuditor\Command\DoctorCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\EnvironmentDoctor;
use VinceAmstoutz\SymfonySecurityAuditor\Command\Exception\MalformedBaselineFileException;
use VinceAmstoutz\SymfonySecurityAuditor\Command\Exception\WorkingDirectoryUnavailableException;
use VinceAmstoutz\SymfonySecurityAuditor\Command\InitCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\Mcp\McpServeCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\NewerModelCheck;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ProcessComposerAvailabilityChecker;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ProviderSetupDoctor;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ProviderSetupReader;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ReportDiffer;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ReportFindingsLoader;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ReportTrendAnalyzer;
use VinceAmstoutz\SymfonySecurityAuditor\Command\SelfUpdateCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\TrendCommand;
use VinceAmstoutz\SymfonySecurityAuditor\Command\TrendPresenter;
use VinceAmstoutz\SymfonySecurityAuditor\Standalone\Exception\AmbiguousPlatformException;
use VinceAmstoutz\SymfonySecurityAuditor\Standalone\Exception\MissingBundleExtensionException;
use VinceAmstoutz\SymfonySecurityAuditor\Standalone\Exception\ProviderBridgeException;
use VinceAmstoutz\SymfonySecurityAuditor\Standalone\Exception\UnknownPlatformProviderException;
use VinceAmstoutz\SymfonySecurityAuditor\Standalone\Exception\UnresolvableAuditCommandException;
use VinceAmstoutz\SymfonySecurityAuditor\Standalone\Exception\UnresolvableMcpServeCommandException;

/**
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class StandaloneApplicationFactory
{
    private const string PROJECT_CONFIG_FILENAME = '.symfony-security-auditor.yaml';

    private const string UPDATE_CHECK_OPT_OUT_VARIABLE = 'SSA_NO_UPDATE_CHECK';

    /**
     * @param array<string, string> $environment
     */
    public function __construct(
        private StandaloneConfigLoader $standaloneConfigLoader,
        private XdgConfigPathResolver $xdgConfigPathResolver,
        private BridgeInstallerInterface $bridgeInstaller,
        private StandaloneContainerFactory $standaloneContainerFactory = new StandaloneContainerFactory(),
        private StandaloneConsoleCommandFactory $standaloneConsoleCommandFactory = new StandaloneConsoleCommandFactory(),
        private string $runningBinaryPath = '',
        private string $pathEnvironment = '',
        private ?UpdateAvailabilityConsoleListener $updateAvailabilityConsoleListener = null,
        private PendingBinarySwap $pendingBinarySwap = new PendingBinarySwap(),
        private CredentialStoreInterface $credentialStore = new NullCredentialStore(),
        private array $environment = [],
        private ?string $bundledAiPlatformVersion = null,
        private ?EmbeddedComposer $embeddedComposer = null,
    ) {}

    /**
     * Drained by the entry point on the way out, once nothing autoloads from
     * the archive being replaced.
     */
    public function pendingBinarySwap(): PendingBinarySwap
    {
        return $this->pendingBinarySwap;
    }

    /**
     * @param array<string, string>     $environment
     * @param ?BridgeInstallerInterface $bridgeInstaller what `init` installs bridges with; null runs the binary's own Composer
     */
    public static function fromEnvironment(array $environment, ?string $runningBinaryPath = null, ?BridgeInstallerInterface $bridgeInstaller = null): self
    {
        $xdgConfigPathResolver = self::resolverFromEnvironment($environment);
        $resolvedBinaryPath = $runningBinaryPath ?? '';
        $pathEnvironment = $environment['PATH'] ?? '';
        $pendingBinarySwap = new PendingBinarySwap();
        $filesystemCredentialStore = new FilesystemCredentialStore($xdgConfigPathResolver);
        $bundledAiPlatformVersion = BundledAiPlatformVersion::detect();
        $embeddedComposer = EmbeddedComposer::bundled(new SelfInvocation($resolvedBinaryPath), new ComposerPhar(ComposerPhar::bundledPath()));
        $federatedAnthropicAccess = FederatedAnthropicAccess::fromEnvironment($environment);

        return new self(
            new StandaloneConfigLoader(
                $xdgConfigPathResolver,
                new StandalonePlatformConfigResolver($environment, credentialStore: $filesystemCredentialStore, platformEnvironments: $federatedAnthropicAccess?->platformEnvironments() ?? []),
                self::projectConfigFile($environment),
            ),
            $xdgConfigPathResolver,
            $bridgeInstaller ?? self::bridgeInstaller($resolvedBinaryPath, $bundledAiPlatformVersion),
            StandaloneContainerFactory::withEmbeddedComposer($embeddedComposer, $xdgConfigPathResolver, $federatedAnthropicAccess),
            runningBinaryPath: $resolvedBinaryPath,
            pathEnvironment: $pathEnvironment,
            updateAvailabilityConsoleListener: self::updateAvailabilityConsoleListener(
                $xdgConfigPathResolver,
                $resolvedBinaryPath,
                $pathEnvironment,
                self::updateChecksDisabled($environment),
                $pendingBinarySwap,
            ),
            pendingBinarySwap: $pendingBinarySwap,
            credentialStore: $filesystemCredentialStore,
            environment: $environment,
            bundledAiPlatformVersion: $bundledAiPlatformVersion,
            embeddedComposer: $embeddedComposer,
        );
    }

    private static function bridgeInstaller(string $runningBinaryPath, ?string $bundledAiPlatformVersion): ComposerBridgeInstaller
    {
        return new ComposerBridgeInstaller(
            ComposerBridgeInstaller::embeddedProcessBuilder(
                new SelfInvocation($runningBinaryPath),
                new ComposerPhar(ComposerPhar::bundledPath()),
            ),
            aiPlatformPin: $bundledAiPlatformVersion,
        );
    }

    /**
     * @param array<string, string> $environment
     */
    public static function updateChecksDisabled(array $environment): bool
    {
        return !\in_array($environment[self::UPDATE_CHECK_OPT_OUT_VARIABLE] ?? '', ['', '0'], true);
    }

    /**
     * @param array<string, string> $environment
     */
    public static function projectConfigFile(array $environment): ?string
    {
        $workingDirectory = self::workingDirectoryFor($environment);

        return null !== $workingDirectory ? self::projectConfigFileIn($workingDirectory) : null;
    }

    private static function projectConfigFileIn(string $directory): string
    {
        return \sprintf('%s/%s', $directory, self::PROJECT_CONFIG_FILENAME);
    }

    /**
     * Returns `$PWD` (symlinks unresolved) only while it names the process
     * working directory, else that directory.
     *
     * @param array<string, string> $environment
     */
    private static function workingDirectoryFor(array $environment): ?string
    {
        $pwd = $environment['PWD'] ?? '';
        $processWorkingDirectory = self::processWorkingDirectory();
        if ('' === $pwd || null === $processWorkingDirectory) {
            return '' !== $pwd ? $pwd : $processWorkingDirectory;
        }

        $resolvedPwd = realpath($pwd);

        return false !== $resolvedPwd && $resolvedPwd === realpath($processWorkingDirectory) ? $pwd : $processWorkingDirectory;
    }

    /**
     * Registers the provider bridges `init` installed before anything else
     * autoloads, unless they would shadow the bundled `symfony/ai-platform`.
     * Returns the warning to print when they are there but cannot be loaded.
     *
     * @param array<string, string> $environment
     * @param ?string               $bundledAiPlatformVersion the release this binary bundles ({@see BundledAiPlatformVersion::detect()}), read before the tree registers its own
     */
    public static function loadBridgeTree(array $environment, ?string $bundledAiPlatformVersion): ?string
    {
        try {
            $dataDir = self::resolverFromEnvironment($environment)->dataDir();
        } catch (UnresolvableConfigPathException) {
            return null;
        }

        return (new BridgeTreeLoader())->load(new BridgeTree($dataDir, $bundledAiPlatformVersion));
    }

    public function create(): StandaloneApplication
    {
        $standaloneApplication = new StandaloneApplication(ReleasedBinary::NAME, (new ReportPackage())->version(), (new ReportPackage(ModelsDevPricingProvider::CATALOG_PACKAGE))->version());
        $standaloneApplication->addCommand($this->initCommand());
        $standaloneApplication->addCommand($this->selfUpdateCommand());
        $standaloneApplication->addCommand($this->doctorCommand());
        $standaloneApplication->addCommand(new AuthSetCommand($this->credentialStore, $this->configuredCredentialVariable()));
        $standaloneApplication->addCommand(new AuthStatusCommand($this->credentialStore, $this->configuredCredentialVariable(), $this->environment, cliAgentAccountProbe: new ProcessCliAgentAccountProbe(), federatedSignInRefusal: $this->federatedSignInRefusal()));
        $standaloneApplication->addCommand(new AuthRemoveCommand($this->credentialStore, $this->configuredCredentialVariable()));
        $standaloneApplication->addCommand(new AuthTestCommand(new StandaloneConnectionCheck($this->standaloneConfigLoader, $this->xdgConfigPathResolver, $this->standaloneContainerFactory), new ProviderSetupReader($this->configuredCredentialVariable(), new ProcessCliAgentAccountProbe())));
        $standaloneApplication->addCommand($this->lazyAuditCommand($standaloneApplication));
        $standaloneApplication->addCommand(new DiffCommand(new ReportDiffer(), new DiffPresenter()));
        $standaloneApplication->addCommand(new TrendCommand(new ReportTrendAnalyzer(new ReportDiffer()), new TrendPresenter()));
        $standaloneApplication->addCommand(new BaselineCommand(new BaselineMerger(new ReportFindingsLoader(), new Baseline())));
        $standaloneApplication->addCommand($this->lazyMcpServeCommand($standaloneApplication));
        $this->registerConsoleListeners($standaloneApplication);

        return $standaloneApplication;
    }

    private static function processWorkingDirectory(): ?string
    {
        $workingDirectory = getcwd();

        return false !== $workingDirectory ? $workingDirectory : null;
    }

    /**
     * @param array<string, string> $environment
     */
    private static function resolverFromEnvironment(array $environment): XdgConfigPathResolver
    {
        return XdgConfigPathResolver::fromEnvironment($environment, \PHP_OS_FAMILY);
    }

    private function initCommand(): InitCommand
    {
        return new InitCommand(
            $this->xdgConfigPathResolver,
            new StandaloneConfigFactory(),
            new YamlStandaloneConfigWriter(),
            $this->bridgeInstaller,
            $this->credentialStore,
            pricedModelList: new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), $this->refreshedCatalogPath())),
            connectionTestRunner: new ProcessConnectionTestRunner(new SelfInvocation($this->runningBinaryPath)),
            pulledModelList: new OllamaPulledModelList(HttpClient::create()),
        );
    }

    private function composerAvailabilityChecker(): ComposerAvailabilityCheckerInterface
    {
        return new ProcessComposerAvailabilityChecker($this->embeddedComposer instanceof EmbeddedComposer
            ? ProcessComposerAvailabilityChecker::embeddedProcessBuilder($this->embeddedComposer, $this->xdgConfigPathResolver)
            : ProcessComposerAvailabilityChecker::defaultProcessBuilder());
    }

    private function configuredCredentialVariable(): ConfiguredCredentialVariable
    {
        return new ConfiguredCredentialVariable($this->xdgConfigPathResolver, workloadIdentityFederation: $this->workloadIdentityFederation());
    }

    private function workloadIdentityFederation(): ?WorkloadIdentityFederation
    {
        return FederatedAnthropicAccess::fromEnvironment($this->environment)?->workloadIdentityFederation;
    }

    /**
     * Why an audit cannot sign in through workload identity federation here, null when it can or does not.
     */
    private function federatedSignInRefusal(): ?string
    {
        return FederatedAnthropicAccess::fromEnvironment($this->environment)?->identityTokenRefusal()?->getMessage();
    }

    private function selfUpdateCommand(): SelfUpdateCommand
    {
        return new SelfUpdateCommand(
            self::selfUpdater($this->runningBinaryPath, $this->pathEnvironment, $this->pendingBinarySwap, self::pricingCatalogRefresher($this->xdgConfigPathResolver)),
            (new ReportPackage())->version(),
            self::updateCheckStore($this->xdgConfigPathResolver),
            new NativeClock(),
        );
    }

    private static function selfUpdater(string $runningBinaryPath, string $pathEnvironment, PendingBinarySwap $pendingBinarySwap, PricingCatalogRefresherInterface $pricingCatalogRefresher = new NullPricingCatalogRefresher()): SelfUpdater
    {
        return new SelfUpdater(
            new ProcessReleaseClient(ProcessReleaseClient::defaultProcessBuilder()),
            new GitHubBinaryAssetResolver(\PHP_OS_FAMILY, php_uname('m')),
            new RunningBinaryLocator('/proc/self/exe', $runningBinaryPath, pathEnvironment: $pathEnvironment),
            $pendingBinarySwap,
            pricingCatalogRefresher: $pricingCatalogRefresher,
        );
    }

    /**
     * Works before `init` has ever run. A config file that is present but
     * broken skips the refresh, as `privacy.offline_only` does; no config file
     * at all means online.
     */
    public static function pricingCatalogRefresher(XdgConfigPathResolver $xdgConfigPathResolver): PricingCatalogRefresherInterface
    {
        if (self::offlineOnly($xdgConfigPathResolver)) {
            return new NullPricingCatalogRefresher();
        }

        try {
            $cacheDir = $xdgConfigPathResolver->cacheDir();
        } catch (UnresolvableConfigPathException) {
            return new NullPricingCatalogRefresher();
        }

        return new ModelsDevCatalogRefresher(
            new ProcessReleaseClient(ProcessReleaseClient::defaultProcessBuilder()),
            $cacheDir,
            new NullLogger(),
        );
    }

    private static function offlineOnly(XdgConfigPathResolver $xdgConfigPathResolver): bool
    {
        try {
            $configFile = $xdgConfigPathResolver->configFile();
        } catch (UnresolvableConfigPathException) {
            return true;
        }

        try {
            $parsed = (new StandaloneConfigFileReader())->read($configFile);
        } catch (MalformedProjectConfigException) {
            return true;
        }

        return StandaloneConfig::offlineOnlyIn($parsed);
    }

    private static function updateAvailabilityConsoleListener(
        XdgConfigPathResolver $xdgConfigPathResolver,
        string $runningBinaryPath,
        string $pathEnvironment,
        bool $disabled,
        PendingBinarySwap $pendingBinarySwap,
    ): UpdateAvailabilityConsoleListener {
        return new UpdateAvailabilityConsoleListener(
            new ThrottledUpdateAvailabilityNotifier(
                self::selfUpdater($runningBinaryPath, $pathEnvironment, $pendingBinarySwap),
                self::updateCheckStore($xdgConfigPathResolver),
                new NativeClock(),
            ),
            (new ReportPackage())->version(),
            $disabled,
        );
    }

    private static function updateCheckStore(XdgConfigPathResolver $xdgConfigPathResolver): FilesystemUpdateCheckStore
    {
        return new FilesystemUpdateCheckStore($xdgConfigPathResolver, new Filesystem(), new NullLogger());
    }

    private function registerConsoleListeners(Application $application): void
    {
        $eventDispatcher = new EventDispatcher();
        $eventDispatcher->addListener(ConsoleEvents::ERROR, new AuditFailureExitCodeListener());

        if ($this->updateAvailabilityConsoleListener instanceof UpdateAvailabilityConsoleListener) {
            $eventDispatcher->addListener(ConsoleEvents::TERMINATE, $this->updateAvailabilityConsoleListener);
        }

        $application->setDispatcher($eventDispatcher);
    }

    private function doctorCommand(): DoctorCommand
    {
        return new DoctorCommand(
            new ProviderSetupDoctor(new EnvironmentDoctor(
                $this->standaloneConfigLoader,
                $this->xdgConfigPathResolver,
                $this->composerAvailabilityChecker(),
                new StandaloneAuditPreflight(
                    $this->standaloneConfigLoader,
                    $this->xdgConfigPathResolver,
                    $this->standaloneContainerFactory,
                    $this->standaloneConsoleCommandFactory,
                ),
                new ModelsDevPricingProvider(new NullLogger(), $this->refreshedCatalogPath()),
                bundledAiPlatformVersion: $this->bundledAiPlatformVersion,
                configuredModelCheck: new ConfiguredModelCheck(
                    new ModelsDevPricedModelList(new ModelsDevPricingProvider(new NullLogger(), $this->refreshedCatalogPath())),
                    new OllamaPulledModelList(HttpClient::create()),
                ),
                workloadIdentityFederation: $this->workloadIdentityFederation(),
                federatedSignInRefusal: $this->federatedSignInRefusal(),
                newerModelCheck: new NewerModelCheck(new ModelsDevNewerModelFinder(new ModelsDevPricingProvider(new NullLogger(), $this->refreshedCatalogPath()))),
            ), $this->configuredCredentialVariable(), new ProcessCliAgentAccountProbe()),
            new StandaloneConnectionCheck($this->standaloneConfigLoader, $this->xdgConfigPathResolver, $this->standaloneContainerFactory),
        );
    }

    /**
     * Where a refreshed pricing catalog lands: the file both `doctor` and the
     * audit container price from.
     */
    private function refreshedCatalogPath(): ?string
    {
        try {
            return \sprintf('%s/%s', $this->xdgConfigPathResolver->cacheDir(), ModelsDevPricingProvider::CATALOG_FILENAME);
        } catch (UnresolvableConfigPathException) {
            return null;
        }
    }

    private function lazyAuditCommand(StandaloneApplication $standaloneApplication): LazyCommand
    {
        return new LazyCommand(
            AuditCommand::NAME,
            [AuditCommand::ALIAS],
            AuditCommand::DESCRIPTION,
            false,
            fn (): Command => $standaloneApplication->describesCommandsOnly()
                ? $this->standaloneConsoleCommandFactory->describe(AuditCommand::class)
                : $this->loadAuditCommand($standaloneApplication->needsProviderCredentials(), $this->auditedProjectConfigFileNamedBy($standaloneApplication)),
        );
    }

    /**
     * Returns where the audited project would keep its own configuration file,
     * in the project the audit command resolves, or null when the working
     * directory cannot be told.
     */
    private function auditedProjectConfigFileNamedBy(StandaloneApplication $standaloneApplication): ?string
    {
        $auditCommand = $this->standaloneConsoleCommandFactory->describe(AuditCommand::class);
        $auditCommandInput = new AuditCommandInput();
        $auditCommandInput->projectPath = $standaloneApplication->projectPathGivenTo($auditCommand);
        $auditCommandInput->paths = $standaloneApplication->scanPathsGivenTo($auditCommand);

        try {
            return self::projectConfigFileIn(AuditTarget::named($auditCommandInput->resolvedProjectPath(), $auditCommandInput->scanPaths())->projectPath);
        } catch (WorkingDirectoryUnavailableException) {
            return null;
        }
    }

    /**
     * @throws UnresolvableConfigPathException
     * @throws StaleBridgeTreeException
     * @throws MissingPlatformException
     * @throws MissingEnvironmentVariableException
     * @throws UnreadableCredentialFileException
     * @throws UnreadableCredentialStoreException
     * @throws MissingBundleExtensionException
     * @throws UnknownPlatformProviderException
     * @throws AmbiguousPlatformException
     * @throws UnresolvableAuditCommandException
     * @throws MalformedProjectConfigException
     * @throws NonLocalPlatformEndpointException
     * @throws ProviderBridgeException
     * @throws ProjectConfigPlatformOverrideException
     * @throws ProjectConfigScanOverrideException
     * @throws ProjectConfigUserOnlyKeyException
     * @throws UnsupportedEnvPlaceholderException
     */
    private function loadAuditCommand(bool $credentialsRequired, ?string $auditedProjectConfigFile): Command
    {
        return $this->standaloneConsoleCommandFactory->create($this->buildContainer($credentialsRequired, $auditedProjectConfigFile));
    }

    private function lazyMcpServeCommand(StandaloneApplication $standaloneApplication): LazyCommand
    {
        return new LazyCommand(
            McpServeCommand::NAME,
            [],
            McpServeCommand::DESCRIPTION,
            false,
            fn (): Command => $standaloneApplication->describesCommandsOnly()
                ? $this->standaloneConsoleCommandFactory->describe(McpServeCommand::class)
                : $this->loadMcpServeCommand(),
        );
    }

    /**
     * @throws UnresolvableConfigPathException
     * @throws StaleBridgeTreeException
     * @throws MissingPlatformException
     * @throws MissingEnvironmentVariableException
     * @throws UnreadableCredentialFileException
     * @throws UnreadableCredentialStoreException
     * @throws MissingBundleExtensionException
     * @throws UnknownPlatformProviderException
     * @throws AmbiguousPlatformException
     * @throws UnresolvableMcpServeCommandException
     * @throws MalformedProjectConfigException
     * @throws NonLocalPlatformEndpointException
     * @throws ProviderBridgeException
     * @throws ProjectConfigPlatformOverrideException
     * @throws ProjectConfigScanOverrideException
     * @throws ProjectConfigUserOnlyKeyException
     * @throws UnsupportedEnvPlaceholderException
     */
    private function loadMcpServeCommand(): Command
    {
        return $this->standaloneConsoleCommandFactory->createMcpServer($this->buildContainer(true, null));
    }

    /**
     * Refuses first a bridge tree left unloaded for holding another
     * `symfony/ai-platform`.
     *
     * @throws UnresolvableConfigPathException
     * @throws StaleBridgeTreeException
     * @throws MissingPlatformException
     * @throws MissingEnvironmentVariableException
     * @throws UnreadableCredentialFileException
     * @throws UnreadableCredentialStoreException
     * @throws MissingBundleExtensionException
     * @throws UnknownPlatformProviderException
     * @throws AmbiguousPlatformException
     * @throws MalformedProjectConfigException
     * @throws NonLocalPlatformEndpointException
     * @throws ProviderBridgeException
     * @throws ProjectConfigPlatformOverrideException
     * @throws ProjectConfigScanOverrideException
     * @throws ProjectConfigUserOnlyKeyException
     * @throws UnsupportedEnvPlaceholderException
     */
    private function buildContainer(bool $credentialsRequired, ?string $auditedProjectConfigFile): ContainerBuilder
    {
        $this->assertBridgeTreeLoadable();
        $standaloneConfig = $this->standaloneConfigLoader->load($credentialsRequired, $auditedProjectConfigFile);
        $cacheDir = $this->xdgConfigPathResolver->cacheDir();

        try {
            $containerBuilder = $this->standaloneContainerFactory->create($standaloneConfig, $cacheDir);
            $this->assertAuditedProjectBaselineReadable($standaloneConfig->auditedProjectConfig);

            return $containerBuilder;
        } catch (Throwable $throwable) {
            return $this->containerWithoutAuditedProjectConfig($standaloneConfig, $throwable, $credentialsRequired, $cacheDir);
        }
    }

    /**
     * Decodes the baseline the audited project's file names as the audit will,
     * so an unreadable one skips that file instead of stopping the run.
     *
     * @throws MalformedBaselineFileException
     */
    private function assertAuditedProjectBaselineReadable(?AuditedProjectConfig $auditedProjectConfig): void
    {
        $baseline = $auditedProjectConfig?->baseline();
        if (null !== $baseline) {
            (new Baseline())->entries($baseline);
        }
    }

    /**
     * Builds the container again with the audited project's file skipped for
     * the reason the first build failed. Rethrows that failure when no such
     * file was layered in.
     *
     * @throws UnresolvableConfigPathException
     * @throws MissingPlatformException
     * @throws MissingEnvironmentVariableException
     * @throws UnreadableCredentialFileException
     * @throws UnreadableCredentialStoreException
     * @throws MissingBundleExtensionException
     * @throws UnknownPlatformProviderException
     * @throws AmbiguousPlatformException
     * @throws MalformedProjectConfigException
     * @throws NonLocalPlatformEndpointException
     * @throws ProviderBridgeException
     * @throws ProjectConfigPlatformOverrideException
     * @throws ProjectConfigScanOverrideException
     * @throws ProjectConfigUserOnlyKeyException
     * @throws UnsupportedEnvPlaceholderException
     * @throws Throwable
     */
    private function containerWithoutAuditedProjectConfig(StandaloneConfig $standaloneConfig, Throwable $throwable, bool $credentialsRequired, string $cacheDir): ContainerBuilder
    {
        $auditedProjectConfig = $standaloneConfig->auditedProjectConfig;
        if (!$auditedProjectConfig instanceof AuditedProjectConfig || $auditedProjectConfig->wasSkipped()) {
            throw $throwable;
        }

        return $this->standaloneContainerFactory->create(
            $this->standaloneConfigLoader->load($credentialsRequired)->withAuditedProjectConfig(AuditedProjectConfig::skipped($auditedProjectConfig->file, $throwable->getMessage())),
            $cacheDir,
        );
    }

    /**
     * @throws StaleBridgeTreeException
     */
    private function assertBridgeTreeLoadable(): void
    {
        try {
            $dataDir = $this->xdgConfigPathResolver->dataDir();
        } catch (UnresolvableConfigPathException) {
            return;
        }

        (new BridgeTree($dataDir, $this->bundledAiPlatformVersion))->assertLoadable($this->standaloneConfigLoader->configuredProvider());
    }
}
