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

use Castor\Attribute\AsTask;
use VinceAmstoutz\SymfonySecurityAuditor\Tooling\Eval\EvalBaseline;
use VinceAmstoutz\SymfonySecurityAuditor\Tooling\Eval\EvalReport;
use VinceAmstoutz\SymfonySecurityAuditor\Tooling\Eval\EvalScorer;
use VinceAmstoutz\SymfonySecurityAuditor\Tooling\Eval\GroundTruthManifest;

use function Castor\context;
use function Castor\fs;
use function Castor\io;
use function Castor\run;

#[AsTask(name: 'up', description: 'Install dependencies')]
function setup(): void
{
    run('docker compose up --wait');
}

#[AsTask(name: 'down', description: 'Stop all containers and remove orphans')]
function down(): void
{
    run('docker compose down --remove-orphans');
}

#[AsTask(name: 'release:prepare', description: 'Promote the Unreleased changelog section to X.Y.Z Codename, add its link reference, bump every version pin, then run release:check')]
function releasePrepare(string $version, string $codename): void
{
    run(['sh', '.github/scripts/release.sh', 'prepare', $version, $codename]);
}

#[AsTask(name: 'release:check', description: 'Check that the changelog releases X.Y.Z with every pull request link and that every version pin points at it')]
function releaseCheck(string $version): void
{
    run(['sh', '.github/scripts/release.sh', 'check', $version]);
}

#[AsTask(name: 'release:bump', description: 'Rewrite every release version pin (schema $id, GitHub Action uses: examples) to the given X.Y.Z tag')]
function releaseBump(string $version): void
{
    run(['sh', '.github/scripts/release.sh', 'bump', $version]);
}

#[AsTask(name: 'compat:record', description: 'Record the compatibility fixtures from a release tag, or from a checkout of one that has its vendor/ installed')]
function compatRecord(string $tagOrCheckout): void
{
    $checkout = is_dir($tagOrCheckout) ? rtrim($tagOrCheckout, '/') : sprintf('var/compat/%s', $tagOrCheckout);
    $release = is_dir($tagOrCheckout)
        ? trim(run(['git', '-C', $checkout, 'describe', '--tags', '--exact-match'], context()->withQuiet())->getOutput())
        : $tagOrCheckout;

    if (1 !== preg_match('/^\\d+\\.\\d+\\.\\d+$/', $release)) {
        io()->error(sprintf('"%s" is not a X.Y.Z release tag.', $release));

        exit(1);
    }

    if (!is_dir($checkout)) {
        run(['git', 'worktree', 'add', '--detach', $checkout, $release]);
        run(['docker', 'compose', 'exec', 'php', 'composer', 'install', '--no-interaction', '--no-progress', sprintf('--working-dir=%s', $checkout)]);
    }

    run(['docker', 'compose', 'exec', 'php', 'php', 'tools/Compat/record-configuration.php', $checkout, $release]);
    run(['docker', 'compose', 'exec', '--user', sprintf('%d:%d', posix_getuid(), posix_getgid()), 'php', 'php', 'tools/Compat/record.php', $checkout, $release]);

    io()->success(sprintf('Recorded the compatibility fixtures from %s. Empty the accepted-differences.php files and the roave baseline: they list differences from the previous release.', $release));
}

#[AsTask(name: 'compat:install', description: 'Install the dependencies on the Symfony version the compatibility fixtures were recorded on, as the Compatibility job does')]
function compatInstall(): void
{
    run(['docker', 'compose', 'exec', 'php', 'composer', 'global', 'config', '--no-plugins', 'allow-plugins.symfony/flex', 'true']);
    run(['docker', 'compose', 'exec', 'php', 'composer', 'global', 'require', '--no-interaction', '--no-progress', 'symfony/flex']);
    run(['docker', 'compose', 'exec', '--env', 'SYMFONY_REQUIRE=7.4.*', 'php', 'composer', 'update', '--no-interaction', '--no-progress']);

    io()->success('Symfony is on the version the compatibility fixtures were recorded on: run the compatibility suite now. Run composer update to go back to the latest versions.');
}

#[AsTask(name: 'compat:draft', description: 'Replay the compatibility scenarios on this tree and print draft accepted-differences.php entries for every difference not yet accepted')]
function compatDraft(): void
{
    run(['docker', 'compose', 'exec', 'php', 'php', 'tools/Compat/draft-accepted.php']);
}

#[AsTask(name: 'eval', description: 'Audit a ground-truth fixture and score detection precision/recall against its manifest')]
function evaluate(
    string $target = 'examples/vulnerable-app',
    string $groundTruth = 'examples/vulnerable-app/ground-truth.json',
    float $minPrecision = 0.0,
    float $minRecall = 0.0,
    string $apiKeyEnv = 'ANTHROPIC_API_KEY',
    string $baseline = 'examples/vulnerable-app/eval-baseline.json',
    bool $writeBaseline = false,
): void {
    registerProjectAutoloader();
    fs()->mkdir('var');
    $reportPath = sprintf('var/ssa-eval-%s.json', bin2hex(random_bytes(4)));

    io()->section('Running the auditor against the fixture (uses real LLM calls)');
    $audit = run(
        ['docker', 'compose', 'exec', '-e', $apiKeyEnv, 'php', 'examples/vulnerable-app/bin/console', 'audit:run', $target, '--format=json', '--output='.$reportPath],
        context()->withAllowFailure(),
    );

    if (!is_file($reportPath)) {
        io()->error(sprintf('The audit wrote no report (exit code %d). Run "composer install" in examples/vulnerable-app and export %s first.', $audit->getExitCode(), $apiKeyEnv));

        exit(1);
    }

    $manifest = GroundTruthManifest::fromFile($groundTruth);
    $evalReport = (new EvalScorer())->score($manifest, actualFindingsFromReport($reportPath));

    printEvalReport($evalReport);

    if (!$evalReport->meetsThresholds($minPrecision, $minRecall)) {
        io()->error(sprintf('Below thresholds: precision >= %.2f and recall >= %.2f required.', $minPrecision, $minRecall));

        exit(1);
    }

    if ($writeBaseline) {
        writeEvalBaseline($baseline, $evalReport);

        return;
    }

    assertNoEvalDrift($baseline, $evalReport);

    io()->success('Detection quality meets the configured thresholds.');
}

/** Castor loads no Composer autoloader and the Docker setup keeps vendor/ inside the container. */
function registerProjectAutoloader(): void
{
    spl_autoload_register(static function (string $class): void {
        $namespaceDirectories = [
            'VinceAmstoutz\\SymfonySecurityAuditor\\Tooling\\' => __DIR__.'/tools/',
            'VinceAmstoutz\\SymfonySecurityAuditor\\' => __DIR__.'/src/',
        ];

        foreach ($namespaceDirectories as $namespace => $directory) {
            if (str_starts_with($class, $namespace)) {
                require $directory.str_replace('\\', '/', substr($class, strlen($namespace))).'.php';

                return;
            }
        }
    });
}

function writeEvalBaseline(string $baseline, EvalReport $evalReport): void
{
    if (false === file_put_contents($baseline, EvalBaseline::fromReport($evalReport)->toJson())) {
        io()->error(sprintf('Could not write the eval baseline to %s. Check the path exists and is writable.', $baseline));

        exit(1);
    }

    io()->success(sprintf('Recorded this run as the eval baseline in %s. Commit it alongside the change it certifies.', $baseline));
}

/**
 * Detection quality is the only gate that proves a wide no-behaviour-change
 * refactor still finds the same vulnerabilities: coverage and MSI only prove
 * the code still executes. A missing baseline is reported, not ignored.
 */
function assertNoEvalDrift(string $baseline, EvalReport $evalReport): void
{
    if (!is_file($baseline)) {
        io()->warning(sprintf('No eval baseline at %s, so detection quality was not compared. Record one with `bin/castor eval --write-baseline`.', $baseline));

        return;
    }

    $drift = EvalBaseline::fromFile($baseline)->driftAgainst($evalReport);
    if ([] === $drift) {
        io()->writeln(sprintf('  <info>OK</info> Detection quality matches the baseline in %s.', $baseline));

        return;
    }

    io()->error(sprintf('Detection quality drifted from the baseline in %s:', $baseline));
    io()->listing($drift);

    exit(1);
}

/**
 * @return list<array{file: string, type: string}>
 */
function actualFindingsFromReport(string $reportPath): array
{
    $decoded = json_decode((string) file_get_contents($reportPath), true, flags: \JSON_THROW_ON_ERROR);
    $vulnerabilities = is_array($decoded) ? ($decoded['vulnerabilities'] ?? []) : [];

    $findings = [];
    foreach (is_array($vulnerabilities) ? $vulnerabilities : [] as $vulnerability) {
        if (is_array($vulnerability) && is_string($vulnerability['file'] ?? null) && is_string($vulnerability['type'] ?? null)) {
            $findings[] = ['file' => $vulnerability['file'], 'type' => $vulnerability['type']];
        }
    }

    return $findings;
}

function printEvalReport(EvalReport $evalReport): void
{
    $rows = [];
    foreach ([$evalReport->overall, ...$evalReport->perClass] as $classScore) {
        $rows[] = [
            $classScore->type,
            sprintf('%.0f%%', $classScore->precision() * 100),
            sprintf('%.0f%%', $classScore->recall() * 100),
            sprintf('%.2f', $classScore->f1()),
            sprintf('%d / %d / %d', $classScore->truePositives, $classScore->falsePositives, $classScore->falseNegatives),
        ];
    }

    io()->table(['Class', 'Precision', 'Recall', 'F1', 'TP / FP / FN'], $rows);
}

#[AsTask(name: 'lint', description: 'Check code style and analyze code')]
function lint(): void
{
    runCodeQualityTools();
}

#[AsTask(name: 'lint:fix', description: 'Fix code style and apply refactorings')]
function fix(): void
{
    runCodeQualityTools(fixMode: true);
}

#[AsTask(name: 'lint:docs', description: 'Check Markdown formatting and the prose of Markdown and comments (fast pre-push check)')]
function lintDocs(): void
{
    $userFlag = sprintf('--user %d:%d', posix_getuid(), posix_getgid());

    io()->section('Prettier Markdown');
    run(sprintf(
        'docker run --rm %s -v "%s:/work" -w /work tmknom/prettier:3.6.2 --check "**/*.md"',
        $userFlag,
        getcwd(),
    ));

    io()->section('Markdown lint');
    run(sprintf(
        'docker run --rm %s -v "%s:/workdir" davidanson/markdownlint-cli2:latest',
        $userFlag,
        getcwd(),
    ));

    checkProse();

    io()->success('Markdown looks good.');
}

function checkProse(): void
{
    io()->section('Prose check');
    run('sh tests/Shell/prose_check_test.sh');
    run('sh .github/scripts/check-prose.sh');
}

function runCodeQualityTools(bool $fixMode = false): void
{
    $userFlag = sprintf('--user %d:%d', posix_getuid(), posix_getgid());

    io()->section('Prettier Markdown');
    run(sprintf(
        'docker run --rm %s -v "%s:/work" -w /work tmknom/prettier:3.6.2 --%s "**/*.md"',
        $userFlag,
        getcwd(),
        $fixMode ? 'write' : 'check',
    ));

    io()->section('Markdown lint');
    run(sprintf(
        'docker run --rm %s -v "%s:/workdir" davidanson/markdownlint-cli2:latest%s',
        $userFlag,
        getcwd(),
        $fixMode ? ' --fix' : '',
    ));

    io()->section('Composer Normalize');
    run('docker compose exec php composer normalize'.($fixMode ? '' : ' --dry-run'));

    io()->section('PHP CS Fixer');
    run('docker compose exec php vendor/bin/php-cs-fixer fix'.($fixMode ? '' : ' --dry-run --diff'));

    io()->section('Rector');
    run('docker compose exec php vendor/bin/rector process'.($fixMode ? '' : ' --dry-run'));

    io()->section('PHPStan');
    run('docker compose exec php vendor/bin/phpstan analyse --memory-limit=500M');

    io()->section('Deptrac');
    run('docker compose exec php vendor/bin/deptrac analyse --no-progress');

    io()->section('Swiss Knife');
    run('docker compose exec php vendor/bin/swiss-knife check-commented-code src tests tools');
    run('docker compose exec php vendor/bin/swiss-knife check-conflicts src tests tools');

    io()->section('Install script tests');
    run('sh tests/Shell/install_script_test.sh');

    io()->section('Pull request check tests');
    run('sh tests/Shell/pull_request_check_test.sh');

    io()->section('Review suggestion tests');
    run('sh tests/Shell/review_suggestions_test.sh');

    io()->section('Binary build plan tests');
    run('sh tests/Shell/plan_binary_build_test.sh');

    io()->section('Musl source tests');
    run('sh tests/Shell/fetch_musl_source_test.sh');

    io()->section('Superseded run tests');
    run('sh tests/Shell/run_until_superseded_test.sh');

    io()->section('Release script tests');
    run('sh tests/Shell/release_script_test.sh');

    io()->section('Claude hook tests');
    run('sh tests/Shell/claude_hooks_test.sh');

    io()->section('Changelog check');
    run('sh tests/Shell/changelog_check_test.sh');
    run('sh .github/scripts/check-changelog.sh CHANGELOG.md');

    checkProse();

    io()->section('PHPUnit');
    run('docker compose exec php vendor/bin/phpunit --coverage-clover=build/coverage/clover.xml --coverage-xml=build/coverage/coverage-xml --log-junit=build/coverage/junit.xml');

    io()->section('Infection');
    run('docker compose exec php php -d memory_limit=4G bin/infection --configuration=infection.json5 --threads=max --coverage=build/coverage --skip-initial-tests --min-msi=100 --min-covered-msi=100');

    io()->success($fixMode ? 'Fixing complete.' : 'Linting complete.');
}
