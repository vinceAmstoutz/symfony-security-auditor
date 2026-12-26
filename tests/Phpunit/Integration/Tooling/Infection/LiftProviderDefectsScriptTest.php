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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Tooling\Infection;

use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\Process\Process;

final class LiftProviderDefectsScriptTest extends TestCase
{
    private const string PROVIDER_CASE = 'App\Tests\VoterTest::test_it_decides with data set "an anonymous user"';

    private const string PLAIN_TEST = 'App\Tests\VoterTest::test_it_abstains_on_another_subject';

    private string $tmpDir;

    #[Override]
    protected function setUp(): void
    {
        $this->tmpDir = \sprintf('%s/ssa_lift_provider_defects_%s', sys_get_temp_dir(), bin2hex(random_bytes(6)));
        mkdir($this->tmpDir, 0o777, true);
        file_put_contents($this->tmpDir.'/junit.xml', '<testsuites><testsuite name="App\Tests\VoterTest"><testcase name="test_it_abstains_on_another_subject" class="App\Tests\VoterTest"/></testsuite></testsuites>');
    }

    #[Override]
    protected function tearDown(): void
    {
        (new Filesystem())->remove($this->tmpDir);
    }

    public function test_a_result_cache_that_holds_a_data_provider_defect_gains_a_mark_on_a_plain_test_of_its_class(): void
    {
        $resultCache = $this->resultCacheOfMutant('0a1b', ['version' => 2, 'defects' => [self::PROVIDER_CASE => 7], 'times' => [self::PROVIDER_CASE => 0.25]]);

        $this->lift();

        self::assertSame(
            ['version' => 2, 'defects' => [self::PROVIDER_CASE => 7, self::PLAIN_TEST => 1], 'times' => [self::PROVIDER_CASE => 0.25]],
            json_decode((string) file_get_contents($resultCache), true),
        );
    }

    #[DataProvider('filesThatAreNoResultCache')]
    public function test_a_file_that_is_no_result_cache_stays_as_it_is(string $content): void
    {
        $file = $this->tmpDir.'/infection/.phpunit.result.cache.0a1b/test-results';
        (new Filesystem())->dumpFile($file, $content);

        $process = $this->lift();

        self::assertSame([0, $content], [$process->getExitCode(), file_get_contents($file)]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function filesThatAreNoResultCache(): iterable
    {
        yield 'not json' => ['not a result cache'];
        yield 'json that is no object' => ['7'];
        yield 'no defects' => ['{"version":2,"times":{}}'];
        yield 'defects that are no map' => ['{"version":2,"defects":"none","times":{}}'];
    }

    public function test_it_fails_without_a_junit_report_to_read_the_plain_tests_from(): void
    {
        (new Filesystem())->remove($this->tmpDir.'/junit.xml');

        $process = $this->lift();

        self::assertSame(
            [1, \sprintf('[infection] "%s/junit.xml" is not a JUnit report.%s', $this->tmpDir, \PHP_EOL)],
            [$process->getExitCode(), $process->getErrorOutput()],
        );
    }

    public function test_it_says_how_many_result_caches_it_marked(): void
    {
        $this->resultCacheOfMutant('0a1b', ['version' => 2, 'defects' => [self::PROVIDER_CASE => 7], 'times' => []]);
        $this->resultCacheOfMutant('2c3d', ['version' => 2, 'defects' => [self::PLAIN_TEST => 7], 'times' => []]);

        self::assertSame(
            \sprintf('[infection] Marked 1 of 2 result caches: the class of a data-provider defect runs first.%s', \PHP_EOL),
            $this->lift()->getOutput(),
        );
    }

    public function test_phpunit_then_runs_a_recorded_data_provider_defect_before_any_other_class(): void
    {
        $filesystem = new Filesystem();
        $filesystem->dumpFile($this->tmpDir.'/EarlierTest.php', "<?php\nfinal class EarlierTest extends PHPUnit\\Framework\\TestCase\n{\n    public function test_it_passes(): void\n    {\n        self::assertTrue(true);\n    }\n}\n");
        $filesystem->dumpFile($this->tmpDir.'/LaterTest.php', "<?php\nfinal class LaterTest extends PHPUnit\\Framework\\TestCase\n{\n    public function test_it_passes(): void\n    {\n        self::assertTrue(true);\n    }\n\n    #[PHPUnit\\Framework\\Attributes\\DataProvider('cases')]\n    public function test_it_fails(bool \$expected): void\n    {\n        self::assertTrue(\$expected);\n    }\n\n    public static function cases(): iterable\n    {\n        yield 'the failing case' => [false];\n    }\n}\n");
        $filesystem->dumpFile($this->tmpDir.'/phpunit.xml', \sprintf('<phpunit bootstrap="%s/vendor/autoload.php" cacheDirectory="%s/infection/.phpunit.result.cache.0a1b" executionOrder="defects"><testsuites><testsuite name="mutant"><file>%2$s/EarlierTest.php</file><file>%2$s/LaterTest.php</file></testsuite></testsuites></phpunit>', \dirname(__DIR__, 5), $this->tmpDir));
        $this->phpunit('--log-junit', $this->tmpDir.'/junit.xml');

        $this->lift();

        self::assertStringContainsString('Tests: 1, Assertions: 1, Failures: 1', $this->phpunit('--stop-on-failure')->getOutput());
    }

    private function phpunit(string ...$options): Process
    {
        $process = new Process([\PHP_BINARY, \dirname(__DIR__, 5).'/vendor/phpunit/phpunit/phpunit', '--configuration', $this->tmpDir.'/phpunit.xml', ...$options]);
        $process->run();

        return $process;
    }

    private function lift(): Process
    {
        $process = new Process([\PHP_BINARY, \dirname(__DIR__, 5).'/tools/Infection/lift-provider-defects.php', $this->tmpDir.'/junit.xml', $this->tmpDir.'/infection']);
        $process->run();

        return $process;
    }

    /**
     * @param array<string, mixed> $content
     */
    private function resultCacheOfMutant(string $mutantHash, array $content): string
    {
        $resultCache = \sprintf('%s/infection/.phpunit.result.cache.%s/test-results', $this->tmpDir, $mutantHash);
        (new Filesystem())->dumpFile($resultCache, (string) json_encode($content));

        return $resultCache;
    }
}
