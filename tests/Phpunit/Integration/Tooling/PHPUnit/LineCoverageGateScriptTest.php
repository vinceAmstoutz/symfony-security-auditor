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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Tooling\PHPUnit;

use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\Process\Process;

final class LineCoverageGateScriptTest extends TestCase
{
    private string $tmpDir;

    #[Override]
    protected function setUp(): void
    {
        $this->tmpDir = \sprintf('%s/ssa_line_coverage_gate_%s', sys_get_temp_dir(), bin2hex(random_bytes(6)));
        mkdir($this->tmpDir, 0o777, true);
    }

    #[Override]
    protected function tearDown(): void
    {
        (new Filesystem())->remove($this->tmpDir);
    }

    public function test_a_report_below_the_minimum_fails_the_command(): void
    {
        $process = $this->gate($this->report(statements: 4, covered: 3));

        self::assertSame(1, $process->getExitCode());
        self::assertStringContainsString('[coverage] 75.00% (3/4) is below the required 100.00%.', $process->getErrorOutput());
    }

    public function test_a_report_that_meets_the_minimum_passes_the_command(): void
    {
        $process = $this->gate($this->report(statements: 4, covered: 4));

        self::assertSame(0, $process->getExitCode());
        self::assertStringContainsString('[coverage] 100.00% (4/4) meets the 100.00% threshold.', $process->getOutput());
    }

    #[DataProvider('pathsThatHoldNoUsableReport')]
    public function test_a_path_that_holds_no_usable_report_fails_the_command(string $content): void
    {
        $cloverPath = $this->tmpDir.'/clover.xml';
        if ('' !== $content) {
            file_put_contents($cloverPath, $content);
        }

        $process = $this->gate($cloverPath);

        self::assertSame(1, $process->getExitCode());
        self::assertSame(\sprintf('[coverage] "%s" is not a Clover report with project metrics.%s', $cloverPath, \PHP_EOL), $process->getErrorOutput());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function pathsThatHoldNoUsableReport(): iterable
    {
        yield 'no file' => [''];
        yield 'a report without project metrics' => ['<coverage><project/></coverage>'];
    }

    private function gate(string $cloverPath): Process
    {
        $process = new Process([\PHP_BINARY, \dirname(__DIR__, 5).'/tools/PHPUnit/line-coverage-gate.php', $cloverPath]);
        $process->run();

        return $process;
    }

    private function report(int $statements, int $covered): string
    {
        $cloverPath = $this->tmpDir.'/clover.xml';
        file_put_contents($cloverPath, \sprintf('<coverage><project><metrics statements="%d" coveredstatements="%d"/></project></coverage>', $statements, $covered));

        return $cloverPath;
    }
}
