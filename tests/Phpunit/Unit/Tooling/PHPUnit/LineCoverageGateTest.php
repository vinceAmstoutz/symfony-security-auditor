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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Tooling\PHPUnit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Tooling\PHPUnit\LineCoverageGate;

final class LineCoverageGateTest extends TestCase
{
    public function test_a_report_below_the_minimum_fails_and_names_the_lines_that_never_executed(): void
    {
        $verdict = (new LineCoverageGate(100.0))->verdict($this->report(statements: 4, covered: 3, uncoveredLines: [19]));

        self::assertNotNull($verdict);
        self::assertFalse($verdict->passed);
        self::assertSame(
            \PHP_EOL.'[coverage] 75.00% (3/4) is below the required 100.00%.'.\PHP_EOL
            .'[coverage] never executed:'.\PHP_EOL
            .'  src/A.php:19'.\PHP_EOL,
            $verdict->message,
        );
    }

    public function test_a_report_that_meets_the_minimum_passes(): void
    {
        $verdict = (new LineCoverageGate(75.0))->verdict($this->report(statements: 4, covered: 3, uncoveredLines: [19]));

        self::assertNotNull($verdict);
        self::assertTrue($verdict->passed);
        self::assertSame(\PHP_EOL.'[coverage] 75.00% (3/4) meets the 75.00% threshold.'.\PHP_EOL, $verdict->message);
    }

    public function test_a_long_list_of_lines_that_never_executed_is_cut_at_forty(): void
    {
        $verdict = (new LineCoverageGate(100.0))->verdict($this->report(statements: 50, covered: 8, uncoveredLines: range(1, 42)));

        self::assertNotNull($verdict);
        self::assertStringEndsWith('  src/A.php:40'.\PHP_EOL.'  … and 2 more'.\PHP_EOL, $verdict->message);
    }

    public function test_a_shortfall_with_no_line_to_name_says_it_lies_outside_line_coverage(): void
    {
        $verdict = (new LineCoverageGate(100.0))->verdict($this->report(statements: 4, covered: 3, uncoveredLines: []));

        self::assertNotNull($verdict);
        self::assertStringEndsWith(
            'is below the required 100.00%.'.\PHP_EOL.'[coverage] the Clover report lists no uncovered statement: the shortfall is outside line coverage.'.\PHP_EOL,
            $verdict->message,
        );
    }

    #[DataProvider('reportsWithNothingToCover')]
    public function test_a_report_with_no_statement_to_cover_passes(string $report): void
    {
        $verdict = (new LineCoverageGate(100.0))->verdict($report);

        self::assertNotNull($verdict);
        self::assertSame(\PHP_EOL.'[coverage] 100.00% (0/0) meets the 100.00% threshold.'.\PHP_EOL, $verdict->message);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function reportsWithNothingToCover(): iterable
    {
        yield 'no statement' => ['<coverage><project><metrics statements="0" coveredstatements="0"/></project></coverage>'];
        yield 'metrics without counts' => ['<coverage><project><metrics files="0"/></project></coverage>'];
    }

    #[DataProvider('reportsWithoutProjectMetrics')]
    public function test_a_report_without_project_metrics_gets_no_verdict(string $report): void
    {
        self::assertNull((new LineCoverageGate(100.0))->verdict($report));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function reportsWithoutProjectMetrics(): iterable
    {
        yield 'not xml' => ['this is not a report'];
        yield 'empty' => [''];
        yield 'no metrics' => ['<coverage><project><file name="src/A.php"/></project></coverage>'];
    }

    /**
     * @param list<int> $uncoveredLines
     */
    private function report(int $statements, int $covered, array $uncoveredLines): string
    {
        $lines = '';
        foreach ($uncoveredLines as $uncoveredLine) {
            $lines .= \sprintf('<line num="%d" type="stmt" count="0"/>', $uncoveredLine);
        }

        return \sprintf(
            '<coverage><project><file name="src/A.php">%s</file><metrics statements="%d" coveredstatements="%d"/></project></coverage>',
            $lines,
            $statements,
            $covered,
        );
    }
}
