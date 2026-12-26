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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tooling\PHPUnit;

/**
 * Judges the line coverage of a Clover report against a minimum percentage.
 */
final readonly class LineCoverageGate
{
    private const int MAXIMUM_REPORTED_LINES = 40;

    public function __construct(
        private float $minimumCoverage,
    ) {}

    /**
     * Null for a report that holds no project metrics.
     */
    public function verdict(string $cloverReport): ?LineCoverageVerdict
    {
        if (1 !== preg_match('/.*(<metrics\b[^>]*>)/s', $cloverReport, $matches)) {
            return null;
        }

        $statements = $this->readMetric($matches[1], 'statements');
        $covered = $this->readMetric($matches[1], 'coveredstatements');
        $percentage = $statements > 0 ? $covered / $statements * 100 : 100.0;

        if ($percentage + 1.0e-9 >= $this->minimumCoverage) {
            return new LineCoverageVerdict(
                true,
                \sprintf('%s[coverage] %.2f%% (%d/%d) meets the %.2f%% threshold.%s', \PHP_EOL, $percentage, $covered, $statements, $this->minimumCoverage, \PHP_EOL),
            );
        }

        return new LineCoverageVerdict(
            false,
            \sprintf('%s[coverage] %.2f%% (%d/%d) is below the required %.2f%%.%s', \PHP_EOL, $percentage, $covered, $statements, $this->minimumCoverage, \PHP_EOL)
            .$this->uncoveredDetail($cloverReport),
        );
    }

    private function uncoveredDetail(string $cloverReport): string
    {
        $uncovered = UncoveredLines::in($cloverReport);
        if ([] === $uncovered) {
            return \sprintf('[coverage] the Clover report lists no uncovered statement: the shortfall is outside line coverage.%s', \PHP_EOL);
        }

        $detail = \sprintf('[coverage] never executed:%s', \PHP_EOL);
        foreach (\array_slice($uncovered, 0, self::MAXIMUM_REPORTED_LINES) as $line) {
            $detail .= \sprintf('  %s%s', $line, \PHP_EOL);
        }

        return $detail.$this->truncationNotice(\count($uncovered));
    }

    private function truncationNotice(int $total): string
    {
        return $total > self::MAXIMUM_REPORTED_LINES
            ? \sprintf('  … and %d more%s', $total - self::MAXIMUM_REPORTED_LINES, \PHP_EOL)
            : '';
    }

    private function readMetric(string $metricsTag, string $attribute): int
    {
        if (1 !== preg_match('/\b'.preg_quote($attribute, '/').'="(\d+)"/', $metricsTag, $match)) {
            return 0;
        }

        return (int) $match[1];
    }
}
