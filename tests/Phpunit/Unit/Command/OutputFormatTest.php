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

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Command\OutputFormat;

final class OutputFormatTest extends TestCase
{
    #[DataProvider('formats')]
    public function test_it_tells_whether_a_program_reads_the_report(OutputFormat $outputFormat, bool $machineReadable): void
    {
        self::assertSame($machineReadable, $outputFormat->isMachineReadable());
    }

    /** @return iterable<string, array{OutputFormat, bool}> */
    public static function formats(): iterable
    {
        yield 'console' => [OutputFormat::Console, false];
        yield 'executive' => [OutputFormat::Executive, false];
        yield 'HTML' => [OutputFormat::Html, false];
        yield 'Markdown' => [OutputFormat::Markdown, false];
        yield 'JSON' => [OutputFormat::Json, true];
        yield 'SARIF' => [OutputFormat::Sarif, true];
        yield 'JUnit' => [OutputFormat::Junit, true];
        yield 'GitHub annotations' => [OutputFormat::GithubAnnotations, true];
        yield 'GitHub pull-request comment' => [OutputFormat::GithubComment, true];
    }
}
