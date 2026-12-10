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
    public function test_it_tells_whether_a_person_reads_the_report(OutputFormat $outputFormat, bool $readByPeople): void
    {
        self::assertSame($readByPeople, $outputFormat->isReadByPeople());
    }

    /** @return iterable<string, array{OutputFormat, bool}> */
    public static function formats(): iterable
    {
        yield 'console' => [OutputFormat::Console, true];
        yield 'executive' => [OutputFormat::Executive, true];
        yield 'HTML' => [OutputFormat::Html, true];
        yield 'Markdown' => [OutputFormat::Markdown, true];
        yield 'JSON' => [OutputFormat::Json, false];
        yield 'SARIF' => [OutputFormat::Sarif, false];
        yield 'JUnit' => [OutputFormat::Junit, false];
        yield 'GitHub annotations' => [OutputFormat::GithubAnnotations, false];
        yield 'GitHub pull-request comment' => [OutputFormat::GithubComment, false];
    }
}
