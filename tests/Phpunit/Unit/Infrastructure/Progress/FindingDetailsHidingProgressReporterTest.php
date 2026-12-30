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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Infrastructure\Progress;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Output\BufferedOutput;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\ProgressEvent;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Progress\FindingDetailsHidingProgressReporter;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Progress\PlainProgressReporter;

final class FindingDetailsHidingProgressReporterTest extends TestCase
{
    public function test_it_reports_how_many_findings_there_are_but_not_what_or_where_they_are(): void
    {
        $bufferedOutput = new BufferedOutput();
        $findingDetailsHidingProgressReporter = new FindingDetailsHidingProgressReporter(new PlainProgressReporter($bufferedOutput));
        $finding = ['severity' => 'high', 'type' => 'sql_injection', 'file' => 'src/Repository/UserRepository.php', 'line' => 42, 'accepted' => true];

        $findingDetailsHidingProgressReporter->report(ProgressEvent::AttackerFindingRecorded->value, $finding);
        $findingDetailsHidingProgressReporter->report(ProgressEvent::BaselineFindingSkipped->value, $finding);
        $findingDetailsHidingProgressReporter->report(ProgressEvent::ReviewStarted->value, ['findings' => 1]);
        $findingDetailsHidingProgressReporter->report(ProgressEvent::ReviewFindingReviewed->value, $finding);

        self::assertSame("Reviewing 1 finding(s)…\n", $bufferedOutput->fetch());
    }
}
