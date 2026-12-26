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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Tooling\Infection;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Tooling\Infection\PlainTests;

final class PlainTestsTest extends TestCase
{
    public function test_it_names_the_first_plain_test_of_each_class(): void
    {
        $report = <<<'XML'
            <testsuites>
              <testsuite name="App\Tests\VoterTest">
                <testcase name="test_it_abstains_on_another_subject" class="App\Tests\VoterTest"/>
                <testcase name="test_it_grants_the_owner" class="App\Tests\VoterTest"/>
              </testsuite>
              <testsuite name="App\Tests\MailerTest">
                <testcase name="test_it_sends" class="App\Tests\MailerTest"/>
              </testsuite>
            </testsuites>
            XML;

        self::assertSame(
            [
                'App\Tests\VoterTest' => 'App\Tests\VoterTest::test_it_abstains_on_another_subject',
                'App\Tests\MailerTest' => 'App\Tests\MailerTest::test_it_sends',
            ],
            PlainTests::in($report),
        );
    }

    public function test_it_never_names_a_data_provider_case(): void
    {
        $report = <<<'XML'
            <testsuites>
              <testsuite name="App\Tests\VoterTest">
                <testsuite name="App\Tests\VoterTest::test_it_decides">
                  <testcase name="test_it_decides with data set &quot;an anonymous user&quot;" class="App\Tests\VoterTest"/>
                </testsuite>
                <testcase name="test_it_abstains_on_another_subject" class="App\Tests\VoterTest"/>
              </testsuite>
              <testsuite name="App\Tests\RoleTest">
                <testsuite name="App\Tests\RoleTest::test_it_ranks">
                  <testcase name="test_it_ranks with data set #0" class="App\Tests\RoleTest"/>
                </testsuite>
              </testsuite>
            </testsuites>
            XML;

        self::assertSame(
            ['App\Tests\VoterTest' => 'App\Tests\VoterTest::test_it_abstains_on_another_subject'],
            PlainTests::in($report),
        );
    }

    #[DataProvider('unusableReports')]
    public function test_it_names_nothing_from_a_report_it_cannot_read(string $report): void
    {
        self::assertSame([], PlainTests::in($report));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function unusableReports(): iterable
    {
        yield 'not xml' => ['this is not a report'];
        yield 'truncated xml' => ['<testsuites><testsuite name="App\Tests\VoterTest">'];
        yield 'empty' => [''];
    }
}
