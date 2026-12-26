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

use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Tooling\Infection\ProviderDefectLift;

final class ProviderDefectLiftTest extends TestCase
{
    private const string PROVIDER_CASE = 'App\Tests\VoterTest::test_it_decides with data set "an anonymous user"';

    private const string PLAIN_TEST = 'App\Tests\VoterTest::test_it_abstains_on_another_subject';

    public function test_a_defect_of_a_data_provider_case_marks_a_plain_test_of_its_class_as_skipped(): void
    {
        $providerDefectLift = new ProviderDefectLift(['App\Tests\VoterTest' => self::PLAIN_TEST]);

        self::assertSame(
            [self::PROVIDER_CASE => 7, self::PLAIN_TEST => 1],
            $providerDefectLift->lift([self::PROVIDER_CASE => 7]),
        );
    }

    public function test_a_defect_of_a_plain_test_marks_nothing(): void
    {
        $providerDefectLift = new ProviderDefectLift(['App\Tests\VoterTest' => self::PLAIN_TEST]);

        self::assertSame(
            ['App\Tests\VoterTest::test_it_grants_the_owner' => 7],
            $providerDefectLift->lift(['App\Tests\VoterTest::test_it_grants_the_owner' => 7]),
        );
    }

    public function test_a_class_that_holds_no_plain_test_is_left_as_it_is(): void
    {
        $providerDefectLift = new ProviderDefectLift([]);

        self::assertSame([self::PROVIDER_CASE => 7], $providerDefectLift->lift([self::PROVIDER_CASE => 7]));
    }

    public function test_a_plain_test_that_holds_a_defect_of_its_own_keeps_it(): void
    {
        $providerDefectLift = new ProviderDefectLift(['App\Tests\VoterTest' => self::PLAIN_TEST]);

        self::assertSame(
            [self::PROVIDER_CASE => 7, self::PLAIN_TEST => 8],
            $providerDefectLift->lift([self::PROVIDER_CASE => 7, self::PLAIN_TEST => 8]),
        );
    }
}
