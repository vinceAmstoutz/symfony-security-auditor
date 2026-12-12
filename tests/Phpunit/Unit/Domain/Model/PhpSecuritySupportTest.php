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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Domain\Model;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\PhpSecuritySupport;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\PhpVersion;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\PhpVersionCeiling;

final class PhpSecuritySupportTest extends TestCase
{
    #[DataProvider('days')]
    public function test_the_oldest_supported_branch_is_the_first_whose_security_support_has_not_ended(string $day, ?string $branch): void
    {
        self::assertSame($branch, PhpSecuritySupport::oldestSupportedBranchOn(new DateTimeImmutable($day))?->branch());
    }

    /**
     * @return iterable<string, array{string, ?string}>
     */
    public static function days(): iterable
    {
        yield 'the last day of a branch' => ['2025-12-31', '8.1'];
        yield 'the day after it' => ['2026-01-01', '8.2'];
        yield 'after every listed branch' => ['2031-01-01', null];
    }

    #[DataProvider('constraints')]
    public function test_the_newest_allowed_branch_is_the_newest_listed_one_the_constraint_admits(string $constraint, ?string $branch): void
    {
        $phpVersionCeiling = PhpVersionCeiling::of($constraint);
        self::assertInstanceOf(PhpVersionCeiling::class, $phpVersionCeiling);

        self::assertSame($branch, PhpSecuritySupport::newestBranchAllowedBy($phpVersionCeiling)?->branch());
    }

    /**
     * @return iterable<string, array{string, ?string}>
     */
    public static function constraints(): iterable
    {
        yield 'a caret' => ['^7.2', '7.4'];
        yield 'an exact version' => ['8.0.30', '8.0'];
        yield 'beyond the list' => ['^8.0', '8.6'];
        yield 'below the list' => ['<3.0', null];
    }

    public function test_it_knows_the_last_day_of_security_support_of_a_listed_branch(): void
    {
        self::assertSame('2022-11-28', PhpSecuritySupport::securitySupportEndOf(PhpVersion::of(7, 4)));
    }

    public function test_an_unlisted_branch_has_no_known_last_day(): void
    {
        self::assertSame('', PhpSecuritySupport::securitySupportEndOf(PhpVersion::of(2, 0)));
    }
}
