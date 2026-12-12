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

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\PhpVersion;

final class PhpVersionTest extends TestCase
{
    #[DataProvider('versions')]
    public function test_it_reads_a_version_of_one_to_three_parts_the_missing_ones_being_zero(string $version, PhpVersion $expected): void
    {
        self::assertSame(0, PhpVersion::fromString($version)?->compare($expected));
    }

    /**
     * @return iterable<string, array{string, PhpVersion}>
     */
    public static function versions(): iterable
    {
        yield 'major only' => ['8', PhpVersion::of(8)];
        yield 'major and minor' => ['8.1', PhpVersion::of(8, 1)];
        yield 'full version' => ['8.1.2', PhpVersion::of(8, 1, 2)];
        yield 'two-digit parts' => ['10.12.30', PhpVersion::of(10, 12, 30)];
    }

    #[DataProvider('orderedVersions')]
    public function test_it_orders_versions_part_by_part(PhpVersion $phpVersion, int $comparedWithEightOneTwo): void
    {
        self::assertSame($comparedWithEightOneTwo, $phpVersion->compare(PhpVersion::of(8, 1, 2)));
    }

    /**
     * @return iterable<string, array{PhpVersion, int}>
     */
    public static function orderedVersions(): iterable
    {
        yield 'lower patch' => [PhpVersion::of(8, 1, 1), -1];
        yield 'higher patch' => [PhpVersion::of(8, 1, 3), 1];
        yield 'higher minor' => [PhpVersion::of(8, 2), 1];
        yield 'lower major' => [PhpVersion::of(7, 9, 9), -1];
    }

    #[DataProvider('unreadableVersions')]
    public function test_it_refuses_anything_else(string $version): void
    {
        self::assertNull(PhpVersion::fromString($version));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function unreadableVersions(): iterable
    {
        yield 'empty' => [''];
        yield 'four parts' => ['8.1.2.3'];
        yield 'leading text' => ['php8.1'];
        yield 'trailing text' => ['8.1-dev'];
        yield 'trailing newline' => ["8.1\n"];
    }

    public function test_its_branch_is_its_major_and_minor(): void
    {
        self::assertSame('8.1', PhpVersion::of(8, 1, 27)->branch());
    }

    public function test_the_next_minor_starts_at_its_first_release(): void
    {
        self::assertSame(0, PhpVersion::of(8, 1, 27)->nextMinor()->compare(PhpVersion::of(8, 2)));
    }

    public function test_the_next_major_starts_at_its_first_release(): void
    {
        self::assertSame(0, PhpVersion::of(7, 4, 33)->nextMajor()->compare(PhpVersion::of(8)));
    }
}
