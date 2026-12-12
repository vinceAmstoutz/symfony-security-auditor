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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model;

use DateTimeImmutable;

/**
 * The last day each PHP branch receives security fixes, from
 * https://www.php.net/supported-versions.php and https://www.php.net/eol.php.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class PhpSecuritySupport
{
    /** @var array<string, string> oldest branch first */
    private const array SECURITY_SUPPORT_ENDS = [
        '3.0' => '2000-10-20',
        '4.0' => '2001-06-23',
        '4.1' => '2002-03-12',
        '4.2' => '2002-09-06',
        '4.3' => '2005-03-31',
        '4.4' => '2008-08-07',
        '5.0' => '2005-09-05',
        '5.1' => '2006-08-24',
        '5.2' => '2011-01-06',
        '5.3' => '2014-08-14',
        '5.4' => '2015-09-03',
        '5.5' => '2016-07-21',
        '5.6' => '2018-12-31',
        '7.0' => '2019-01-10',
        '7.1' => '2019-12-01',
        '7.2' => '2020-11-30',
        '7.3' => '2021-12-06',
        '7.4' => '2022-11-28',
        '8.0' => '2023-11-26',
        '8.1' => '2025-12-31',
        '8.2' => '2026-12-31',
        '8.3' => '2027-12-31',
        '8.4' => '2028-12-31',
        '8.5' => '2029-12-31',
        '8.6' => '2030-12-31',
    ];

    /**
     * The oldest branch that still receives security fixes on `$day`. Returns
     * null once every listed branch is past its security support, since the
     * list no longer says which branch replaced them.
     */
    public static function oldestSupportedBranchOn(DateTimeImmutable $day): ?PhpVersion
    {
        foreach (self::SECURITY_SUPPORT_ENDS as $branch => $securitySupportEnd) {
            if ($securitySupportEnd >= $day->format('Y-m-d')) {
                return self::versionOf($branch);
            }
        }

        return null;
    }

    /**
     * The newest listed branch whose first release `$phpVersionCeiling` allows.
     */
    public static function newestBranchAllowedBy(PhpVersionCeiling $phpVersionCeiling): ?PhpVersion
    {
        $newest = null;
        foreach (array_keys(self::SECURITY_SUPPORT_ENDS) as $branch) {
            $phpVersion = self::versionOf($branch);
            if ($phpVersionCeiling->admits($phpVersion)) {
                $newest = $phpVersion;
            }
        }

        return $newest;
    }

    /**
     * The last day `$branch` receives security fixes, as `YYYY-MM-DD`.
     */
    public static function securitySupportEndOf(PhpVersion $branch): string
    {
        return self::SECURITY_SUPPORT_ENDS[$branch->branch()] ?? '';
    }

    private static function versionOf(string $branch): PhpVersion
    {
        $phpVersion = PhpVersion::fromString($branch);
        \assert($phpVersion instanceof PhpVersion, 'every listed branch reads as a version');

        return $phpVersion;
    }
}
