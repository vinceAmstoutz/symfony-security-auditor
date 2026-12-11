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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Compat;

use Composer\InstalledVersions;

/**
 * What a failing scenario says about the PHP and package versions it ran on,
 * when their minor version is not the one the recording was made on.
 */
final readonly class EnvironmentDrift
{
    private const string MINOR_VERSION = '/^v?(\d+\.\d+)/';

    /**
     * @param array<string, mixed> $environment the recorded environment.json
     */
    public static function since(array $environment): string
    {
        $packages = \is_array($environment['packages'] ?? null) ? $environment['packages'] : [];
        $recorded = ['php' => $environment['php'] ?? null];
        $installed = ['php' => \PHP_VERSION];
        foreach ($packages as $package => $version) {
            $recorded[(string) $package] = $version;
            $installed[(string) $package] = InstalledVersions::isInstalled((string) $package) ? InstalledVersions::getPrettyVersion((string) $package) : null;
        }

        return self::between($recorded, $installed);
    }

    /**
     * @param array<string, mixed> $recorded  each version the recording was made on, by `php` or package name
     * @param array<string, mixed> $installed each version this run is on, by the same names
     */
    public static function between(array $recorded, array $installed): string
    {
        $drifted = [];
        foreach ($recorded as $name => $version) {
            $from = self::minor($version);
            $to = self::minor($installed[$name] ?? null);
            if ($from !== $to) {
                $drifted[] = \sprintf('%s %s and this run is on %s', $name, $from ?? 'none', $to ?? 'none');
            }
        }

        return [] === $drifted ? '' : \sprintf(' The recording was made on %s: the difference may come from there.', implode(', on ', $drifted));
    }

    private static function minor(mixed $version): ?string
    {
        return \is_string($version) && 1 === preg_match(self::MINOR_VERSION, $version, $match) ? $match[1] : null;
    }
}
