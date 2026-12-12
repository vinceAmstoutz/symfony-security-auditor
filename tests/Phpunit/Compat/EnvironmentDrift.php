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
 * The version of every installed package, for a recording to keep. Against a
 * recording, what a failing scenario says about the versions that moved since.
 */
final readonly class EnvironmentDrift
{
    private const string MINOR_VERSION = '/^v?(\d+\.\d+)/';

    /**
     * @return array<string, string> the version of every installed package but the root one, by name
     */
    public static function installed(): array
    {
        $installed = [];
        foreach (InstalledVersions::getInstalledPackages() as $package) {
            $version = InstalledVersions::getPrettyVersion($package);
            if (null !== $version && InstalledVersions::getRootPackage()['name'] !== $package) {
                $installed[$package] = $version;
            }
        }

        ksort($installed);

        return $installed;
    }

    /**
     * @param array<string, mixed> $environment the recorded environment.json
     */
    public static function since(array $environment): string
    {
        return self::between($environment, \PHP_VERSION, self::installed());
    }

    /**
     * @param array<string, mixed>  $environment the recorded environment.json
     * @param array<string, string> $installed   the version of each package this run is on, by name
     */
    public static function between(array $environment, string $php, array $installed): string
    {
        $moved = [...self::movedPhp($environment['php'] ?? null, $php), ...self::movedPackages($environment['packages'] ?? null, $installed)];

        return [] === $moved ? '' : \sprintf(' Versions that moved since the recording, where the difference may come from: %s.', implode(', ', $moved));
    }

    /**
     * @return list<string>
     */
    private static function movedPhp(mixed $recorded, string $php): array
    {
        $from = self::minor($recorded);
        $to = self::minor($php);

        return $from === $to ? [] : [\sprintf('PHP %s to %s', $from ?? 'none', $to ?? 'none')];
    }

    /**
     * @param array<string, string> $installed
     *
     * @return list<string>
     */
    private static function movedPackages(mixed $recorded, array $installed): array
    {
        $moved = array_filter(
            array_filter(\is_array($recorded) ? $recorded : [], is_string(...)),
            static fn (string $version, int|string $package): bool => $version !== ($installed[$package] ?? null),
            \ARRAY_FILTER_USE_BOTH,
        );

        return array_map(
            static fn (string $version, int|string $package): string => \sprintf('%s %s to %s', $package, $version, $installed[$package] ?? 'none'),
            $moved,
            array_keys($moved),
        );
    }

    private static function minor(mixed $version): ?string
    {
        return \is_string($version) && 1 === preg_match(self::MINOR_VERSION, $version, $match) ? $match[1] : null;
    }
}
