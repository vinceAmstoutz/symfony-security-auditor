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

use PHPUnit\Framework\TestCase;

final class EnvironmentDriftTest extends TestCase
{
    public function test_it_lists_every_version_that_moved_since_the_recording(): void
    {
        $recorded = ['php' => '8.3.6', 'packages' => ['mcp/sdk' => 'v0.9.0', 'symfony/string' => 'v7.4.22', 'symfony/yaml' => 'v7.4.21']];
        $installed = ['mcp/sdk' => 'v0.10.0', 'symfony/string' => 'v7.4.26', 'symfony/yaml' => 'v7.4.21'];

        self::assertSame(
            ' Versions that moved since the recording, where the difference may come from: mcp/sdk v0.9.0 to v0.10.0, symfony/string v7.4.22 to v7.4.26.',
            EnvironmentDrift::between($recorded, '8.3.30', $installed),
        );
    }

    public function test_it_names_another_php_minor_version_and_ignores_its_patch_releases(): void
    {
        self::assertSame(
            ' Versions that moved since the recording, where the difference may come from: PHP 8.3 to 8.4.',
            EnvironmentDrift::between(['php' => '8.3.6', 'packages' => []], '8.4.1', []),
        );
        self::assertSame('', EnvironmentDrift::between(['php' => '8.3.6', 'packages' => []], '8.3.30', []));
    }

    public function test_it_names_a_recorded_package_that_is_no_longer_installed(): void
    {
        self::assertSame(
            ' Versions that moved since the recording, where the difference may come from: mcp/sdk v0.9.0 to none.',
            EnvironmentDrift::between(['php' => '8.3.6', 'packages' => ['mcp/sdk' => 'v0.9.0']], '8.3.6', []),
        );
    }

    public function test_it_reads_the_version_of_every_installed_package_but_the_root_one(): void
    {
        $installed = EnvironmentDrift::installed();

        self::assertArrayHasKey('symfony/string', $installed);
        self::assertArrayNotHasKey('vinceamstoutz/symfony-security-auditor', $installed);
    }
}
