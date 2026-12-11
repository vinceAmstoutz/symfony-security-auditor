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
    public function test_it_names_what_runs_on_another_minor_version_than_the_recording(): void
    {
        $recorded = ['php' => '8.3.6', 'mcp/sdk' => 'v0.9.0', 'symfony/yaml' => 'v7.4.21'];
        $installed = ['php' => '8.3.30', 'mcp/sdk' => 'v0.10.0', 'symfony/yaml' => 'v7.4.26'];

        self::assertSame(
            ' The recording was made on mcp/sdk 0.9 and this run is on 0.10: the difference may come from there.',
            EnvironmentDrift::between($recorded, $installed),
        );
    }

    public function test_it_says_nothing_when_only_patch_versions_moved(): void
    {
        self::assertSame('', EnvironmentDrift::between(['php' => '8.3.6', 'symfony/yaml' => 'v7.4.21'], ['php' => '8.3.30', 'symfony/yaml' => 'v7.4.26']));
    }
}
