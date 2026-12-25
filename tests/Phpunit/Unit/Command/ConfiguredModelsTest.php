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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Command;

use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\StandaloneConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\StandalonePlatformConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ConfiguredModels;

final class ConfiguredModelsTest extends TestCase
{
    public function test_a_model_two_keys_configure_is_listed_once(): void
    {
        $configuredModels = ConfiguredModels::of(new StandaloneConfig(
            ['model' => 'claude-opus-5', 'attacker_model' => 'claude-haiku-5', 'reviewer_model' => 'claude-opus-5'],
            new StandalonePlatformConfig(['anthropic' => []]),
        ));

        self::assertSame(['claude-opus-5', 'claude-haiku-5'], $configuredModels->models());
    }
}
