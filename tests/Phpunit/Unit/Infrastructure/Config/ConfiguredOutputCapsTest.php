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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Infrastructure\Config;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\ConfiguredOutputCaps;

final class ConfiguredOutputCapsTest extends TestCase
{
    /**
     * @param array<string, ?int> $config
     */
    #[DataProvider('configuredCaps')]
    public function test_an_agent_is_capped_only_by_a_cap_the_configuration_sets_for_it(array $config, bool $attackerCapped, bool $reviewerCapped): void
    {
        $configuredOutputCaps = ConfiguredOutputCaps::in($config);

        self::assertSame([$attackerCapped, $reviewerCapped], [$configuredOutputCaps->attacker, $configuredOutputCaps->reviewer]);
    }

    /**
     * @return iterable<string, array{array<string, ?int>, bool, bool}>
     */
    public static function configuredCaps(): iterable
    {
        yield 'no cap' => [['max_output_tokens' => null, 'attacker_max_output_tokens' => null, 'reviewer_max_output_tokens' => null], false, false];
        yield 'a shared cap' => [['max_output_tokens' => 4096], true, true];
        yield 'an attacker cap' => [['attacker_max_output_tokens' => 4096], true, false];
        yield 'a reviewer cap' => [['reviewer_max_output_tokens' => 4096], false, true];
    }
}
