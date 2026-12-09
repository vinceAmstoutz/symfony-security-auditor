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
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\NewerModelNoticeConfig;

final class NewerModelNoticeConfigTest extends TestCase
{
    /**
     * @param array<string, mixed>   $config
     * @param ?array<string, string> $modelsByKey
     */
    #[DataProvider('configurations')]
    public function test_it_reads_the_models_audit_run_names_newer_releases_of(array $config, ?array $modelsByKey): void
    {
        self::assertSame($modelsByKey, NewerModelNoticeConfig::modelsByKey($config));
    }

    /** @return iterable<string, array{array<string, mixed>, ?array<string, string>}> */
    public static function configurations(): iterable
    {
        yield 'each model key' => [['model' => 'a', 'attacker_model' => 'b', 'reviewer_model' => 'c', 'notify_new_models' => true], ['model' => 'a', 'attacker_model' => 'b', 'reviewer_model' => 'c']];
        yield 'on when the key is absent' => [['model' => 'a'], ['model' => 'a']];
        yield 'an override left to fall back to model' => [['model' => 'a', 'attacker_model' => null], ['model' => 'a']];
        yield 'off' => [['model' => 'a', 'notify_new_models' => false], null];
    }
}
