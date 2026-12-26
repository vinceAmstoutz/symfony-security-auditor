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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Infrastructure\LLM;

use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\PlatformOptionsFactory;

final class PlatformOptionsFactoryTest extends TestCase
{
    public function test_a_model_outside_the_claude_family_is_sent_no_output_cap_unless_every_model_is_capped(): void
    {
        $platformOptionsFactory = new PlatformOptionsFactory('gpt-5', null, false, 4096, 'openai');

        self::assertSame([], $platformOptionsFactory->baseOptions());
    }
}
