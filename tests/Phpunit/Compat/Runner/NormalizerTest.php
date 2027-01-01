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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Compat\Runner;

use Override;
use PHPUnit\Framework\TestCase;

final class NormalizerTest extends TestCase
{
    private Workspace $workspace;

    #[Override]
    protected function setUp(): void
    {
        $this->workspace = Workspace::create();
    }

    #[Override]
    protected function tearDown(): void
    {
        $this->workspace->remove();
    }

    public function test_the_discard_device_reads_the_same_whether_or_not_it_is_in_the_workspace(): void
    {
        $line = \sprintf('Report saved to %s', $this->workspace->nullDevice());

        self::assertSame('Report saved to <NULL-DEVICE>', Normalizer::for($this->workspace)->text($line));
    }

    public function test_the_accepted_values_symfony_adds_to_an_option_help_are_left_out(): void
    {
        $line = '      --fail-on=FAIL-ON  Exit 1 from this risk level up [possible values: safe, low, medium, high, critical]';

        self::assertSame('      --fail-on=FAIL-ON  Exit 1 from this risk level up', Normalizer::for($this->workspace)->text($line));
    }
}
