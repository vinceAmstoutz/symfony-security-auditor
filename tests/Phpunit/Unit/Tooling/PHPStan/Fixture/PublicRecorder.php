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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Tooling\PHPStan\Fixture;

final readonly class PublicRecorder
{
    public function __construct(
        private InternalCollector $internalCollector,
    ) {}

    public function collector(): InternalCollector
    {
        return $this->internalCollector;
    }
}
