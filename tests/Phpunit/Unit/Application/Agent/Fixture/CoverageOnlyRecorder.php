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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Application\Agent\Fixture;

use Override;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline\CoverageRecorderInterface;

/**
 * Test fake: a host's recorder that implements the covered port and none of
 * its internal companions.
 */
final class CoverageOnlyRecorder implements CoverageRecorderInterface
{
    /** @var list<array{stage: string, filePath: string, status: string}> */
    public array $coverage = [];

    #[Override]
    public function recordCoverage(string $stage, string $filePath, string $status): void
    {
        $this->coverage[] = ['stage' => $stage, 'filePath' => $filePath, 'status' => $status];
    }
}
