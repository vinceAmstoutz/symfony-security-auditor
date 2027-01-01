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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Pipeline;

/**
 * Append-only ledger of the files each stage examined and what became of them,
 * so the report shows silent gaps.
 *
 * Statuses are plain strings. Conventional values:
 *   - attacker stage: "analyzed", "cached", "errored"
 *   - reviewer stage: "validated", "rejected", "errored"
 *   - secret_scrubbing stage: "errored" (the scrubber withheld the file's content)
 */
interface CoverageRecorderInterface
{
    public function recordCoverage(string $stage, string $filePath, string $status): void;
}
