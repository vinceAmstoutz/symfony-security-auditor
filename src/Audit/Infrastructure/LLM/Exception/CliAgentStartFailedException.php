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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\LLM\Exception;

use RuntimeException;
use Symfony\Component\Process\Exception\ProcessStartFailedException;

use function Symfony\Component\String\b;

/**
 * A coding agent's CLI could not start. The process exception it stands for
 * quotes the command line, which holds the audited code, before the system's
 * own error: only that error is kept and the exception is not chained.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final class CliAgentStartFailedException extends RuntimeException
{
    public static function from(ProcessStartFailedException $processStartFailedException): self
    {
        return new self(\sprintf('The CLI agent could not start: %s', b($processStartFailedException->getMessage())->afterLast("\n\nError: ")->toString()));
    }
}
