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
use Symfony\Component\Process\Exception\ProcessTimedOutException;

/**
 * A coding agent's CLI did not answer in time. The process exception it
 * stands for quotes the command line, which holds the audited code, so it is
 * not chained.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final class CliAgentTimedOutException extends RuntimeException
{
    public static function from(ProcessTimedOutException $processTimedOutException): self
    {
        return new self(\sprintf('The CLI agent timed out after %s seconds.', $processTimedOutException->getExceededTimeout()));
    }
}
