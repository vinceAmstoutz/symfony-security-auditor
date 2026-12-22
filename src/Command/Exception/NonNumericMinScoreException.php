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

namespace VinceAmstoutz\SymfonySecurityAuditor\Command\Exception;

use Symfony\Component\Console\Exception\InvalidOptionException;

/** @internal not part of the BC promise, see docs/versioning.md */
final class NonNumericMinScoreException extends InvalidOptionException
{
    public static function forValue(string $value): self
    {
        return new self(\sprintf('The value "%s" is not valid for the "min-score" option. Expected a value of type "int".', $value));
    }
}
