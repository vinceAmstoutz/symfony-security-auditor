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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model;

/**
 * The PHP version constraint a project declares and where it was read.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class PhpVersionRequirement
{
    /**
     * @param string $filePath the file it was read from, relative to the project
     * @param string $setting  the setting holding it in that file, such as `require.php`
     * @param int    $line     the line of that setting, from 1
     */
    public function __construct(
        public string $constraint,
        public string $filePath,
        public string $setting,
        public int $line,
    ) {}
}
