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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\FileSystem;

use FilesystemIterator;
use Psr\Log\LoggerInterface;
use Symfony\Component\Finder\Finder;
use Symfony\Component\Finder\SplFileInfo;
use UnexpectedValueException;

/**
 * Keeps a walk out of a directory that cannot be opened and logs the
 * directory, so the walk goes on without it.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class ReadableDirectoryFilter
{
    public function __construct(private LoggerInterface $logger) {}

    public function prune(Finder $finder): Finder
    {
        return $finder->filter($this->accepts(...), true);
    }

    private function accepts(SplFileInfo $splFile): bool
    {
        if (!$splFile->isDir()) {
            return true;
        }

        try {
            new FilesystemIterator($splFile->getPathname());
        } catch (UnexpectedValueException $unexpectedValueException) {
            $this->logger->warning('Skipped unreadable directory', [
                'path' => $splFile->getPathname(),
                'error' => $unexpectedValueException->getMessage(),
            ]);

            return false;
        }

        return true;
    }
}
