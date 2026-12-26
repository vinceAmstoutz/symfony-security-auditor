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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\FileSystem\Fixture;

/**
 * A stream wrapper over a fixed tree whose `Locked` directory lists as a
 * directory and cannot be opened, whoever runs the tests.
 */
final class LockedDirectoryTree
{
    public const string SCHEME = 'ssa-locked-tree';

    public const string ROOT = 'ssa-locked-tree://project';

    public const string LOCKED = 'ssa-locked-tree://project/Locked';

    public const string KEPT_FILE = 'ssa-locked-tree://project/Open/Kept.php';

    private const array OPENABLE = [
        self::ROOT => ['Locked', 'Open'],
        'ssa-locked-tree://project/Open' => ['Kept.php'],
    ];

    private const int DIRECTORY_MODE = 0o040755;

    private const int FILE_MODE = 0o100644;

    /** @var resource|null */
    public $context;

    /** @var list<string> */
    private array $entries = [];

    public function dir_opendir(string $path): bool
    {
        $directory = rtrim($path, '/');
        if (!\array_key_exists($directory, self::OPENABLE)) {
            return false;
        }

        $this->entries = self::OPENABLE[$directory];

        return true;
    }

    public function dir_readdir(): string|false
    {
        return array_shift($this->entries) ?? false;
    }

    public function dir_rewinddir(): bool
    {
        return true;
    }

    public function dir_closedir(): bool
    {
        return true;
    }

    /**
     * @return array<string, int>
     */
    public function url_stat(string $path): array
    {
        return [
            'dev' => 0,
            'ino' => 0,
            'mode' => str_ends_with($path, '.php') ? self::FILE_MODE : self::DIRECTORY_MODE,
            'nlink' => 1,
            'uid' => 0,
            'gid' => 0,
            'rdev' => 0,
            'size' => 0,
            'atime' => 0,
            'mtime' => 0,
            'ctime' => 0,
            'blksize' => 0,
            'blocks' => 0,
        ];
    }
}
