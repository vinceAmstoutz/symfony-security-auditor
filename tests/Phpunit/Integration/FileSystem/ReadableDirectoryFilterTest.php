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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\FileSystem;

use Override;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Symfony\Component\Finder\Finder;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\FileSystem\ReadableDirectoryFilter;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\FileSystem\Fixture\LockedDirectoryTree;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Application\Agent\Fixture\WarningCollectingLogger;

final class ReadableDirectoryFilterTest extends TestCase
{
    #[Override]
    protected function setUp(): void
    {
        stream_wrapper_register(LockedDirectoryTree::SCHEME, LockedDirectoryTree::class);
    }

    #[Override]
    protected function tearDown(): void
    {
        stream_wrapper_unregister(LockedDirectoryTree::SCHEME);
    }

    public function test_a_finder_it_prunes_walks_on_past_a_directory_that_cannot_be_opened(): void
    {
        $finder = (new ReadableDirectoryFilter(new NullLogger()))->prune((new Finder())->files()->in(LockedDirectoryTree::ROOT));

        self::assertSame([LockedDirectoryTree::KEPT_FILE], array_keys(iterator_to_array($finder)));
    }

    public function test_a_directory_that_cannot_be_opened_is_logged_with_its_path_and_the_reason(): void
    {
        $warningCollectingLogger = new WarningCollectingLogger();

        iterator_to_array((new ReadableDirectoryFilter($warningCollectingLogger))->prune((new Finder())->files()->in(LockedDirectoryTree::ROOT)));

        self::assertCount(1, $warningCollectingLogger->warnings);
        [$message, $context] = $warningCollectingLogger->warnings[0];
        self::assertSame('Skipped unreadable directory', $message);
        self::assertSame(['path', 'error'], array_keys($context));
        self::assertSame(LockedDirectoryTree::LOCKED, $context['path']);
        self::assertIsString($context['error']);
        self::assertStringContainsString('Failed to open directory', $context['error']);
    }
}
