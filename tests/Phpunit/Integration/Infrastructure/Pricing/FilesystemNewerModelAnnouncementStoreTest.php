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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Infrastructure\Pricing;

use DateTimeImmutable;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Symfony\Component\Filesystem\Filesystem;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\FilesystemNewerModelAnnouncementStore;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\NewerModelAnnouncementState;

final class FilesystemNewerModelAnnouncementStoreTest extends TestCase
{
    private string $directory;

    #[Override]
    protected function setUp(): void
    {
        $this->directory = \sprintf('%s/ssa-newer-models-%s', sys_get_temp_dir(), bin2hex(random_bytes(6)));
    }

    #[Override]
    protected function tearDown(): void
    {
        (new Filesystem())->remove($this->directory);
    }

    public function test_it_reads_back_the_state_it_wrote(): void
    {
        $newerModelAnnouncementState = new NewerModelAnnouncementState(new DateTimeImmutable('@1764547200'), ['claude-opus-5-6']);
        $this->store()->write($newerModelAnnouncementState);

        self::assertEquals($newerModelAnnouncementState, $this->store()->read());
    }

    public function test_it_reads_no_state_before_the_first_write(): void
    {
        self::assertNull($this->store()->read());
    }

    #[DataProvider('unreadablePayloads')]
    public function test_it_reads_no_state_from_a_payload_it_did_not_write(string $payload): void
    {
        (new Filesystem())->dumpFile($this->directory.'/newer-models.json', $payload);

        self::assertNull($this->store()->read());
    }

    /** @return iterable<string, array{string}> */
    public static function unreadablePayloads(): iterable
    {
        yield 'malformed JSON' => ['{'];
        yield 'not an object' => ['1'];
        yield 'a check time that is not a timestamp' => ['{"checked_at": "yesterday", "announced_models": []}'];
        yield 'no announced models' => ['{"checked_at": 1764547200}'];
    }

    public function test_it_reads_only_the_model_names_of_the_announced_models(): void
    {
        (new Filesystem())->dumpFile($this->directory.'/newer-models.json', '{"checked_at": 1764547200, "announced_models": [42, "claude-opus-5-6"]}');

        self::assertSame(['claude-opus-5-6'], $this->store()->read()?->announcedModels);
    }

    public function test_it_reports_a_state_it_could_not_write(): void
    {
        (new Filesystem())->dumpFile($this->directory, 'a file where the directory should be');

        self::assertFalse($this->store()->write(new NewerModelAnnouncementState(new DateTimeImmutable('@1764547200'), [])));
    }

    public function test_it_reports_a_state_it_cannot_encode(): void
    {
        self::assertFalse($this->store()->write(new NewerModelAnnouncementState(new DateTimeImmutable('@1764547200'), ["model-\xB1"])));
    }

    public function test_it_logs_why_it_could_not_write_a_state(): void
    {
        (new Filesystem())->dumpFile($this->directory, 'a file where the directory should be');
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())->method('warning')->with('Failed to write the newer-model announcements', self::arrayHasKey('error'));

        (new FilesystemNewerModelAnnouncementStore($this->directory, new Filesystem(), $logger))->write(new NewerModelAnnouncementState(new DateTimeImmutable('@1764547200'), []));
    }

    public function test_it_reports_a_state_it_wrote(): void
    {
        self::assertTrue($this->store()->write(new NewerModelAnnouncementState(new DateTimeImmutable('@1764547200'), [])));
    }

    private function store(): FilesystemNewerModelAnnouncementStore
    {
        return new FilesystemNewerModelAnnouncementStore($this->directory, new Filesystem(), new NullLogger());
    }
}
