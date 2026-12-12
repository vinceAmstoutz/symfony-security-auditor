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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing;

use DateTimeImmutable;
use JsonException;
use Override;
use Psr\Log\LoggerInterface;
use Symfony\Component\Filesystem\Exception\IOException;
use Symfony\Component\Filesystem\Filesystem;

/**
 * Keeps the newer-model announcements as JSON in the audit cache directory.
 * Never throws: a failure is logged, `read()` then returns null and `write()`
 * false.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class FilesystemNewerModelAnnouncementStore implements NewerModelAnnouncementStoreInterface
{
    private const string FILENAME = 'newer-models.json';

    private const string CHECKED_AT_KEY = 'checked_at';

    private const string ANNOUNCED_MODELS_KEY = 'announced_models';

    public function __construct(
        private string $directory,
        private Filesystem $filesystem,
        private LoggerInterface $logger,
    ) {}

    #[Override]
    public function read(): ?NewerModelAnnouncementState
    {
        try {
            $decoded = json_decode($this->filesystem->readFile($this->path()), true, flags: \JSON_THROW_ON_ERROR);
        } catch (IOException|JsonException) {
            return null;
        }

        return \is_array($decoded) ? $this->state($decoded) : null;
    }

    #[Override]
    public function write(NewerModelAnnouncementState $newerModelAnnouncementState): bool
    {
        try {
            $this->filesystem->dumpFile($this->path(), json_encode([
                self::CHECKED_AT_KEY => $newerModelAnnouncementState->checkedAt->getTimestamp(),
                self::ANNOUNCED_MODELS_KEY => $newerModelAnnouncementState->announcedModels,
            ], \JSON_THROW_ON_ERROR));
        } catch (IOException|JsonException $exception) {
            $this->logger->warning('Failed to write the newer-model announcements', ['error' => $exception->getMessage()]);

            return false;
        }

        return true;
    }

    /**
     * @param array<array-key, mixed> $decoded
     */
    private function state(array $decoded): ?NewerModelAnnouncementState
    {
        $checkedAt = $decoded[self::CHECKED_AT_KEY] ?? null;
        $announcedModels = $decoded[self::ANNOUNCED_MODELS_KEY] ?? null;
        if (!\is_int($checkedAt) || !\is_array($announcedModels)) {
            return null;
        }

        return new NewerModelAnnouncementState(new DateTimeImmutable(\sprintf('@%d', $checkedAt)), array_values(array_filter($announcedModels, \is_string(...))));
    }

    private function path(): string
    {
        return \sprintf('%s/%s', $this->directory, self::FILENAME);
    }
}
