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

use Override;
use Psr\Clock\ClockInterface;

/**
 * Names a newer release of each configured model's family, each release once,
 * looking them up at most once per `throttleSeconds`. Names nothing when the
 * store cannot keep what it announced, so a notice never repeats on every run.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class ThrottledNewerModelNotice implements NewerModelNoticeInterface
{
    public const int DEFAULT_THROTTLE_SECONDS = 604_800;

    private const string NOTICE = '%s. Set %s to switch to it, or set notify_new_models to false to stop these notices.';

    /**
     * @param array<string, string> $modelsByKey each configured model by the key that names it
     */
    public function __construct(
        private NewerModelFinderInterface $newerModelFinder,
        private NewerModelAnnouncementStoreInterface $newerModelAnnouncementStore,
        private ClockInterface $clock,
        private ?string $platform,
        private array $modelsByKey,
        private int $throttleSeconds = self::DEFAULT_THROTTLE_SECONDS,
    ) {}

    #[Override]
    public function notices(): array
    {
        $newerModelAnnouncementState = $this->newerModelAnnouncementStore->read();
        if (null === $this->platform || $this->isRecent($newerModelAnnouncementState)) {
            return [];
        }

        $announcedModels = $newerModelAnnouncementState->announcedModels ?? [];
        $notices = [];
        foreach ($this->newerModels($this->platform) as $key => $newerModel) {
            if (!\in_array($newerModel->newer->id, $announcedModels, true)) {
                $notices[] = \sprintf(self::NOTICE, $newerModel->describe(), $key);
                $announcedModels[] = $newerModel->newer->id;
            }
        }

        return $this->newerModelAnnouncementStore->write(new NewerModelAnnouncementState($this->clock->now(), $announcedModels)) ? $notices : [];
    }

    /**
     * @return array<string, NewerModel>
     */
    private function newerModels(string $platform): array
    {
        $newerModels = [];
        foreach ($this->modelsByKey as $key => $model) {
            $newerModel = $this->newerModelFinder->newerModel($platform, $model);
            if ($newerModel instanceof NewerModel) {
                $newerModels[$key] = $newerModel;
            }
        }

        return $newerModels;
    }

    private function isRecent(?NewerModelAnnouncementState $newerModelAnnouncementState): bool
    {
        return $newerModelAnnouncementState instanceof NewerModelAnnouncementState && $this->clock->now()->getTimestamp() - $newerModelAnnouncementState->checkedAt->getTimestamp() < $this->throttleSeconds;
    }
}
