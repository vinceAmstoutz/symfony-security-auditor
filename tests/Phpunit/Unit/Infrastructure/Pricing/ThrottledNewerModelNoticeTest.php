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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Infrastructure\Pricing;

use DateTimeImmutable;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\NewerModel;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\NewerModelAnnouncementState;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\NewerModelAnnouncementStoreInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\NewerModelFinderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\PricedModel;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\ThrottledNewerModelNotice;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Infrastructure\Pricing\Fixture\InMemoryNewerModelAnnouncementStore;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Infrastructure\Pricing\Fixture\NonPersistingNewerModelAnnouncementStore;

final class ThrottledNewerModelNoticeTest extends TestCase
{
    private const string OPUS_NOTICE = 'claude-opus-5-6 is a newer release of claude-opus-5, at the same input price. Set model to switch to it, or set notify_new_models to false to stop these notices.';

    public function test_it_names_a_newer_release_of_a_configured_model_on_the_first_run(): void
    {
        self::assertSame([self::OPUS_NOTICE], $this->notice(new InMemoryNewerModelAnnouncementStore())->notices());
    }

    public function test_it_never_names_a_newer_release_it_already_announced(): void
    {
        $inMemoryNewerModelAnnouncementStore = new InMemoryNewerModelAnnouncementStore(new NewerModelAnnouncementState(new DateTimeImmutable('2026-11-01 00:00:00'), ['claude-opus-5-6']));

        self::assertSame([], $this->notice($inMemoryNewerModelAnnouncementStore)->notices());
    }

    public function test_it_looks_newer_releases_up_at_most_once_a_week(): void
    {
        $inMemoryNewerModelAnnouncementStore = new InMemoryNewerModelAnnouncementStore(new NewerModelAnnouncementState(new DateTimeImmutable('2026-11-24 00:00:01'), []));

        self::assertSame([], $this->notice($inMemoryNewerModelAnnouncementStore)->notices());
    }

    public function test_it_looks_newer_releases_up_again_once_a_week_has_passed(): void
    {
        $inMemoryNewerModelAnnouncementStore = new InMemoryNewerModelAnnouncementStore(new NewerModelAnnouncementState(new DateTimeImmutable('2026-11-24 00:00:00'), []));

        self::assertSame([self::OPUS_NOTICE], $this->notice($inMemoryNewerModelAnnouncementStore)->notices());
    }

    public function test_it_names_nothing_when_it_cannot_remember_what_it_announced(): void
    {
        self::assertSame([], $this->notice(new NonPersistingNewerModelAnnouncementStore())->notices());
    }

    public function test_it_names_a_newer_release_once_when_two_keys_configure_its_model(): void
    {
        self::assertSame([self::OPUS_NOTICE], $this->notice(new InMemoryNewerModelAnnouncementStore(), modelsByKey: ['model' => 'claude-opus-5', 'reviewer_model' => 'claude-opus-5'])->notices());
    }

    public function test_it_names_the_newer_release_of_each_configured_model(): void
    {
        $newerModelFinder = self::createStub(NewerModelFinderInterface::class);
        $newerModelFinder->method('newerModel')->willReturnMap([
            ['anthropic', 'claude-opus-5', new NewerModel(new PricedModel('claude-opus-5', 15.0, 75.0), new PricedModel('claude-opus-5-6', 15.0, 75.0))],
            ['anthropic', 'claude-haiku-5', new NewerModel(new PricedModel('claude-haiku-5', 1.0, 5.0), new PricedModel('claude-haiku-5-5', 1.0, 5.0))],
        ]);
        $throttledNewerModelNotice = new ThrottledNewerModelNotice($newerModelFinder, new InMemoryNewerModelAnnouncementStore(), new MockClock('2026-12-01 00:00:00'), 'anthropic', ['model' => 'claude-opus-5', 'reviewer_model' => 'claude-haiku-5']);

        self::assertSame(
            [self::OPUS_NOTICE, 'claude-haiku-5-5 is a newer release of claude-haiku-5, at the same input price. Set reviewer_model to switch to it, or set notify_new_models to false to stop these notices.'],
            $throttledNewerModelNotice->notices(),
        );
    }

    public function test_it_names_nothing_when_the_platform_the_audit_runs_on_is_unknown(): void
    {
        $newerModelFinder = self::createStub(NewerModelFinderInterface::class);
        $newerModelFinder->method('newerModel')->willReturn(new NewerModel(new PricedModel('claude-opus-5', 15.0, 75.0), new PricedModel('claude-opus-5-6', 15.0, 75.0)));

        self::assertSame([], (new ThrottledNewerModelNotice($newerModelFinder, new InMemoryNewerModelAnnouncementStore(), new MockClock(), null, ['model' => 'claude-opus-5']))->notices());
    }

    public function test_it_remembers_the_newer_release_it_announced_for_the_next_runs(): void
    {
        $mockClock = new MockClock('2026-12-01 00:00:00');
        $throttledNewerModelNotice = $this->notice(new InMemoryNewerModelAnnouncementStore(), $mockClock);
        $throttledNewerModelNotice->notices();

        $mockClock->modify('+8 days');

        self::assertSame([], $throttledNewerModelNotice->notices());
    }

    /**
     * @param array<string, string> $modelsByKey
     */
    private function notice(NewerModelAnnouncementStoreInterface $newerModelAnnouncementStore, MockClock $mockClock = new MockClock('2026-12-01 00:00:00'), array $modelsByKey = ['model' => 'claude-opus-5']): ThrottledNewerModelNotice
    {
        $newerModelFinder = self::createStub(NewerModelFinderInterface::class);
        $newerModelFinder->method('newerModel')->willReturnMap([
            ['anthropic', 'claude-opus-5', new NewerModel(new PricedModel('claude-opus-5', 15.0, 75.0), new PricedModel('claude-opus-5-6', 15.0, 75.0))],
        ]);

        return new ThrottledNewerModelNotice($newerModelFinder, $newerModelAnnouncementStore, $mockClock, 'anthropic', $modelsByKey);
    }
}
