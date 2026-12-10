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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Command;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\StandaloneConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Config\StandalonePlatformConfig;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\NewerModel;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\NewerModelFinderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Pricing\PricedModel;
use VinceAmstoutz\SymfonySecurityAuditor\Command\DoctorCheckResult;
use VinceAmstoutz\SymfonySecurityAuditor\Command\DoctorCheckStatus;
use VinceAmstoutz\SymfonySecurityAuditor\Command\NewerModelCheck;

final class NewerModelCheckTest extends TestCase
{
    #[DataProvider('inputPriceChanges')]
    public function test_it_names_a_newer_release_of_the_configured_model_and_what_its_input_costs(float $newerInputPrice, string $priceChange): void
    {
        $newerModelFinder = self::createStub(NewerModelFinderInterface::class);
        $newerModelFinder->method('newerModel')->willReturnMap([
            ['anthropic', 'claude-opus-5', new NewerModel(new PricedModel('claude-opus-5', 15.0, 75.0), new PricedModel('claude-opus-5-6', $newerInputPrice, 84.0))],
        ]);

        self::assertEquals(
            [new DoctorCheckResult('Model', DoctorCheckStatus::Suggestion, \sprintf('claude-opus-5-6 is a newer release of claude-opus-5%s. Set model: in config.yaml to switch to it.', $priceChange))],
            (new NewerModelCheck($newerModelFinder))->check(new StandaloneConfig(['model' => 'claude-opus-5'], new StandalonePlatformConfig(['anthropic' => []]))),
        );
    }

    public function test_it_names_a_newer_release_without_a_price_comparison_when_the_configured_model_has_no_price(): void
    {
        $newerModelFinder = self::createStub(NewerModelFinderInterface::class);
        $newerModelFinder->method('newerModel')->willReturn(new NewerModel(new PricedModel('claude-opus-5', 0.0, null), new PricedModel('claude-opus-5-6', 16.8, 84.0)));

        self::assertEquals(
            [new DoctorCheckResult('Model', DoctorCheckStatus::Suggestion, 'claude-opus-5-6 is a newer release of claude-opus-5. Set model: in config.yaml to switch to it.')],
            (new NewerModelCheck($newerModelFinder))->check(new StandaloneConfig(['model' => 'claude-opus-5'], new StandalonePlatformConfig(['anthropic' => []]))),
        );
    }

    public function test_it_names_the_key_of_each_configured_model_a_newer_release_replaces_on_the_active_platform(): void
    {
        $newerModelFinder = self::createStub(NewerModelFinderInterface::class);
        $newerModelFinder->method('newerModel')->willReturnMap([
            ['openai', 'gpt-6', new NewerModel(new PricedModel('gpt-6', 2.0, 8.0), new PricedModel('gpt-6.1', 2.0, 8.0))],
        ]);

        self::assertEquals(
            [new DoctorCheckResult('Model', DoctorCheckStatus::Suggestion, 'gpt-6.1 is a newer release of gpt-6, at the same input price. Set reviewer_model: in config.yaml to switch to it.')],
            (new NewerModelCheck($newerModelFinder))->check(new StandaloneConfig(['model' => 'gpt-5', 'reviewer_model' => 'gpt-6'], new StandalonePlatformConfig(['anthropic' => [], 'openai' => []], 'openai'))),
        );
    }

    public function test_it_names_a_newer_release_once_when_two_keys_configure_its_model(): void
    {
        $newerModelFinder = self::createStub(NewerModelFinderInterface::class);
        $newerModelFinder->method('newerModel')->willReturn(new NewerModel(new PricedModel('claude-opus-5', 15.0, 75.0), new PricedModel('claude-opus-5-6', 15.0, 75.0)));

        self::assertEquals(
            [new DoctorCheckResult('Model', DoctorCheckStatus::Suggestion, 'claude-opus-5-6 is a newer release of claude-opus-5, at the same input price. Set model: in config.yaml to switch to it.')],
            (new NewerModelCheck($newerModelFinder))->check(new StandaloneConfig(['model' => 'claude-opus-5', 'attacker_model' => 'claude-opus-5'], new StandalonePlatformConfig(['anthropic' => []]))),
        );
    }

    /** @return iterable<string, array{float, string}> */
    public static function inputPriceChanges(): iterable
    {
        yield 'dearer' => [16.8, ', at 12% more per input token'];
        yield 'a third dearer, rounded down' => [20.0, ', at 33% more per input token'];
        yield 'two thirds dearer, rounded up' => [25.0, ', at 67% more per input token'];
        yield 'cheaper' => [12.0, ', at 20% less per input token'];
        yield 'same price' => [15.0, ', at the same input price'];
    }
}
