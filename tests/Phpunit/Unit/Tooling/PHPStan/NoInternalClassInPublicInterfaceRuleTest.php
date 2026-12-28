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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Unit\Tooling\PHPStan;

use Ergebnis\PHPUnit\SlowTestDetector\Attribute\MaximumDuration;
use Override;
use PHPStan\Rules\Rule;
use PHPStan\Testing\RuleTestCase;
use VinceAmstoutz\SymfonySecurityAuditor\Tooling\PHPStan\NoInternalClassInPublicInterfaceRule;

/**
 * @extends RuleTestCase<NoInternalClassInPublicInterfaceRule>
 */
final class NoInternalClassInPublicInterfaceRuleTest extends RuleTestCase
{
    private const string TIP = 'Tag the method @internal, or untag InternalCollector and tag its internal methods instead.';

    #[MaximumDuration(4000)]
    public function test_a_public_interface_method_taking_an_internal_class_is_reported(): void
    {
        $this->analyse([__DIR__.'/Fixture/PublicFactoryInterface.php'], [
            ['Public interface method PublicFactoryInterface::create() exposes InternalCollector, which is @internal.', 18, self::TIP],
        ]);
    }

    public function test_a_method_tagged_internal_may_take_an_internal_class(): void
    {
        $this->analyse([__DIR__.'/Fixture/PublicFactoryWithInternalMethodInterface.php'], []);
    }

    public function test_an_internal_interface_may_expose_an_internal_class(): void
    {
        $this->analyse([__DIR__.'/Fixture/InternalFactoryInterface.php'], []);
    }

    public function test_a_public_interface_method_returning_an_internal_class_is_reported(): void
    {
        $this->analyse([__DIR__.'/Fixture/PublicProviderInterface.php'], [
            ['Public interface method PublicProviderInterface::collector() exposes InternalCollector, which is @internal.', 18, self::TIP],
        ]);
    }

    public function test_code_outside_the_source_directory_is_not_public_api(): void
    {
        $this->analyse([__DIR__.'/OutsideFixture/PublicFactoryInterface.php'], []);
    }

    public function test_an_internal_class_named_only_in_a_docblock_is_accepted(): void
    {
        $this->analyse([__DIR__.'/Fixture/PublicListProviderInterface.php'], []);
    }

    public function test_a_public_class_may_take_an_internal_class(): void
    {
        $this->analyse([__DIR__.'/Fixture/PublicRecorder.php'], []);
    }

    #[Override]
    protected function getRule(): Rule
    {
        return new NoInternalClassInPublicInterfaceRule(self::createReflectionProvider(), __DIR__.'/Fixture/');
    }
}
