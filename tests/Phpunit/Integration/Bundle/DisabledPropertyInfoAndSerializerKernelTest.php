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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Bundle;

use Ergebnis\PHPUnit\SlowTestDetector\Attribute\MaximumDuration;
use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\AI\AiBundle\AiBundle;
use Symfony\AI\Platform\Event\InvocationEvent;
use Symfony\AI\Platform\Model;
use Symfony\AI\Platform\StructuredOutput\PlatformSubscriber;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpKernel\Kernel;
use VinceAmstoutz\SymfonySecurityAuditor\SymfonySecurityAuditorBundle;

/**
 * An application that installs `symfony/property-info` and `symfony/serializer`
 * as dev dependencies only gets both disabled by FrameworkBundle, yet the
 * structured-output subscriber of `symfony/ai-bundle` still builds on a call.
 */
final class DisabledPropertyInfoAndSerializerKernelTest extends TestCase
{
    private string $kernelDir;

    private ?Kernel $bootedKernel = null;

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function frameworkComponents(): iterable
    {
        yield 'property_info and serializer disabled' => [['property_info' => ['enabled' => false], 'serializer' => ['enabled' => false]]];
        yield 'property_info disabled' => [['property_info' => ['enabled' => false]]];
        yield 'serializer disabled' => [['serializer' => ['enabled' => false]]];
    }

    /**
     * @param array<string, mixed> $frameworkComponents
     */
    #[DataProvider('frameworkComponents')]
    #[MaximumDuration(4000)]
    public function test_a_platform_call_reaches_the_structured_output_subscriber(array $frameworkComponents): void
    {
        $eventDispatcher = $this->boot($frameworkComponents)->getContainer()->get('event_dispatcher');
        self::assertInstanceOf(EventDispatcherInterface::class, $eventDispatcher);

        $eventDispatcher->dispatch(new InvocationEvent(new Model('gateway-model'), 'audit this'));

        self::assertContains(PlatformSubscriber::class, array_map(
            static fn (mixed $listener): string => \is_array($listener) && \is_object($listener[0]) ? $listener[0]::class : get_debug_type($listener),
            $eventDispatcher->getListeners(InvocationEvent::class),
        ));
    }

    #[Override]
    protected function setUp(): void
    {
        $this->kernelDir = sys_get_temp_dir().'/disabled_property_info_'.uniqid('', true);
        (new Filesystem())->mkdir($this->kernelDir);
    }

    #[Override]
    protected function tearDown(): void
    {
        $this->bootedKernel?->shutdown();
        $this->bootedKernel = null;
        (new Filesystem())->remove($this->kernelDir);
    }

    /**
     * @param array<string, mixed> $frameworkComponents
     */
    private function boot(array $frameworkComponents): Kernel
    {
        $kernel = new class('test', true, $this->kernelDir, $frameworkComponents) extends Kernel {
            /**
             * @param array<string, mixed> $frameworkComponents
             */
            public function __construct(string $environment, bool $debug, private readonly string $kernelDir, private readonly array $frameworkComponents)
            {
                parent::__construct($environment, $debug);
            }

            /**
             * @return iterable<AiBundle|FrameworkBundle|SymfonySecurityAuditorBundle>
             */
            #[Override]
            public function registerBundles(): iterable
            {
                yield new FrameworkBundle();
                yield new AiBundle();
                yield new SymfonySecurityAuditorBundle();
            }

            #[Override]
            public function registerContainerConfiguration(LoaderInterface $loader): void
            {
                $frameworkComponents = $this->frameworkComponents;
                $loader->load(static function (ContainerBuilder $containerBuilder) use ($frameworkComponents): void {
                    $containerBuilder->loadFromExtension('framework', ['secret' => 'test', 'http_method_override' => false, 'test' => true, ...$frameworkComponents]);
                    $containerBuilder->loadFromExtension('ai', ['platform' => ['generic' => ['default' => ['base_url' => 'https://gateway.example', 'api_key' => 'key']]]]);
                    $containerBuilder->loadFromExtension('symfony_security_auditor', ['model' => 'gateway-model', 'cache' => ['enabled' => false]]);
                });
            }

            #[Override]
            public function getProjectDir(): string
            {
                return $this->kernelDir;
            }

            #[Override]
            public function getCacheDir(): string
            {
                return $this->kernelDir.'/cache';
            }

            #[Override]
            public function getLogDir(): string
            {
                return $this->kernelDir.'/log';
            }
        };
        $kernel->boot();

        $this->bootedKernel = $kernel;

        return $kernel;
    }
}
