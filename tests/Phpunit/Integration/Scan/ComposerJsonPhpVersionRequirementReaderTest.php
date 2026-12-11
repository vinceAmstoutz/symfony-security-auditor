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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tests\Integration\Scan;

use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Filesystem\Filesystem;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\PhpVersionRequirement;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Scan\ComposerJsonPhpVersionRequirementReader;

final class ComposerJsonPhpVersionRequirementReaderTest extends TestCase
{
    private string $projectDir;

    public function test_it_reads_the_required_php_version_and_its_line(): void
    {
        file_put_contents($this->projectDir.'/composer.json', "{\n    \"name\": \"acme/app\",\n    \"require\": {\n        \"php\": \"^7.4\"\n    }\n}\n");

        self::assertEquals(new PhpVersionRequirement('^7.4', 'composer.json', 'require.php', 4), $this->reader()->read($this->projectDir.'/'));
    }

    public function test_the_platform_version_wins_over_the_required_one(): void
    {
        file_put_contents($this->projectDir.'/composer.json', "{\n    \"require\": {\"php\": \">=8.1\"},\n    \"config\": {\n        \"platform\": {\"php\": \"8.1.27\"}\n    }\n}\n");

        self::assertEquals(new PhpVersionRequirement('8.1.27', 'composer.json', 'config.platform.php', 4), $this->reader()->read($this->projectDir));
    }

    public function test_a_version_written_with_escapes_is_placed_on_the_first_line(): void
    {
        file_put_contents($this->projectDir.'/composer.json', "{\n    \"require\": {\"php\": \"\\u005e7.4\"}\n}\n");

        self::assertEquals(new PhpVersionRequirement('^7.4', 'composer.json', 'require.php', 1), $this->reader()->read($this->projectDir));
    }

    #[DataProvider('withoutRequirement')]
    public function test_it_reads_nothing_without_a_php_version_as_text(string $content): void
    {
        file_put_contents($this->projectDir.'/composer.json', $content);

        self::assertNull($this->reader()->read($this->projectDir));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function withoutRequirement(): iterable
    {
        yield 'no php requirement' => ['{"require": {"symfony/console": "^8.0"}}'];
        yield 'not JSON' => ['{'];
        yield 'not an object' => ['"^7.4"'];
        yield 'a platform that is not an object' => ['{"config": {"platform": "8.1"}}'];
        yield 'a version that is not text' => ['{"require": {"php": 7.4}}'];
    }

    public function test_it_reads_nothing_without_a_composer_json(): void
    {
        self::assertNull($this->reader()->read($this->projectDir));
    }

    public function test_it_reads_nothing_from_a_composer_json_it_cannot_read(): void
    {
        mkdir($this->projectDir.'/composer.json');

        self::assertNull($this->reader()->read($this->projectDir));
    }

    public function test_it_reads_nothing_from_a_composer_json_over_one_mebibyte(): void
    {
        file_put_contents($this->projectDir.'/composer.json', \sprintf('{"require": {"php": "^7.4"}, "description": "%s"}', str_repeat('a', 1_048_576)));

        self::assertNull($this->reader()->read($this->projectDir));
    }

    public function test_it_reads_a_composer_json_of_exactly_one_mebibyte(): void
    {
        $content = '{"require": {"php": "^7.4"}, "description": ""}';
        file_put_contents($this->projectDir.'/composer.json', str_replace('""', \sprintf('"%s"', str_repeat('a', 1_048_576 - \strlen($content))), $content));

        self::assertSame('^7.4', $this->reader()->read($this->projectDir)?->constraint);
    }

    public function test_it_refuses_a_symlink_that_leaves_the_project(): void
    {
        $outside = $this->projectDir.'_outside.json';
        file_put_contents($outside, '{"require": {"php": "^7.4"}}');
        symlink($outside, $this->projectDir.'/composer.json');

        try {
            self::assertNull($this->reader()->read($this->projectDir));
        } finally {
            unlink($outside);
        }
    }

    #[Override]
    protected function setUp(): void
    {
        $this->projectDir = sys_get_temp_dir().'/php_version_requirement_reader_'.uniqid('', true);
        mkdir($this->projectDir, 0o777, true);
    }

    #[Override]
    protected function tearDown(): void
    {
        (new Filesystem())->remove($this->projectDir);
    }

    private function reader(): ComposerJsonPhpVersionRequirementReader
    {
        return new ComposerJsonPhpVersionRequirementReader(new Filesystem());
    }
}
