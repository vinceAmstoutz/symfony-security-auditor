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

use Override;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Filesystem\Filesystem;
use VinceAmstoutz\SymfonySecurityAuditor\Command\Exception\ScanPathOutsideProjectException;
use VinceAmstoutz\SymfonySecurityAuditor\Command\ScanPathResolver;
use VinceAmstoutz\SymfonySecurityAuditor\Tests\Fixture\ExpectsExceptionMessageTrait;

final class ScanPathResolverTest extends TestCase
{
    use ExpectsExceptionMessageTrait;

    private string $root;

    /**
     * @param list<string> $scanPaths
     * @param list<string> $expected
     *
     * @throws ScanPathOutsideProjectException
     */
    #[DataProvider('resolvableCases')]
    public function test_a_scan_path_is_made_relative_to_the_project_root(array $scanPaths, string $projectPath, array $expected): void
    {
        self::assertSame($expected, ScanPathResolver::resolve($scanPaths, $projectPath));
    }

    /**
     * @return iterable<string, array{list<string>, string, list<string>}>
     */
    public static function resolvableCases(): iterable
    {
        yield 'a relative path is kept as given' => [['src/Command'], 'C:/Users/vince/demo', ['src/Command']];
        yield 'no path at all' => [[], '/home/vince/demo', []];
        yield 'a relative path holding a drive-like segment' => [['src/C:/odd'], '/home/vince/demo', ['src/C:/odd']];
        yield 'an absolute POSIX path inside the project' => [['/home/vince/demo/src/Command'], '/home/vince/demo', ['src/Command']];
        yield 'an absolute Windows path with backslashes' => [['C:\Users\vince\demo\src\Command'], 'C:/Users/vince/demo', ['src/Command']];
        yield 'an absolute Windows path with forward slashes' => [['C:/Users/vince/demo/src/Command'], 'C:/Users/vince/demo', ['src/Command']];
        yield 'a Windows drive letter in lower case' => [['c:\Users\vince\demo\src'], 'C:/Users/vince/demo', ['src']];
        yield 'a trailing separator' => [['/home/vince/demo/src/'], '/home/vince/demo', ['src']];
        yield 'a dot segment resolved inside the project' => [['/home/vince/demo/src/../config'], '/home/vince/demo', ['config']];
        yield 'the project root itself means the whole project' => [['/home/vince/demo'], '/home/vince/demo', []];
        yield 'several paths, mixed' => [['src/Entity', '/home/vince/demo/templates'], '/home/vince/demo', ['src/Entity', 'templates']];
        yield 'a decomposed accent in the project path against a precomposed one in the scan path' => [["/home/jos\u{E9}/proj/src"], "/home/jose\u{301}/proj", ['src']];
    }

    /**
     * @param list<string> $scanPaths
     * @param list<string> $expected
     *
     * @throws ScanPathOutsideProjectException
     */
    #[DataProvider('pathsUnderAProjectThatIsNotUtf8')]
    public function test_a_project_path_that_is_not_valid_utf8_does_not_keep_the_scan_paths_from_resolving(array $scanPaths, string $projectPath, array $expected): void
    {
        self::assertSame($expected, ScanPathResolver::resolve($scanPaths, $projectPath));
    }

    /**
     * @return iterable<string, array{list<string>, string, list<string>}>
     */
    public static function pathsUnderAProjectThatIsNotUtf8(): iterable
    {
        yield 'no path at all' => [[], "/home/jos\xE9/proj", []];
        yield 'a relative path' => [['src'], "/home/jos\xE9/proj", ['src']];
        yield 'an absolute path inside the project' => [["/home/jos\xE9/proj/src"], "/home/jos\xE9/proj", ['src']];
        yield 'an absolute path whose own name is not valid UTF-8' => [["/home/jos\xE9/proj/src/caf\xE9"], "/home/jos\xE9/proj", ["src/caf\xE9"]];
        yield 'a backslash separated path inside the project' => [["/home/jos\xE9/proj\\src"], "/home/jos\xE9/proj", ['src']];
    }

    /**
     * @throws ScanPathOutsideProjectException
     */
    public function test_an_absolute_scan_path_outside_a_project_that_is_not_valid_utf8_is_refused(): void
    {
        $this->expectException(ScanPathOutsideProjectException::class);

        ScanPathResolver::resolve(['/somewhere/else'], "/home/jos\xE9/proj");
    }

    /**
     * @param list<string> $scanPaths
     *
     * @throws ScanPathOutsideProjectException
     */
    #[DataProvider('pathsOutsideTheProject')]
    public function test_an_absolute_scan_path_outside_the_project_is_refused_naming_both(array $scanPaths, string $projectPath): void
    {
        $this->expectException(ScanPathOutsideProjectException::class);
        $this->expectExceptionMessageContaining(\sprintf('The --path "%s" lies outside the project "%s"', $scanPaths[0], $projectPath));

        ScanPathResolver::resolve($scanPaths, $projectPath);
    }

    /**
     * @return iterable<string, array{list<string>, string}>
     */
    public static function pathsOutsideTheProject(): iterable
    {
        yield 'another directory' => [['/somewhere/else'], '/home/vince/demo'];
        yield 'a sibling that merely shares the name prefix' => [['/home/vince/demo-other/src'], '/home/vince/demo'];
        yield 'a dot-dot segment leaving the project' => [['/home/vince/demo/../other'], '/home/vince/demo'];
        yield 'another Windows drive' => [['D:\work\src'], 'C:/Users/vince/demo'];
    }

    /**
     * @throws ScanPathOutsideProjectException
     */
    public function test_the_refusal_says_to_give_the_path_relative_to_the_project_root(): void
    {
        $this->expectException(ScanPathOutsideProjectException::class);
        $this->expectExceptionMessageContaining('relative to the project root, for example --path src/Controller');

        ScanPathResolver::resolve(['/somewhere/else'], '/home/vince/demo');
    }

    /**
     * @param list<string> $expected
     *
     * @throws ScanPathOutsideProjectException
     */
    #[DataProvider('pathsSpelledThroughALinkToTheProject')]
    public function test_an_absolute_scan_path_inside_the_project_is_made_relative_however_a_link_spells_either(string $scanPath, string $projectPath, array $expected): void
    {
        self::assertSame($expected, ScanPathResolver::resolve([$this->root.$scanPath], $this->root.$projectPath));
    }

    /**
     * @return iterable<string, array{string, string, list<string>}>
     */
    public static function pathsSpelledThroughALinkToTheProject(): iterable
    {
        yield 'the path through a linked working directory, the project by its real path' => ['/linked-project/src/Controller', '/real/project', ['src/Controller']];
        yield 'the path by its real path, the project through a link' => ['/real/project/src', '/linked-project', ['src']];
        yield 'the project root itself through a link' => ['/linked-project', '/real/project', []];
        yield 'a link inside the project to another of its folders, through a linked project' => ['/linked-project/src/alias', '/real/project', ['src/alias']];
        yield 'a link inside the project to a folder outside it, through a linked project' => ['/linked-project/src/escape', '/real/project', ['src/escape']];
        yield 'a folder not created yet, through a linked project' => ['/linked-project/src/Fresh', '/real/project', ['src/Fresh']];
        yield 'a parent folder named back into the project, through a linked project' => ['/linked-project/src/../src/Controller', '/real/project', ['src/Controller']];
    }

    /**
     * @throws ScanPathOutsideProjectException
     */
    #[DataProvider('pathsOutsideAnExistingProject')]
    public function test_an_absolute_scan_path_whose_real_path_lies_outside_the_project_is_refused(string $scanPath): void
    {
        $this->expectException(ScanPathOutsideProjectException::class);
        $this->expectExceptionMessageContaining(\sprintf('The --path "%s" lies outside the project "%s"', $this->root.$scanPath, $this->root.'/real/project'));

        ScanPathResolver::resolve([$this->root.$scanPath], $this->root.'/real/project');
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function pathsOutsideAnExistingProject(): iterable
    {
        yield 'a link to another folder' => ['/linked-other/src'];
        yield 'another folder' => ['/real/other/src'];
        yield 'a folder that does not exist' => ['/missing/src'];
    }

    /**
     * @throws ScanPathOutsideProjectException
     */
    public function test_an_absolute_scan_path_outside_the_project_is_refused_when_run_from_the_project(): void
    {
        $workingDirectory = (string) getcwd();
        chdir($this->root.'/real/project');

        try {
            $this->expectException(ScanPathOutsideProjectException::class);

            ScanPathResolver::resolve([$this->root.'/real/other/src'], $this->root.'/real/project');
        } finally {
            chdir($workingDirectory);
        }
    }

    /**
     * @throws ScanPathOutsideProjectException
     */
    public function test_a_relative_project_path_holding_a_drive_like_folder_keeps_its_spelling(): void
    {
        (new Filesystem())->mkdir($this->root.'/real/d:/src');
        $workingDirectory = (string) getcwd();
        chdir($this->root);

        try {
            self::assertSame(['src'], ScanPathResolver::resolve([$this->root.'/real/d:/src'], 'real/d:'));
        } finally {
            chdir($workingDirectory);
        }
    }

    /**
     * @throws ScanPathOutsideProjectException
     */
    public function test_an_existing_absolute_scan_path_outside_a_project_that_does_not_exist_is_refused(): void
    {
        $this->expectException(ScanPathOutsideProjectException::class);

        ScanPathResolver::resolve([$this->root.'/real/other/src'], $this->root.'/missing-project');
    }

    #[Override]
    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir().'/'.uniqid('scan-path-resolver-', true);
        $filesystem = new Filesystem();
        $filesystem->mkdir([$this->root.'/real/project/src/Controller', $this->root.'/real/other/src']);
        $filesystem->symlink($this->root.'/real/project', $this->root.'/linked-project');
        $filesystem->symlink($this->root.'/real/other', $this->root.'/linked-other');
        $filesystem->symlink($this->root.'/real/project/src/Controller', $this->root.'/real/project/src/alias');
        $filesystem->symlink($this->root.'/real/other', $this->root.'/real/project/src/escape');
    }

    #[Override]
    protected function tearDown(): void
    {
        (new Filesystem())->remove($this->root);
    }
}
