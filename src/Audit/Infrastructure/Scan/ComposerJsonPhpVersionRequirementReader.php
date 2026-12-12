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

namespace VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Scan;

use JsonException;
use Override;
use Symfony\Component\Filesystem\Exception\IOException;
use Symfony\Component\Filesystem\Filesystem;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Model\PhpVersionRequirement;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Domain\Port\PhpVersionRequirementReaderInterface;
use VinceAmstoutz\SymfonySecurityAuditor\Audit\Infrastructure\Advisory\LockfileSymlinkResolver;

use function Symfony\Component\String\b;

/**
 * Reads `config.platform.php` of the project's `composer.json`, the version
 * Composer resolves the dependencies for, then `require.php`. Refuses a
 * symlink that leaves the project and a file over 1 MiB.
 *
 * @internal not part of the BC promise, see docs/versioning.md
 */
final readonly class ComposerJsonPhpVersionRequirementReader implements PhpVersionRequirementReaderInterface
{
    private const string FILE = 'composer.json';

    private const int MAX_BYTES = 1_048_576;

    private const array SETTINGS = ['config.platform.php', 'require.php'];

    public function __construct(
        private Filesystem $filesystem,
    ) {}

    #[Override]
    public function read(string $projectPath): ?PhpVersionRequirement
    {
        $content = $this->contentOf(\sprintf('%s/%s', b($projectPath)->trimEnd('/')->toString(), self::FILE), $projectPath);
        if (null === $content) {
            return null;
        }

        $composerJson = $this->decode($content);
        foreach (self::SETTINGS as $setting) {
            $constraint = $this->valueAt($composerJson, explode('.', $setting));
            if (\is_string($constraint)) {
                return new PhpVersionRequirement($constraint, self::FILE, $setting, $this->lineOf($content, $constraint));
            }
        }

        return null;
    }

    /**
     * @param list<string> $keys
     */
    private function valueAt(mixed $value, array $keys): mixed
    {
        foreach ($keys as $key) {
            $value = \is_array($value) ? $value[$key] ?? null : null;
        }

        return $value;
    }

    private function contentOf(string $path, string $projectPath): ?string
    {
        if (!$this->filesystem->exists($path)) {
            return null;
        }

        $readablePath = LockfileSymlinkResolver::resolve($path, $projectPath);
        if (null === $readablePath || filesize($readablePath) > self::MAX_BYTES) {
            return null;
        }

        try {
            return $this->filesystem->readFile($readablePath);
        } catch (IOException) {
            return null;
        }
    }

    private function decode(string $content): mixed
    {
        try {
            return json_decode($content, true, flags: \JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }
    }

    /**
     * The first line declaring `"php"` with this constraint, line 1 when no
     * line spells it out as is.
     */
    private function lineOf(string $content, string $constraint): int
    {
        $pattern = \sprintf('/"php"\s*:\s*"%s"/', preg_quote($constraint, '/'));
        foreach (explode("\n", $content) as $index => $line) {
            if (1 === preg_match($pattern, $line)) {
                return $index + 1;
            }
        }

        return 1;
    }
}
