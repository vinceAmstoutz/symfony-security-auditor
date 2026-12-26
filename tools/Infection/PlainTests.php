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

namespace VinceAmstoutz\SymfonySecurityAuditor\Tooling\Infection;

use SimpleXMLElement;

/**
 * Names the first test of each class of a JUnit report that takes no data provider.
 */
final readonly class PlainTests
{
    private const string TESTS_WITHOUT_A_DATA_SET = '//testcase[not(contains(@name, " with data set "))]';

    /**
     * @return array<string, string> the test as PHPUnit's result cache names it, by class
     */
    public static function in(string $junitReport): array
    {
        $plainTestByClass = [];
        foreach (self::parse($junitReport)?->xpath(self::TESTS_WITHOUT_A_DATA_SET) ?? [] as $testCase) {
            $class = (string) $testCase['class'];
            $plainTestByClass[$class] ??= \sprintf('%s::%s', $class, (string) $testCase['name']);
        }

        return $plainTestByClass;
    }

    private static function parse(string $junitReport): ?SimpleXMLElement
    {
        $previous = libxml_use_internal_errors(true);
        $document = simplexml_load_string($junitReport);
        libxml_clear_errors();
        libxml_use_internal_errors($previous);

        return false !== $document ? $document : null;
    }
}
