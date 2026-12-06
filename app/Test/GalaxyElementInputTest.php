<?php
require_once __DIR__ . '/../Lib/Tools/GalaxyElementInput.php';

use PHPUnit\Framework\TestCase;

if (!function_exists('__')) {
    function __($singular, $args = null)
    {
        $args = array_slice(func_get_args(), 1);
        return $args ? vsprintf($singular, $args) : $singular;
    }
}

class GalaxyElementInputTest extends TestCase
{
    public function testRowsAreTrimmedAndKeptInOrder()
    {
        list($elements, $errors) = GalaxyElementInput::normalise([
            ['key' => ' synonyms ', 'value' => ' Fancy Bear '],
            ['key' => 'country', 'value' => 'RU'],
            ['key' => 'synonyms', 'value' => 'Sofacy'],
        ]);
        $this->assertSame([], $errors);
        $this->assertSame([
            ['key' => 'synonyms', 'value' => 'Fancy Bear'],
            ['key' => 'country', 'value' => 'RU'],
            ['key' => 'synonyms', 'value' => 'Sofacy'],
        ], $elements);
    }

    public function testRepeatedPairsAreKeptOnce()
    {
        list($elements) = GalaxyElementInput::normalise([
            ['key' => 'synonyms', 'value' => 'APT28'],
            ['key' => 'synonyms', 'value' => 'APT28 '],
            ['key' => 'refs', 'value' => 'APT28'],
        ]);
        $this->assertSame([
            ['key' => 'synonyms', 'value' => 'APT28'],
            ['key' => 'refs', 'value' => 'APT28'],
        ], $elements);
    }

    public function testEmptyValuesAreDropped()
    {
        list($elements, $errors) = GalaxyElementInput::normalise([
            ['key' => 'synonyms', 'value' => '   '],
            ['key' => 'synonyms', 'value' => null],
            ['key' => '', 'value' => ''],
            ['key' => 'country', 'value' => 'RU'],
        ]);
        $this->assertSame([], $errors);
        $this->assertSame([['key' => 'country', 'value' => 'RU']], $elements);
    }

    public function testScalarsBecomeText()
    {
        list($elements) = GalaxyElementInput::normalise([
            ['key' => 'attribution-confidence', 'value' => 50],
            ['key' => 'flag', 'value' => true],
            ['key' => 'ratio', 'value' => 0.5],
        ]);
        $this->assertSame(['50', 'true', '0.5'], array_column($elements, 'value'));
    }

    public function testAnEmptyListClearsTheSet()
    {
        $this->assertSame([[], []], GalaxyElementInput::normalise([]));
    }

    public function testAValueWithoutAKeyIsRefused()
    {
        list(, $errors) = GalaxyElementInput::normalise([
            ['key' => 'synonyms', 'value' => 'a'],
            ['key' => '  ', 'value' => 'b'],
        ]);
        $this->assertCount(1, $errors);
        $this->assertStringContainsString('2', $errors[0]);
    }

    public function testNestedValuesAreRefused()
    {
        list(, $errors) = GalaxyElementInput::normalise([
            ['key' => 'synonyms', 'value' => ['a', 'b']],
            'not a row',
        ]);
        $this->assertCount(2, $errors);
    }

    public function testAnOverlongKeyIsRefused()
    {
        list($elements, $errors) = GalaxyElementInput::normalise([
            ['key' => str_repeat('k', GalaxyElementInput::MAX_KEY_LENGTH), 'value' => 'ok'],
            ['key' => str_repeat('k', GalaxyElementInput::MAX_KEY_LENGTH + 1), 'value' => 'too long'],
        ]);
        $this->assertCount(1, $elements);
        $this->assertCount(1, $errors);
    }

    public function testAMapIsNotAList()
    {
        list($elements, $errors) = GalaxyElementInput::normalise(['synonyms' => ['a']]);
        $this->assertSame([], $elements);
        $this->assertCount(1, $errors);
        list(, $errors) = GalaxyElementInput::normalise('synonyms');
        $this->assertCount(1, $errors);
    }
}
