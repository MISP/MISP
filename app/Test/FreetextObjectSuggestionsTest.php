<?php

require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package)
        {
        }
    }
}
if (!class_exists('AppModel', false)) {
    class AppModel
    {
    }
}
if (!defined('APP')) {
    define('APP', dirname(__DIR__) . '/');
}
require_once __DIR__ . '/../Model/ObjectTemplate.php';

class FreetextObjectSuggestionsTest extends TestCase
{
    public function testGroupsCompatibleRowsAndLeavesExcessRowsOut(): void
    {
        $template = $this->templates([
            'required' => ['domain'],
            'requiredOneOf' => ['ip', 'port'],
        ], [
            ['object_relation' => 'domain', 'type' => 'domain', 'multiple' => false],
            ['object_relation' => 'ip', 'type' => 'ip-dst', 'multiple' => true],
            ['object_relation' => 'port', 'type' => 'port', 'multiple' => false],
        ]);

        $suggestions = $template->suggestFreetextObjects([
            1 => 'domain', 2 => 'vulnerability', 3 => 'domain', 4 => 'ip-dst', 7 => 'ip-dst',
        ]);

        $this->assertCount(1, $suggestions);
        $this->assertSame([1 => 'domain', 4 => 'ip', 7 => 'ip'], (array)$suggestions[0]['mapping']);
    }

    public function testOneRowCannotSatisfyTwoRequiredRelationsOfTheSameType(): void
    {
        $template = $this->templates(['required' => ['source', 'destination']], [
            ['object_relation' => 'other', 'type' => 'domain', 'multiple' => true],
            ['object_relation' => 'source', 'type' => 'domain', 'multiple' => false],
            ['object_relation' => 'destination', 'type' => 'domain', 'multiple' => false],
        ]);

        $this->assertSame([], $template->suggestFreetextObjects(['domain', 'ip-dst']));
        $suggestions = $template->suggestFreetextObjects(['domain', 'domain', 'domain']);
        $this->assertSame(['source', 'destination', 'other'], (array)$suggestions[0]['mapping']);
    }

    private function templates(array $requirements, array $elements): ObjectTemplate
    {
        return new class($requirements, $elements) extends ObjectTemplate {
            private $template;

            public function __construct(array $requirements, array $elements)
            {
                $this->template = [
                    'ObjectTemplate' => ['id' => 42, 'name' => 'test', 'requirements' => $requirements],
                    'ObjectTemplateElement' => $elements,
                ];
            }

            public function find($type = 'first', $query = [])
            {
                return $type === 'column' ? [42] : [$this->template];
            }
        };
    }
}
