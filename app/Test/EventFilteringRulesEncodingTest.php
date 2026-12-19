<?php
/**
 * The event view's filter builder prints its rules from the query string into
 * a <script> block, and QueryBuilder prints the tag/cluster values as <option>s:
 * a filter is a scalar or a list of scalars, and no request key reaches the page.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';
require_once __DIR__ . '/../Lib/Tools/JsonTool.php';

class EventFilteringRulesEncodingTest extends TestCase
{
    const KEY = '</script><b data-n48="1">k</b>';
    const DEFAULT_RULES = [
        'searchFor' => '', 'attributeFilter' => 'all', 'proposal' => 0, 'correlation' => 0, 'warning' => 0,
        'deleted' => 0, 'includeRelatedTags' => 0, 'includeDecayScore' => 0, 'toIDS' => 0, 'feed' => 0,
        'server' => 0, 'distribution' => [0, 1, 2, 3, 4, 5], 'sighting' => 0, 'taggedAttributes' => '',
        'galaxyAttachedAttributes' => '', 'warninglistId' => '', 'correlationId' => '',
    ];

    private function render(array $filters)
    {
        return (new ViewTemplateHarness())->render('Elements/Events/View/eventFilteringQueryBuilder.ctp', [
            'event' => ['Event' => ['id' => 1], 'RelatedEvent' => []],
            'filters' => $filters,
            'advancedFilteringActiveRules' => [],
            'defaultFilteringRules' => self::DEFAULT_RULES,
            'attributeTags' => [],
            'attributeClusters' => [],
            'baseurl' => '',
        ]);
    }

    private function rules($html)
    {
        $this->assertSame(1, preg_match('/^\s*rules: (.*),$/m', $html, $match), 'no rules line');
        return $match[1];
    }

    private function values($html, $label)
    {
        $this->assertSame(1, preg_match('/"label": "' . $label . '",\s*"values": (\[[^\]]*\])/', $html, $match), "no $label values");
        return $match[1];
    }

    public static function fields(): array
    {
        return [
            'searchFor' => ['searchFor'],
            'correlationId' => ['correlationId'],
            'warninglistId' => ['warninglistId'],
            'distribution' => ['distribution'],
            'taggedAttributes' => ['taggedAttributes'],
            'galaxyAttachedAttributes' => ['galaxyAttachedAttributes'],
        ];
    }

    /**
     * @dataProvider fields
     */
    public function testARequestKeyNeverReachesThePage($field)
    {
        $html = $this->render([$field => [self::KEY => '1', 'n' => [self::KEY => '1']]]);

        $this->assertStringNotContainsString('<b data-n48', $html);
        $this->assertSame(substr_count($this->render([]), '</script'), substr_count($html, '</script'));
        $rules = $this->rules($html);
        $this->assertNotRegExp('/[<>&\']/', $rules);
        $this->assertIsArray(json_decode($rules, true));
    }

    public function testTagAndClusterOptionsAreLists()
    {
        $html = $this->render([
            'taggedAttributes' => [self::KEY => 'tlp:white'],
            'galaxyAttachedAttributes' => [self::KEY => 'misp-galaxy:x="y"'],
        ]);
        foreach (['Tags' => 'tlp:white', 'Galaxies' => 'misp-galaxy:x=&quot;y&quot;'] as $label => $value) {
            $json = $this->values($html, $label);
            $this->assertNotRegExp('/[<>&\']/', $json);
            $this->assertSame([$value], json_decode($json, true));
        }
    }

    public function testFiltersFromTheFilterUrlKeepTheirValues()
    {
        $rules = json_decode($this->rules($this->render([
            'searchFor' => 'foo<bar>',
            'taggedAttributes' => 'tlp:white',
            'distribution' => ['0', '1'],
            'correlationId' => ['3'],
            'warninglistId' => '7',
        ])), true);
        $values = array_column($rules, 'value', 'id');

        $this->assertSame('foo&lt;bar&gt;', $values['searchFor']);
        $this->assertSame('tlp:white', $values['taggedAttributes']);
        $this->assertSame([0, 1], $values['distribution']);
        $this->assertSame([3], $values['correlationId']);
        $this->assertSame(7, $values['warninglistId']);
    }
}
