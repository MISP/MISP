<?php
/**
 * objects/get_row prints its row index into a script block: only a number may
 * reach it, whatever the route argument held.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';

class ObjectGetRowScriptTest extends TestCase
{
    private function script($k)
    {
        $view = new ViewTemplateHarness();
        $html = $view->render('Objects/get_row.ctp', [
            'element' => ['object_relation' => 'ip'],
            'k' => $k,
            'distributionData' => [],
        ]);
        $this->assertSame('Objects/object_add_attributes', $view->elements[0][0]);
        $this->assertSame(1, preg_match('#<script>(.*)</script>#s', $html, $match));
        return trim($match[1]);
    }

    public static function hostileIndexes(): array
    {
        return [
            'statement after the call' => ['1]);alert(document.domain);([1'],
            'hoisted function' => ['1]);function enableDisableObjectRows(){alert(1)}([1'],
            'template literal' => ['1]);`${alert(1)}`;([1'],
        ];
    }

    /**
     * @dataProvider hostileIndexes
     */
    public function testOnlyANumberReachesTheScript($k)
    {
        $this->assertSame(1, preg_match('/^enableDisableObjectRows\(\[\d+\]\);$/', $this->script($k)));
    }

    public function testARowIndexIsPrintedAsGiven()
    {
        $this->assertSame('enableDisableObjectRows([3]);', $this->script('3'));
        $this->assertSame('enableDisableObjectRows([3]);', $this->script(3));
    }
}
