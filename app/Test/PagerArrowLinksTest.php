<?php
/**
 * An index in a lazy tab only follows links of class page-link; without
 * 'tag' => false the helper puts the class on a wrapping span instead.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';

class PagerArrowLinksTest extends TestCase
{
    public function pagers()
    {
        return [
            ['Elements/genericElementsBS5/IndexTable/pagination_nav.ctp'],
            ['Elements/Logs/pager_prevnext.ctp'],
        ];
    }

    /** @dataProvider pagers */
    public function testTheArrowLinksCarryTheClass($template)
    {
        $paginator = new class {
            public $arrows = [];
            public function params() { return ['page' => 2, 'pageCount' => 3]; }
            public function hasPrev() { return true; }
            public function hasNext() { return true; }
            public function link() { return ''; }
            public function prev($title, $options) { $this->arrows[] = $options; return ''; }
            public function next($title, $options) { $this->arrows[] = $options; return ''; }
        };
        $view = new ViewTemplateHarness();
        $view->Paginator = $paginator;
        $view->render('Themed/Overmind/' . $template, []);
        $this->assertCount(2, $paginator->arrows);
        foreach ($paginator->arrows as $options) {
            $this->assertSame('page-link', $options['class']);
            $this->assertFalse($options['tag'] ?? null);
        }
    }
}
