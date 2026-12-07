<?php
/**
 * The Overmind page header prints `headerDescription` as text: decaying
 * models, workflows and other records put stored descriptions there. Markup a
 * view builds itself goes through `headerDescriptionHtml`.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';

class OvermindHeaderDescriptionEscapingTest extends TestCase
{
    const MARK = '<b data-n39="1">k</b>';
    const HTML = '<i class="fas fa-calendar-day"></i> 2026-12-06';

    private function render(array $vars)
    {
        return (new ViewTemplateHarness())->render('Themed/Overmind/Elements/headerSection.ctp', $vars + [
            'currentController' => 'decayingModel',
            'currentAction' => 'view',
            'headerActions' => [],
            'headerTitle' => 'Model',
            'headerStats' => [],
            'headerCount' => null,
            'baseurl' => '',
        ]);
    }

    public function testAStoredDescriptionIsPrintedAsText()
    {
        $html = $this->render(['headerDescription' => self::MARK]);

        $this->assertStringNotContainsString('<b data-n39', $html);
        $this->assertStringContainsString(h(self::MARK), $html);
    }

    public function testEveryTabLineIsPrintedAsText()
    {
        $html = $this->render(['headerDescription' => ['' => self::MARK, 'curve' => self::MARK]]);

        $this->assertStringNotContainsString('<b data-n39', $html);
        $this->assertSame(2, substr_count($html, h(self::MARK)));
    }

    public function testTextIsEscapedOnce()
    {
        $html = $this->render(['headerDescription' => "Bob's & co"]);

        $this->assertStringContainsString('Bob&#039;s &amp; co', $html);
        $this->assertStringNotContainsString('&amp;#039;', $html);
    }

    public function testViewMarkupIsPrintedAsGivenAndWinsItsLine()
    {
        $html = $this->render([
            'headerDescription' => ['' => 'plain fallback', 'curve' => self::MARK],
            'headerDescriptionHtml' => self::HTML,
        ]);

        $this->assertStringContainsString(self::HTML, $html);
        $this->assertStringNotContainsString('plain fallback', $html);
        $this->assertStringNotContainsString('<b data-n39', $html);
        $this->assertStringContainsString(h(self::MARK), $html);
    }
}
