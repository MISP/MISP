<?php
/**
 * The top-correlation and occurrence regeneration actions start work, so the
 * admin views must reach them with a POST form, never a plain link.
 */

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';

class CorrelationGenerationLinksTest extends TestCase
{
    private function render($template, array $vars)
    {
        $view = new ViewTemplateHarness();
        $html = $view->render($template, $vars + ['baseurl' => '', 'data' => [], 'ajax' => true, 'title_for_layout' => '']);
        return [$view, $html];
    }

    // headerSection posts a type 'action' entry without onClick or modal
    private function assertPostsTo($template, array $vars, $action)
    {
        [$view, $html] = $this->render($template, $vars);
        $entries = [];
        foreach ($view->vars['headerActions'] ?? [] as $entry) {
            if (strpos($entry['url'] ?? '', $action) !== false) {
                $entries[] = $entry;
            }
        }
        $this->assertCount(1, $entries, 'No header action for ' . $action);
        $this->assertSame('action', $entries[0]['type'] ?? null);
        $this->assertArrayNotHasKey('onClick', $entries[0]);
        $this->assertArrayNotHasKey('modal', $entries[0]);

        $this->assertStringNotContainsString($action, $html);
        $others = $view->vars;
        unset($others['headerActions']);
        foreach ([$others, $view->elements] as $rest) {
            $this->assertStringNotContainsString($action, json_encode($rest, JSON_PARTIAL_OUTPUT_ON_ERROR), 'Plain link to ' . $action);
        }
    }

    public function testTopCorrelationsRegeneratesByPost()
    {
        $this->assertPostsTo('Themed/Overmind/Correlations/top.ctp', ['age' => 1, 'age_unit' => 'h', 'onDemandEngine' => false, 'menuData' => []], 'generateTopCorrelations');
    }

    public function testOverCorrelationsRegeneratesByPost()
    {
        $this->assertPostsTo('Themed/Overmind/Correlations/over_correlations.ctp', ['scope' => 'all', 'menuData' => []], 'generateOccurrences');
    }
}
