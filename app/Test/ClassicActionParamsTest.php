<?php
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/ViewTemplateHarness.php';
if (!class_exists('Hash', false)) {
    require_once __DIR__ . '/../Lib/cakephp/lib/Cake/Utility/Hash.php';
}

/** A classic row action sends the row's value as it is stored, not its HTML form. */
class ClassicActionParamsTest extends TestCase
{
    public function testAQuotedTagNameArrivesUnchanged()
    {
        $tag = 'europol-incident:malware="c&c"';
        $html = (new ViewTemplateHarness())->render('Elements/genericElements/IndexTable/Fields/actions.ctp', [
            'row' => ['tag' => $tag],
            'actions' => [[
                'title' => 'Disable Tag',
                'icon' => 'stop',
                'onclick' => "openGenericModal('/taxonomies/disableTag/taxonomy_id:3?name=[onclick_params_data_path]');",
                'onclick_params_data_path' => ['tag'],
            ]],
            'baseurl' => '',
        ]);
        $this->assertSame(1, preg_match("/\?name=([^']*)'/", html_entity_decode($html, ENT_QUOTES), $matches), $html);
        $this->assertSame($tag, urldecode($matches[1]));
    }
}
