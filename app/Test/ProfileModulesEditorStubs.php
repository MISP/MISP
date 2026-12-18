<?php
/** The profile editor's modules block, built without CakePHP, a database or misp-modules. */
if (!defined('APP')) {
    define('APP', __DIR__ . '/../');
}
if (!class_exists('App')) {
    class App
    {
        public static function uses($className, $location)
        {
        }
    }
}
require_once __DIR__ . '/TranslationStubs.php';
if (!class_exists('MispAttribute')) {
    class MispAttribute
    {
        const NON_CORRELATING_TYPES = ['comment', 'text'];
    }
}
require_once __DIR__ . '/../Model/ValueRenderers/ValueRendererBase.php';
foreach (glob(__DIR__ . '/../Model/ValueRenderers/*Renderer.php') as $rendererFile) {
    require_once $rendererFile;
}
require_once __DIR__ . '/../Lib/Tools/ModuleRole.php';
require_once __DIR__ . '/../Lib/Tools/ModuleTopics.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueSignalLoader.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueRendererTool.php';
require_once __DIR__ . '/../Lib/Tools/ValueIntelligence/ValueEnrichmentTool.php';
require_once __DIR__ . '/../Lib/Tools/AnalystProfile/AnalystProfileFormTool.php';

trait ProfileModulesEditorStubs
{
    private function editorBlock(array $section, array $catalogue)
    {
        $tool = (new ReflectionClass('AnalystProfileFormTool'))->newInstanceWithoutConstructor();
        $method = new ReflectionMethod('AnalystProfileFormTool', 'sectionEnrichment');
        $method->setAccessible(true);
        $blocks = $method->invoke($tool, ['enrichment' => $section], [
            'modules' => ['reachable' => true, 'catalogue' => $catalogue],
        ])['blocks'];
        return array_column($blocks, null, 'id')['auto_run'];
    }

    private function catalogue(array $names)
    {
        $facts = [];
        foreach ($names as $i => $name) {
            $facts[$name] = [
                'accepts' => ['url'], 'kinds' => ['expansion'], 'enabled' => true,
                'restricted' => false, 'description' => '', 'unset_required' => [],
                'declares' => null, 'topics' => $i % 2 ? ['DNS'] : ['Malware'],
            ];
        }
        return $facts;
    }
}
