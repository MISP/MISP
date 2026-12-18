<?php
/**
 * Modules that submit, convert or check are no lookup: the Enrichment tab
 * leaves them out and says so, and the profile editor offers none.
 */
require_once __DIR__ . '/ProfileModulesEditorStubs.php';

use PHPUnit\Framework\TestCase;

class ModuleRoleTest extends TestCase
{
    use ProfileModulesEditorStubs;

    /** @dataProvider submitters */
    public function testSubmittersAreNoLookup($name): void
    {
        $this->assertFalse(ModuleRole::isEnrichment($name));
        $this->assertTrue(ModuleRole::isEnrichment($name, [$name => ModuleRole::ENRICHMENT]));
    }

    public static function submitters(): array
    {
        return [
            ['malwagon_submit'],
            ['pandora_submit'],
            ['reversinglabs_spectra_intel_submission'],
            ['virustotal_upload'],
            ['webarchive_save'],
        ];
    }

    public function testTheTabSaysATickedSubmitterIsNoLookup(): void
    {
        $fact = [
            'present' => true, 'enabled' => true, 'restricted' => false,
            'restrict_org' => null, 'accepts' => ['url'],
        ];
        $resolved = ValueEnrichmentTool::resolve(
            ValueEnrichmentTool::planFor(['enrichment' => [
                'auto_run' => ['url' => ['webarchive_save' => 'ticked', 'elsewhere' => 'ticked']],
            ]]),
            [
                'service' => ['reachable' => true],
                'types' => [['type' => 'url', 'count' => 1]],
                'eligible' => [],
                'offered' => ['webarchive_save', 'elsewhere'],
                'modules' => [
                    'webarchive_save' => $fact + ['lookup' => false],
                    'elsewhere' => ['enabled' => false, 'lookup' => false] + $fact,
                ],
            ]
        );
        $this->assertSame([
            'elsewhere' => ValueEnrichmentTool::C_DISABLED,
            'webarchive_save' => ValueEnrichmentTool::C_NOT_LOOKUP,
        ], array_column($resolved['conditions'], 'id', 'module'));
    }

    public function testTheEditorHonoursTheProfilesRoles(): void
    {
        $block = $this->editorBlock(
            ['roles' => ['webarchive_save' => 'enrichment', 'm0' => 'other']],
            $this->catalogue(['m0', 'webarchive_save'])
        );
        $this->assertSame(['webarchive_save'], $block['add']['options']);
    }

    public function testADeclaredSubmitterStaysInTheEditorUnderItsReason(): void
    {
        $block = $this->editorBlock(
            ['auto_run' => ['url' => ['m0' => 'ticked', 'webarchive_save' => 'ticked']]],
            $this->catalogue(['m0', 'webarchive_save'])
        );
        $groups = array_column($block['entries'], 'group', 'key');
        $this->assertNotSame($groups['m0'], $groups['webarchive_save']);
        $this->assertTrue(array_column($block['entries'], null, 'key')['webarchive_save']['missing']);
        $this->assertArrayHasKey($groups['webarchive_save'], $block['group_notes']);
    }
}
