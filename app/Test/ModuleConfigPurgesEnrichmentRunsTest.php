<?php
/**
 * Changing an enrichment module's configuration setting invalidates stored
 * `value_enrichment_runs` rows for that module (#11434).
 *
 * Pure PHPUnit, no CakePHP bootstrap, no DB.
 */

require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

/**
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class ModuleConfigPurgesEnrichmentRunsTest extends TestCase
{
    private $moduleStub;
    private $server;

    protected function setUp(): void
    {
        require_once __DIR__ . '/ModuleConfigPurgesEnrichmentRunsStubs.php';
        Configure::reset();
        Configure::write('Plugin.Enrichment_services_enable', true);
        Configure::write('Plugin.Import_services_enable', true);
        Configure::write('Plugin.Workflow_enable', false);

        $this->moduleStub = new ModuleConfigPurgeTestModuleStub();
        $this->moduleStub->settingsByFamily = [
            'Enrichment' => [
                'geoip_city' => [
                    ['name' => 'enabled', 'type' => 'boolean'],
                    ['name' => 'execution_timeout', 'type' => 'numeric', 'value' => 0],
                    ['name' => 'hover_execution_timeout', 'type' => 'numeric', 'value' => 0],
                    ['name' => 'restrict', 'type' => 'orgs'],
                    ['name' => 'custom_database', 'type' => 'string'],
                ],
            ],
            'Import' => [
                'csvimport' => [
                    ['name' => 'enabled', 'type' => 'boolean'],
                    ['name' => 'delimiter', 'type' => 'string'],
                ],
            ],
        ];
        ClassRegistry::$map = ['Module' => $this->moduleStub];
        $this->server = new ModuleConfigPurgeTestServer();
    }

    public function testEnrichmentConfigChangePurgesThatModule()
    {
        $settings = $this->server->getCurrentServerSettings();
        $setting = $settings['Plugin']['Enrichment_geoip_city_custom_database'];

        $this->assertArrayHasKey('afterHook', $setting);
        $this->assertInstanceOf(Closure::class, $setting['afterHook']);

        $result = $setting['afterHook'](
            'Plugin.Enrichment_geoip_city_custom_database',
            '/correct/GeoLite2-City.mmdb',
            '/bad/GeoLite2-City.mmdb'
        );
        $this->assertTrue($result);
        $this->assertSame(['geoip_city'], $this->server->purgedModules);
    }

    public function testUnchangedEnrichmentConfigDoesNotPurge()
    {
        $settings = $this->server->getCurrentServerSettings();
        $setting = $settings['Plugin']['Enrichment_geoip_city_custom_database'];

        $result = $setting['afterHook'](
            'Plugin.Enrichment_geoip_city_custom_database',
            '/correct/GeoLite2-City.mmdb',
            '/correct/GeoLite2-City.mmdb'
        );
        $this->assertTrue($result);
        $this->assertSame([], $this->server->purgedModules);
    }

    public function testNonConfigAndNonEnrichmentSettingsHaveNoPurgeHook()
    {
        $settings = $this->server->getCurrentServerSettings();

        foreach ([
            'Enrichment_geoip_city_enabled',
            'Enrichment_geoip_city_restrict',
            'Enrichment_geoip_city_execution_timeout',
            'Enrichment_geoip_city_hover_execution_timeout',
            'Import_csvimport_delimiter',
        ] as $key) {
            $this->assertArrayHasKey($key, $settings['Plugin'], $key);
            $this->assertArrayNotHasKey('afterHook', $settings['Plugin'][$key], $key);
        }
    }

    public function testPurgeModuleDeletesRowsForModuleOnly()
    {
        $run = new ValueEnrichmentRun();
        $run->affectedRows = 3;

        $this->assertSame(3, $run->purgeModule('geoip_city'));
        $this->assertSame(
            [[['ValueEnrichmentRun.module' => 'geoip_city'], false]],
            $run->deletedConditions
        );
    }

    public function testPurgeModuleIgnoresEmptyModuleName()
    {
        $run = new ValueEnrichmentRun();
        $run->affectedRows = 5;

        $this->assertSame(0, $run->purgeModule(''));
        $this->assertSame([], $run->deletedConditions);
    }
}
