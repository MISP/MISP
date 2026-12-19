<?php
/** Reuse of the /modules listing across families; pure PHPUnit, no CakePHP bootstrap or network. */
require_once __DIR__ . '/../Vendor/autoload.php';

use PHPUnit\Framework\TestCase;

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package) {}
    }
}
if (!class_exists('AppModel', false)) {
    class AppModel {}
}
if (!function_exists('__')) {
    function __($text, ...$args)
    {
        return $args ? vsprintf($text, $args) : $text;
    }
}
require_once __DIR__ . '/../Model/Module.php';

class ListingReuseTestModule extends Module
{
    public $servers = [];
    public $listings = [];
    public $requests = [];

    protected function listingKey($moduleFamily)
    {
        return $this->servers[$moduleFamily] ?? false;
    }

    public function sendRequest($uri, $timeout, $postData = null, $moduleFamily = 'Enrichment')
    {
        $this->requests[] = $moduleFamily;
        $listing = $this->listings[$this->servers[$moduleFamily] ?? 'disabled'] ?? [];
        if ($listing instanceof Exception) {
            throw $listing;
        }
        return $listing;
    }
}

class ModuleListingReuseTest extends TestCase
{
    private function module(array $servers)
    {
        $module = new ListingReuseTestModule();
        $module->servers = $servers;
        $module->listings = [
            'http://a:6666' => [
                ['name' => 'cef_export', 'meta' => ['module-type' => ['export']]],
                ['name' => 'slack', 'meta' => ['module-type' => ['action']]],
            ],
            'http://b:6666' => [
                ['name' => 'other', 'meta' => ['module-type' => ['action']]],
            ],
        ];
        return $module;
    }

    public function testFamiliesOnTheSameServerShareOneRequest()
    {
        $module = $this->module(['Export' => 'http://a:6666', 'Action' => 'http://a:6666']);
        $export = $module->getModulesReusingListing('Export');
        $action = $module->getModulesReusingListing('Action');
        $this->assertSame($export, $action);
        $this->assertSame(['Export'], $module->requests);
    }

    public function testFamiliesOnDifferentServersAskEachServer()
    {
        $module = $this->module(['Export' => 'http://a:6666', 'Action' => 'http://b:6666']);
        $module->getModulesReusingListing('Export');
        $action = $module->getModulesReusingListing('Action');
        $this->assertSame('other', $action[0]['name']);
        $this->assertSame(['Export', 'Action'], $module->requests);
    }

    public function testWithoutReuseEveryCallAsksAgain()
    {
        $module = $this->module(['Export' => 'http://a:6666', 'Action' => 'http://a:6666']);
        $module->getModulesReusingListing('Export');
        $module->getModules('Action');
        $module->getModules('Action');
        $this->assertSame(['Export', 'Action', 'Action'], $module->requests);
    }

    public function testAFailureIsReusedToo()
    {
        $module = $this->module(['Export' => 'http://a:6666', 'Action' => 'http://a:6666']);
        $module->listings['http://a:6666'] = new Exception('unreachable');
        $this->assertSame('Module service not reachable.', $module->getModulesReusingListing('Export'));
        $this->assertSame('Module service not reachable.', $module->getModulesReusingListing('Action'));
        $this->assertSame(['Export'], $module->requests);
    }

    public function testADisabledFamilyIsNeverCached()
    {
        $module = $this->module(['Action' => 'http://a:6666']);
        $module->getModulesReusingListing('Export');
        $module->getModulesReusingListing('Export');
        $this->assertSame(['Export', 'Export'], $module->requests);
    }
}
