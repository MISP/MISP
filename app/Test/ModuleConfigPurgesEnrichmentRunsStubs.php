<?php
/** Loaded only inside the isolated ModuleConfigPurgesEnrichmentRunsTest processes. */

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package)
        {
        }
    }
}
if (!class_exists('AppModel', false)) {
    class AppModel
    {
        public $deletedConditions = [];
        public $affectedRows = 0;

        public function deleteAll($conditions, $cascade = true)
        {
            $this->deletedConditions[] = [$conditions, $cascade];
            return true;
        }

        public function getAffectedRows()
        {
            return $this->affectedRows;
        }
    }
}
if (!class_exists('Configure', false)) {
    class Configure
    {
        private static $values = [];

        public static function read($name)
        {
            return self::$values[$name] ?? null;
        }

        public static function write($name, $value)
        {
            self::$values[$name] = $value;
        }

        public static function reset()
        {
            self::$values = [];
        }
    }
}
if (!class_exists('ClassRegistry', false)) {
    class ClassRegistry
    {
        public static $map = [];

        public static function init($class)
        {
            return self::$map[$class] ?? null;
        }
    }
}

require_once __DIR__ . '/TranslationStubs.php';
require_once __DIR__ . '/../Model/Server.php';
require_once __DIR__ . '/../Model/ValueEnrichmentRun.php';

class ModuleConfigPurgeTestModuleStub
{
    public $settingsByFamily = [];

    public function getModuleSettings($moduleFamily = 'Enrichment')
    {
        return $this->settingsByFamily[$moduleFamily] ?? [];
    }
}

class ModuleConfigPurgeTestServer extends Server
{
    public $serverSettings = [];
    public $Module;
    public $purgedModules = [];

    public function __construct()
    {
        $this->serverSettings = ['Plugin' => ['branch' => true]];
    }

    protected function purgeModuleEnrichmentRuns($module)
    {
        $this->purgedModules[] = $module;
    }
}
