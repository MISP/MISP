<?php
/** Framework stubs for ExtensionEnrichmentTest; loaded only in its isolated processes. */
if (!defined('APP')) {
    define('APP', __DIR__ . '/../');
}
if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package) {}
    }
}
if (!class_exists('AppModel', false)) {
    class AppModel {}
}
foreach (['NotFoundException', 'ForbiddenException'] as $exception) {
    if (!class_exists($exception, false)) {
        eval("class $exception extends Exception {}");
    }
}
if (!class_exists('CakeText', false)) {
    class CakeText
    {
        public static function uuid()
        {
            $bytes = random_bytes(16);
            $bytes[6] = chr(ord($bytes[6]) & 0x0f | 0x40);
            $bytes[8] = chr(ord($bytes[8]) & 0x3f | 0x80);
            return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
        }
    }
}
if (!class_exists('Validation', false)) {
    class Validation
    {
        public static function uuid($value)
        {
            return is_string($value) && preg_match('/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i', $value) === 1;
        }
    }
}
if (!class_exists('ClassRegistry', false)) {
    class ClassRegistry
    {
        public static $instances = [];

        public static function init($name)
        {
            return self::$instances[$name];
        }
    }
}
if (!function_exists('__')) {
    function __($text, ...$args)
    {
        return empty($args) ? $text : vsprintf($text, $args);
    }
}
if (!function_exists('__n')) {
    function __n($singular, $plural, $count, ...$args)
    {
        return vsprintf($count == 1 ? $singular : $plural, $args);
    }
}
require_once __DIR__ . '/../Lib/Tools/DistributionLevel.php';
require_once __DIR__ . '/../Model/Event.php';
require_once __DIR__ . '/../Model/ObjectTemplate.php';

/** A table answering finds on `Model.field => value|list|null` conditions. */
class ExtensionEnrichmentTable
{
    public $alias;
    public $rows;

    public function __construct($alias, array $rows = [])
    {
        $this->alias = $alias;
        $this->rows = $rows;
    }

    public function find($type, $options = [])
    {
        $conditions = $options['conditions'] ?? [];
        $found = array_values(array_filter($this->rows, function (array $row) use ($conditions) {
            foreach ($conditions as $key => $value) {
                $dot = strpos((string)$key, '.');
                $field = $dot === false ? (string)$key : substr($key, $dot + 1);
                $have = $row[$field] ?? null;
                if ($value === null) {
                    if ($have !== null) {
                        return false;
                    }
                } elseif (is_array($value)) {
                    if (!in_array((string)$have, array_map('strval', $value), true)) {
                        return false;
                    }
                } elseif ((string)$have !== (string)$value) {
                    return false;
                }
            }
            return true;
        }));
        if ($type === 'column') {
            $field = substr($options['fields'][0], strlen($this->alias) + 1);
            return array_column($found, $field);
        }
        if ($type === 'first') {
            return empty($found) ? [] : [$this->alias => $found[0]];
        }
        return array_map(function (array $row) {
            return [$this->alias => $row];
        }, $found);
    }
}

class ExtensionEnrichmentAttributes extends ExtensionEnrichmentTable
{
    public $typeDefinitions = [
        'ip-dst' => ['default_category' => 'Network activity'],
        'domain' => ['default_category' => 'Network activity'],
        'AS' => ['default_category' => 'Network activity'],
        'sha256' => ['default_category' => 'Payload delivery'],
        'md5' => ['default_category' => 'Payload delivery'],
        'filename' => ['default_category' => 'Payload delivery'],
    ];
    /** @var array Rows fetchAttributes() answers, as it would */
    public $visible = [];

    public function fetchAttributes(array $user, array $options = [])
    {
        $id = $options['conditions']['Attribute.id'];
        return isset($this->visible[$id]) ? [$this->visible[$id]] : [];
    }

    public function defaultDistribution()
    {
        return 5;
    }

    public function massageValue($type, $value)
    {
        return $value;
    }

    public function valueParts($type, $value)
    {
        return [$value];
    }
}

class ExtensionEnrichmentObjects extends ExtensionEnrichmentTable
{
    public $ObjectTemplate;
    /** @var array Rows fetchObjects() answers, as it would */
    public $visible = [];

    public function fetchObjects(array $user, array $options = [])
    {
        $id = $options['conditions']['Object.id'];
        return isset($this->visible[$id]) ? [$this->visible[$id]] : [];
    }
}

class ExtensionEnrichmentTemplates extends ObjectTemplate
{
    public $templates = [];

    public function __construct() {}

    public function find($type = 'first', $query = [])
    {
        foreach ($this->templates as $template) {
            if ($template['ObjectTemplate']['uuid'] === $query['conditions']['ObjectTemplate.uuid']) {
                return $template;
            }
        }
        return [];
    }
}

class ExtensionEnrichmentSharingGroups
{
    public $usable = [];

    public function canUse(array $user, $id)
    {
        return in_array((int)$id, $this->usable, true);
    }
}

class ExtensionEnrichmentValues
{
    /** @var array value => ids */
    public $ids = [];

    public function caseIdsFor(array $values)
    {
        $out = [];
        foreach ($values as $value) {
            $out[$value] = $this->ids[strtolower($value)] ?? [];
        }
        return $out;
    }
}

class ExtensionEnrichmentTestEvent extends Event
{
    public $Attribute;
    public $Object;
    public $EventReport;
    public $SharingGroup;
    public $events;
    /** @var array What processModuleResultsData() / processFreeTextData() was given */
    public $sent = [];
    /** @var array type|value => uuid the target already holds */
    public $targetHolds = [];
    /** @var array type|value => true for attributes that fail to save */
    public $failing = [];

    public function __construct() {}

    public function find($type = 'first', $query = [])
    {
        return $this->events->find($type, $query);
    }

    public function processModuleResultsData(array $user, $resolved_data, $id, $default_comment = '', $jobId = false, $adhereToWarninglists = false, $event_level = false, &$outcome = null)
    {
        $this->sent[] = ['id' => $id, 'data' => $resolved_data];
        $outcome = ['recovered' => [], 'failed' => []];
        foreach ($resolved_data['Attribute'] ?? [] as $attribute) {
            $this->keep($this->Attribute, $attribute, $id, $outcome);
        }
        foreach ($resolved_data['Object'] ?? [] as $object) {
            $this->Object->rows[] = ['uuid' => $object['uuid'], 'event_id' => $id, 'deleted' => 0];
            foreach ($object['Attribute'] ?? [] as $attribute) {
                if (!isset($this->failing[$attribute['type'] . '|' . $attribute['value']])) {
                    $this->Attribute->rows[] = ['uuid' => $attribute['uuid'], 'event_id' => $id, 'deleted' => 0];
                }
            }
        }
        foreach ($resolved_data['EventReport'] ?? [] as $report) {
            $this->EventReport->rows[] = ['uuid' => $report['uuid'], 'event_id' => $id, 'deleted' => 0];
        }
        return 'Saved.';
    }

    public function processFreeTextData(array $user, $attributes, $id, $default_comment = '', $proposals = false, $adhereToWarninglists = false, $jobId = false, $returnRawResults = false)
    {
        $this->sent[] = ['id' => $id, 'data' => $attributes, 'proposals' => $proposals];
        $saved = [];
        foreach ($attributes as $attribute) {
            if ($attribute['type'] === 'malware-sample') {
                $attribute['value'] .= '|0123456789abcdef0123456789abcdef';
            }
            $attribute['uuid'] = $attribute['uuid'] ?? CakeText::uuid();
            $this->Attribute->rows[] = ['uuid' => $attribute['uuid'], 'event_id' => $id, 'deleted' => 0];
            $saved[] = ['Attribute' => $attribute];
        }
        return $saved;
    }

    private function keep($table, array $item, $id, array &$outcome)
    {
        $key = ($item['type'] ?? '') . '|' . ($item['value'] ?? '');
        if (isset($this->targetHolds[$key])) {
            $outcome['recovered'][$item['uuid']] = $this->targetHolds[$key];
            return;
        }
        if (isset($this->failing[$key])) {
            $outcome['failed'][] = $item['uuid'];
            return;
        }
        $table->rows[] = ['uuid' => $item['uuid'], 'event_id' => $id, 'deleted' => 0];
    }
}
