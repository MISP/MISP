<?php
include_once APP . 'Model/WorkflowModules/WorkflowBaseModule.php';

class Module_export_event extends WorkflowBaseActionModule
{
    public $id = 'export-event';
    public $name = 'Export event';
    public $version = '0.1';
    public $description = 'Convert the event with a misp-modules export module. The result is stored in the roaming data under `_exports.<result key>` and the event itself is left untouched, so the following modules (such as `Webhook`) can use it. Only what the roaming data holds is exported: triggers about a single attribute, object or tag carry only that element, so place a `Reload full Event` module before this one to export the whole event. For large events, place it after a `Concurrent task` module.';
    public $icon = 'file-export';
    public $inputs = 1;
    public $outputs = 1;
    public $expect_misp_core_format = true;
    public $params = [];

    const RESULT_KEY_PATTERN = '/^[A-Za-z0-9_]+$/D';

    /** Keys JSONConverterTool nests under `Event`; fetchEvent() keeps them beside it. */
    const NESTED_IN_STANDARD_FORMAT = [
        'Org', 'Orgc', 'SharingGroup', 'Attribute', 'ShadowAttribute', 'RelatedAttribute',
        'RelatedEvent', 'Galaxy', 'Object', 'EventReport', 'CryptographicKey', 'Note',
        'Opinion', 'Relationship',
    ];

    /** @var Module */
    private $Module;

    public function __construct()
    {
        parent::__construct();
        $this->Module = ClassRegistry::init('Module');
        $this->params = [
            [
                'id' => 'module',
                'label' => __('Export module'),
                'type' => 'select',
                'options' => $this->listExportModules(),
            ],
            [
                'id' => 'result_key',
                'label' => __('Result key (defaults to the module name)'),
                'type' => 'input',
                'placeholder' => 'cef_export',
            ],
        ];
    }

    private function listExportModules(): array
    {
        $modules = $this->Module->getModulesReusingListing('Export');
        $options = [];
        if (!is_array($modules)) {
            return $options;
        }
        foreach ($modules as $module) {
            if (
                in_array('export', $module['meta']['module-type'] ?? [], true) &&
                Configure::read('Plugin.Export_' . $module['name'] . '_enabled')
            ) {
                $options[$module['name']] = $module['name'];
            }
        }
        ksort($options);
        return $options;
    }

    public function diagnostic(): array
    {
        $errors = parent::diagnostic();
        if (!Configure::read('Plugin.Export_services_enable')) {
            return $this->addNotification(
                $errors,
                'error',
                __('Export modules are disabled'),
                __('Enable `Plugin.Export_services_enable` to use this module.'),
                [],
                true,
                true
            );
        }
        if (empty($this->params[0]['options'])) {
            $errors = $this->addNotification(
                $errors,
                'warning',
                __('No export module available'),
                __('The module service could not be reached, or no export module is enabled.'),
                [],
                true,
                true
            );
        }
        return $errors;
    }

    public function exec(array $node, WorkflowRoamingData $roamingData, array &$errors = []): bool
    {
        parent::exec($node, $roamingData, $errors);
        $rData = $roamingData->getData();
        $params = $this->getParamsWithValues($node, $rData);
        $moduleName = $params['module']['value'];
        if (empty($moduleName)) {
            $errors[] = __('No export module selected.');
            return false;
        }
        $resultKey = strlen($params['result_key']['value']) > 0 ? $params['result_key']['value'] : $moduleName;
        if (!self::isValidResultKey($resultKey)) {
            $errors[] = __('Result key `%s` may only contain letters, digits and underscores.', $resultKey);
            return false;
        }
        if (empty($rData['Event'])) {
            $errors[] = __('The roaming data carries no event to export.');
            return false;
        }

        $user = $roamingData->getUser();
        $module = $this->Module->getEnabledModule($moduleName, 'Export', $user);
        if (!is_array($module)) {
            $errors[] = __('Export module `%s` cannot be used: %s', $moduleName, $module);
            return false;
        }
        $event = self::stripWorkflowKeys($rData);
        if (empty($module['meta']['require_standard_format'])) {
            $event = self::toFetchEventShape($event);
        }
        $payload = [
            'module' => $module['name'],
            'data' => [$event],
        ];
        $config = $this->Module->getModuleConfig($module, 'Export', $user);
        if (!empty($config)) {
            $payload['config'] = $config;
        }
        try {
            $result = $this->Module->queryModuleServer($payload, false, 'Export', true);
        } catch (Exception $e) {
            $errors[] = __('Export module `%s` failed: %s', $moduleName, $e->getMessage());
            return false;
        }
        if (!empty($result['error'])) {
            $errors[] = __('Export module `%s` returned an error: %s', $moduleName, $result['error']);
            return false;
        }
        if (!isset($result['data']) || !is_string($result['data'])) {
            $errors[] = __('Export module `%s` returned no data.', $moduleName);
            return false;
        }

        $rData['_exports'][$resultKey] = self::buildEntry($module, $result['data']);
        $roamingData->setData($rData);
        return true;
    }

    public static function isValidResultKey($key): bool
    {
        return is_string($key) && preg_match(self::RESULT_KEY_PATTERN, $key) === 1;
    }

    /**
     * The event in the standard format, without the keys workflows add (`_env`, `_exports`,
     * filters, `_AttributeFlattened`, `_allTags`, ...).
     */
    public static function stripWorkflowKeys(array $rData): array
    {
        $event = self::withoutWorkflowKeys($rData['Event']);
        foreach (['Attribute', 'Object', 'EventReport'] as $scope) {
            if (empty($event[$scope]) || !is_array($event[$scope])) {
                continue;
            }
            foreach ($event[$scope] as $i => $element) {
                $element = self::withoutWorkflowKeys($element);
                if ($scope === 'Object' && !empty($element['Attribute']) && is_array($element['Attribute'])) {
                    foreach ($element['Attribute'] as $j => $attribute) {
                        $element['Attribute'][$j] = self::withoutWorkflowKeys($attribute);
                    }
                }
                $event[$scope][$i] = $element;
            }
        }
        return ['Event' => $event];
    }

    /**
     * Undo JSONConverterTool's nesting and tag flattening: export modules that do not ask for
     * the standard format expect the event as fetchEvent() returns it, as Event::export() sends it.
     */
    public static function toFetchEventShape(array $standard): array
    {
        $event = $standard['Event'];
        $raw = [];
        foreach (self::NESTED_IN_STANDARD_FORMAT as $key) {
            if (array_key_exists($key, $event)) {
                $raw[$key] = $event[$key];
                unset($event[$key]);
            }
        }
        if (isset($event['Tag'])) {
            $raw['EventTag'] = self::wrapTags($event['Tag']);
            unset($event['Tag']);
        }
        if (!empty($raw['Attribute']) && is_array($raw['Attribute'])) {
            $raw['Attribute'] = self::wrapElementTags($raw['Attribute'], 'AttributeTag');
        }
        if (!empty($raw['Object']) && is_array($raw['Object'])) {
            foreach ($raw['Object'] as $i => $object) {
                if (!empty($object['Attribute']) && is_array($object['Attribute'])) {
                    $raw['Object'][$i]['Attribute'] = self::wrapElementTags($object['Attribute'], 'AttributeTag');
                }
            }
        }
        if (!empty($raw['EventReport']) && is_array($raw['EventReport'])) {
            $raw['EventReport'] = self::wrapElementTags($raw['EventReport'], 'EventReportTag');
        }
        return ['Event' => $event] + $raw;
    }

    private static function wrapElementTags(array $elements, string $tagKey): array
    {
        foreach ($elements as $i => $element) {
            if (isset($element['Tag'])) {
                $elements[$i][$tagKey] = self::wrapTags($element['Tag']);
                unset($elements[$i]['Tag']);
            }
        }
        return $elements;
    }

    private static function wrapTags($tags): array
    {
        $wrapped = [];
        foreach ((array)$tags as $tag) {
            $wrapped[] = ['Tag' => $tag];
        }
        return $wrapped;
    }

    private static function withoutWorkflowKeys($entity)
    {
        if (!is_array($entity)) {
            return $entity;
        }
        foreach (array_keys($entity) as $key) {
            if (is_string($key) && $key[0] === '_') {
                unset($entity[$key]);
            }
        }
        return $entity;
    }

    /**
     * @param array $module The module as listed by the module service
     * @param string $data The module's base64 answer
     */
    public static function buildEntry(array $module, string $data): array
    {
        $decoded = base64_decode($data, true);
        if ($decoded === false) {
            $decoded = $data;
        }
        $isText = preg_match('//u', $decoded) === 1;
        return [
            'module' => $module['name'],
            'content_type' => $module['mispattributes']['responseType'] ?? 'application/octet-stream',
            'extension' => $module['mispattributes']['outputFileExtension'] ?? '',
            'encoding' => $isText ? 'text' : 'base64',
            'data' => $isText ? $decoded : base64_encode($decoded),
        ];
    }
}
