<?php
App::uses('AppModel', 'Model');
App::uses('FileAccessTool', 'Tools');

/**
 * @property ObjectTemplateElement $ObjectTemplateElement
 */
class ObjectTemplate extends AppModel
{
    public $actsAs = array(
        'AuditLog',
            'Containable',
            'SysLogLogable.SysLogLogable' => array(	// TODO Audit, logable
                'userModel' => 'User',
                'userKey' => 'user_id',
                'change' => 'full'),
    );

    public $belongsTo = array(
        'User' => array(
            'className' => 'User',
            'foreignKey' => 'user_id'
        ),
        'Organisation' => array(
            'className' => 'Organisation',
            'foreignKey' => 'org_id'
        )
    );
    public $hasMany = array(
        'ObjectTemplateElement' => array(
            'className' => 'ObjectTemplateElement',
            'dependent' => true,
        )
    );

    const OBJECTS_DIR = APP . 'files/misp-objects/objects';

    public function afterFind($results, $primary = false)
    {
        foreach ($results as $k => $result) {
            if (isset($result['ObjectTemplate']['requirements'])) {
                $results[$k]['ObjectTemplate']['requirements'] = json_decode($result['ObjectTemplate']['requirements'], true);
            }
        }
        return $results;
    }

    /**
     * The ui-priority of each relation, for every template the event's
     * visible objects use: ['uuid.version' => [object_relation => priority]].
     * Zero priorities are left out. A version the instance does not carry
     * resolves to its newest installed version.
     *
     * @param array $user
     * @param int $eventId
     * @return array
     */
    public function uiPrioritiesForEvent(array $user, $eventId)
    {
        $pairs = ClassRegistry::init('MispObject')->fetchObjectSimple($user, [
            'conditions' => ['Object.event_id' => $eventId, 'Object.deleted' => 0],
            'fields' => ['DISTINCT Object.template_uuid', 'Object.template_version'],
        ]);
        return $this->uiPrioritiesFor(Hash::extract($pairs, '{n}.Object'));
    }

    /**
     * The same map as uiPrioritiesForEvent(), for these objects.
     *
     * @param array $objects each with template_uuid and template_version
     * @return array
     */
    public function uiPrioritiesFor(array $objects)
    {
        $uuids = array_values(array_unique(array_filter(array_column($objects, 'template_uuid'))));
        if (empty($uuids)) {
            return [];
        }
        $templates = $this->find('all', [
            'conditions' => ['ObjectTemplate.uuid' => $uuids],
            'fields' => ['ObjectTemplate.id', 'ObjectTemplate.uuid', 'ObjectTemplate.version'],
            'recursive' => -1,
            'contain' => ['ObjectTemplateElement' => ['fields' => ['object_relation', 'ui-priority']]],
        ]);
        $byUuid = [];
        foreach ($templates as $template) {
            $priorities = [];
            foreach ($template['ObjectTemplateElement'] as $element) {
                if ((int)$element['ui-priority'] !== 0) {
                    $priorities[$element['object_relation']] = (int)$element['ui-priority'];
                }
            }
            $byUuid[$template['ObjectTemplate']['uuid']][(int)$template['ObjectTemplate']['version']] = $priorities;
        }
        $result = [];
        foreach ($objects as $object) {
            $uuid = $object['template_uuid'] ?? null;
            $version = (int)($object['template_version'] ?? 0);
            if (empty($byUuid[$uuid])) {
                continue;
            }
            $versions = $byUuid[$uuid];
            $priorities = isset($versions[$version]) ? $versions[$version] : $versions[max(array_keys($versions))];
            if (!empty($priorities)) {
                $result[$uuid . '.' . $version] = $priorities;
            }
        }
        return $result;
    }

    public function beforeSave($options = array())
    {
        $this->data['ObjectTemplate']['requirements'] = empty($this->data['ObjectTemplate']['requirements']) ? '[]' : json_encode($this->data['ObjectTemplate']['requirements']);
        return true;
    }

    public function update($user = false, $type = false, $force = false)
    {
        $directories = $this->getTemplateDirectoryPaths();
        foreach ($directories as $k => $dir) {
            $dir = str_replace(self::OBJECTS_DIR, '', $dir);
            $directories[$k] = $dir;
        }
        $updated = array();
        foreach ($directories as $dir) {
            if ($type && '/' . $type != $dir) {
                continue;
            }
            if (!file_exists(self::OBJECTS_DIR . DS . $dir . DS . 'definition.json')) {
                continue;
            }
            $template = FileAccessTool::readJsonFromFile(self::OBJECTS_DIR . DS . $dir . DS . 'definition.json');
            if (!isset($template['version'])) {
                $template['version'] = 1;
            }
            $current = $this->find('first', array(
                'fields' => array('MAX(version) AS version', 'uuid'),
                'conditions' => array('uuid' => $template['uuid']),
                'recursive' => -1,
                'group' => array('uuid')
            ));
            if (!empty($current)) {
                $current['ObjectTemplate']['version'] = $current[0]['version'];
            }
            if ($force || empty($current) || $template['version'] > $current['ObjectTemplate']['version']) {
                $result = $this->__updateObjectTemplate($template, $current, $user);
                if ($result === true) {
                    $temp = array('name' => $template['name'], 'new' => $template['version']);
                    if (!empty($current)) {
                        $temp['old'] = $current['ObjectTemplate']['version'];
                    }
                    $updated['success'][] = $temp;
                } else {
                    $updated['fails'][] = array('name' => $template['name'], 'fail' => json_encode($result));
                }
            }
        }
        return $updated;
    }

    private function __updateObjectTemplate($template, $current, $user = false)
    {
        $template['requirements'] = array();
        $requirementFields = array('required', 'requiredOneOf');
        foreach ($requirementFields as $field) {
            if (isset($template[$field])) {
                $template['requirements'][$field] = $template[$field];
            }
        }
        if (!empty($user)) {
            $template['user_id'] = $user['id'];
            $template['org_id'] = $user['org_id'];
        } else {
            $template['user_id'] = 0;
            $template['org_id'] = 0;
        }
        $template['fixed'] = 1;
        $this->create();
        $result = $this->save($template);
        if (!$result) {
            return $this->validationErrors;
        }
        $id = $this->id;
        $this->setActive($id);

        $attributes = [];
        foreach ($template['attributes'] as $k => $attribute) {
            $attribute = $this->__convertJSONToElement($attribute);
            $attribute['object_relation'] = $k;
            $attribute['object_template_id'] = $id;
            $attributes[] = ['ObjectTemplateElement' => $attribute];
        }
        $this->ObjectTemplateElement->saveMany($attributes);

        return true;
    }

    private function __convertJSONToElement($attribute)
    {
        $result = array();
        $translation_table = array(
            'misp-usage-frequency' => 'frequency',
            'misp-attribute' => 'type',
            'description' => 'description',
            'ui-priority' => 'ui-priority',
            'type' => 'type',
            'disable_correlation' => 'disable_correlation',
            'object_relation' => 'object_relation',
            'categories' => 'categories',
            'sane_default' => 'sane_default',
            'values_list' => 'values_list',
            'multiple' => 'multiple'
        );
        foreach ($translation_table as $from => $to) {
            if (isset($attribute[$from])) {
                $result[$to] = $attribute[$from];
            }
        }
        return $result;
    }

    /**
     * The template an object is saved under: the version it names when this
     * instance has it, else the newest of that template, else the newest
     * active template of its name. A template this instance holds but an
     * admin disabled is not used.
     *
     * @param string $name
     * @param string|null $uuid
     * @param int|null $version
     * @param bool $disabled Set when the template named by $uuid is disabled
     * @return array|null {ObjectTemplate: {uuid, version, meta-category, name}}
     */
    public function findForObject($name, $uuid = null, $version = null, &$disabled = false)
    {
        $disabled = false;
        $fields = ['uuid', 'version', 'meta-category', 'name'];
        if ($uuid !== null) {
            $uuids = array_values(array_unique([$uuid, strtolower($uuid), strtoupper($uuid)]));
            // Disabling a template sets every version of its uuid inactive
            if ($this->hasAny(['uuid' => $uuids, 'active' => 1])) {
                if ($version !== null) {
                    $exact = $this->find('first', [
                        'recursive' => -1,
                        'conditions' => ['uuid' => $uuids, 'version' => (int)$version],
                        'fields' => $fields,
                    ]);
                    if (!empty($exact)) {
                        return $exact;
                    }
                }
                $newest = $this->find('first', [
                    'recursive' => -1,
                    'conditions' => ['uuid' => $uuids, 'active' => 1],
                    'fields' => $fields,
                    'order' => ['version DESC'],
                ]);
                return empty($newest) ? null : $newest;
            }
            if ($this->hasAny(['uuid' => $uuids])) {
                $disabled = true;
                return null;
            }
        }
        $named = $this->find('first', [
            'recursive' => -1,
            'conditions' => ['name' => (string)$name, 'active' => 1],
            'fields' => $fields,
            'order' => ['version DESC'],
        ]);
        return empty($named) ? null : $named;
    }

    public function checkTemplateConformity($template, $attributes)
    {
        if (!empty($template['ObjectTemplate']['requirements'])) {
            // check for all required attributes
            if (!empty($template['ObjectTemplate']['requirements']['required'])) {
                foreach ($template['ObjectTemplate']['requirements']['required'] as $requiredField) {
                    $found = false;
                    foreach ($attributes['Attribute'] as $attribute) {
                        if ($attribute['object_relation'] == $requiredField) {
                            $found = true;
                        }
                    }
                    if (!$found) {
                        return 'Could not save the object as a required attribute is not set (' . $requiredField . ')';
                    }
                }
            }
            // check for all required one of attributes
            if (!empty($template['ObjectTemplate']['requirements']['requiredOneOf'])) {
                $found = false;
                foreach ($template['ObjectTemplate']['requirements']['requiredOneOf'] as $requiredField) {
                    foreach ($attributes['Attribute'] as $attribute) {
                        if ($attribute['object_relation'] == $requiredField) {
                            $found = true;
                        }
                    }
                }
                if (!$found) {
                    return 'Could not save the object as it requires at least one of the following attributes to be set: ' . implode(', ', $template['ObjectTemplate']['requirements']['requiredOneOf']);
                }
            }
        }
        // check the multiple flag is adhered to
        foreach ($template['ObjectTemplateElement'] as $template_attribute) {
            if ($template_attribute['multiple'] !== true) {
                $found_relations = array();
                foreach ($attributes['Attribute'] as $attribute) {
                    if ($attribute['object_relation'] == $template_attribute['object_relation']) {
                        if (!isset($found_relations[$attribute['object_relation']])) {
                            $found_relations[$attribute['object_relation']] = true;
                        } else {
                            return 'Could not save the object as a unique relationship within the object was assigned to more than one attribute. This is only allowed if the multiple flag is set in the object template.';
                        }
                    }
                }
            }
        }
        return true;
    }

    /**
     * @param array $attributeTypes Array of attribute types to check, can contains multiple types
     * @return array
     */
    public function fetchPossibleTemplatesBasedOnTypes(array $attributeTypes)
    {
        $uniqueAttributeTypes = array_unique($attributeTypes, SORT_REGULAR);
        $templates = $this->findActiveTemplatesWithTypes($uniqueAttributeTypes);

        foreach ($templates as $i => $template) {
            $res = $this->checkTemplateConformityBasedOnTypes($template, $attributeTypes);
            $templates[$i]['ObjectTemplate']['compatibility'] = $res['valid'] ? true : $res['missingTypes'];
            $templates[$i]['ObjectTemplate']['invalidTypes'] = $res['invalidTypes'];
            $templates[$i]['ObjectTemplate']['invalidTypesMultiple'] = $res['invalidTypesMultiple'];
        }

        usort($templates, function($a, $b) {
            if ($a['ObjectTemplate']['id'] == $b['ObjectTemplate']['id']) {
                return 0;
            } else if (is_array($a['ObjectTemplate']['compatibility']) && is_array($b['ObjectTemplate']['compatibility'])) {
                return count($a['ObjectTemplate']['compatibility']) > count($b['ObjectTemplate']['compatibility']) ? 1 : -1;
            } else if (is_array($a['ObjectTemplate']['compatibility']) && !is_array($b['ObjectTemplate']['compatibility'])) {
                return 1;
            } else if (!is_array($a['ObjectTemplate']['compatibility']) && is_array($b['ObjectTemplate']['compatibility'])) {
                return -1;
            } else { // sort based on invalidTypes count
                return count($a['ObjectTemplate']['invalidTypes']) > count($b['ObjectTemplate']['invalidTypes']) ? 1 : -1;
            }
        });

        return array('templates' => $templates, 'types' => $uniqueAttributeTypes);
    }

    private function findActiveTemplatesWithTypes(array $types): array
    {
        if (!$types) {
            return [];
        }
        $potentialTemplateIds = $this->find('column', array(
            'recursive' => -1,
            'fields' => array(
                'ObjectTemplate.id',
            ),
            'conditions' => array(
                'ObjectTemplate.active' => true,
                'ObjectTemplateElement.type' => $types,
            ),
            'joins' => array(
                array(
                    'table' => 'object_template_elements',
                    'alias' => 'ObjectTemplateElement',
                    'type' => 'RIGHT',
                    'fields' => array('ObjectTemplateElement.object_relation', 'ObjectTemplateElement.type'),
                    'conditions' => array('ObjectTemplate.id = ObjectTemplateElement.object_template_id')
                )
            ),
            'group' => 'ObjectTemplate.id',
        ));

        return $this->find('all', [
            'recursive' => -1,
            'conditions' => ['id' => $potentialTemplateIds],
            'contain' => ['ObjectTemplateElement' => ['fields' => ['object_relation', 'type', 'multiple']]]
        ]);
    }

    /** Propose groups of at least two rows using the types selected in the import review. */
    public function suggestFreetextObjects(array $typesByRow): array
    {
        if (count($typesByRow) < 2) {
            return [];
        }
        $rowsByType = [];
        foreach ($typesByRow as $row => $type) {
            $rowsByType[$type][] = $row;
        }
        $suggestions = [];
        foreach ($this->findActiveTemplatesWithTypes(array_keys($rowsByType)) as $template) {
            $mapping = $this->matchFreetextRows($template, $rowsByType);
            if (count($mapping) >= 2) {
                $suggestions[] = array_intersect_key($template['ObjectTemplate'], array_flip(['id', 'name', 'description'])) + [
                    'mapping' => (object)$mapping,
                ];
            }
        }
        usort($suggestions, static function ($a, $b) {
            return count((array)$b['mapping']) <=> count((array)$a['mapping'])
                ?: strcmp($a['name'], $b['name']) ?: $a['id'] <=> $b['id'];
        });
        return $suggestions;
    }

    private function matchFreetextRows(array $template, array $rowsByType): array
    {
        $elements = array_column($template['ObjectTemplateElement'], null, 'object_relation');
        $requirements = $template['ObjectTemplate']['requirements'] ?? [];
        $required = $requirements['required'] ?? [];
        $requiredOneOf = $requirements['requiredOneOf'] ?? [];
        $mapping = $used = $offsets = [];

        // Reserve rows for mandatory relations before allocating optional or repeatable ones.
        foreach ($required as $relation) {
            $type = $elements[$relation]['type'] ?? null;
            $offset = $offsets[$type] ?? 0;
            if (!isset($rowsByType[$type][$offset])) {
                return [];
            }
            $mapping[$rowsByType[$type][$offset]] = $relation;
            $offsets[$type] = $offset + 1;
            $used[$relation] = true;
        }
        if ($requiredOneOf && !array_intersect_key($used, array_flip($requiredOneOf))) {
            foreach ($requiredOneOf as $relation) {
                $type = $elements[$relation]['type'] ?? null;
                $offset = $offsets[$type] ?? 0;
                if (isset($rowsByType[$type][$offset])) {
                    $mapping[$rowsByType[$type][$offset]] = $relation;
                    $offsets[$type] = $offset + 1;
                    $used[$relation] = true;
                    break;
                }
            }
            if (!array_intersect_key($used, array_flip($requiredOneOf))) {
                return [];
            }
        }
        foreach ($elements as $relation => $element) {
            $type = $element['type'];
            $offset = $offsets[$type] ?? 0;
            if (!isset($rowsByType[$type][$offset]) || (isset($used[$relation]) && !$element['multiple'])) {
                continue;
            }
            $count = $element['multiple'] ? count($rowsByType[$type]) - $offset : 1;
            foreach (array_slice($rowsByType[$type], $offset, $count) as $row) {
                $mapping[$row] = $relation;
            }
            $offsets[$type] = $offset + $count;
        }
        ksort($mapping);
        return $mapping;
    }

    /**
     * @param array $template
     * @param array $attributeTypes Array of attribute types to check, can contains multiple types
     * @return array
     */
    public function checkTemplateConformityBasedOnTypes(array $template, array $attributeTypes)
    {
        $to_return = array('valid' => true, 'missingTypes' => array());
        if (!empty($template['ObjectTemplate']['requirements'])) {
            // construct array containing ObjectTemplateElement with object_relation as key for faster search
            $elementsByObjectRelationName = array_column($template['ObjectTemplateElement'], null, 'object_relation');

            // check for all required attributes
            if (!empty($template['ObjectTemplate']['requirements']['required'])) {
                foreach ($template['ObjectTemplate']['requirements']['required'] as $requiredField) {
                    $requiredType = $elementsByObjectRelationName[$requiredField]['type'];
                    $found = in_array($requiredType, $attributeTypes, true);
                    if (!$found) {
                        $to_return = array('valid' => false, 'missingTypes' => array($requiredType));
                    }
                }
            }
            // check for all required one of attributes
            if (!empty($template['ObjectTemplate']['requirements']['requiredOneOf'])) {
                $found = false;
                $allRequiredTypes = array();
                foreach ($template['ObjectTemplate']['requirements']['requiredOneOf'] as $requiredField) {
                    $requiredType = $elementsByObjectRelationName[$requiredField]['type'] ?? null;
                    $allRequiredTypes[] = $requiredType;
                    if (!$found) {
                        $found = in_array($requiredType, $attributeTypes, true);
                    }
                }
                if (!$found) {
                    $to_return = array('valid' => false, 'missingTypes' => $allRequiredTypes);
                }
            }
        }

        // at this point, an object could created; checking if all attribute are valid
        $valid_types = array();
        $to_return['invalidTypes'] = array();
        $to_return['invalidTypesMultiple'] = array();
        foreach ($template['ObjectTemplateElement'] as $templateElement) {
            $valid_types[$templateElement['type']] = $templateElement['multiple'];
        }
        $check_for_multiple_type = array();
        foreach ($attributeTypes as $attributeType) {
            if (isset($valid_types[$attributeType])) {
                if (!$valid_types[$attributeType]) { // is not multiple
                    if (isset($check_for_multiple_type[$attributeType])) {
                        $to_return['invalidTypesMultiple'][] = $attributeType;
                    } else {
                        $check_for_multiple_type[$attributeType] = 1;
                    }
                }
            } else {
                $to_return['invalidTypes'][] = $attributeType;
            }
        }
        $to_return['invalidTypes'] = array_unique($to_return['invalidTypes'], SORT_REGULAR);
        $to_return['invalidTypesMultiple'] = array_unique($to_return['invalidTypesMultiple'], SORT_REGULAR);
        if (!empty($to_return['invalidTypesMultiple'])) {
            $to_return['valid'] = false;
        }
        return $to_return;
    }

    // simple test to see if there are any object templates - if not trigger update
    public function populateIfEmpty(array $user)
    {
        if (!$this->hasAny()) {
            $this->update($user);
        }
    }

    public function setActive($id)
    {
        $template = $this->find('first', array(
            'recursive' => -1,
            'conditions' => array('ObjectTemplate.id' => $id),
            'fields' => ['ObjectTemplate.id', 'ObjectTemplate.uuid', 'ObjectTemplate.active'],
        ));
        if (empty($template)) {
            return false;
        }
        if ($template['ObjectTemplate']['active']) {
            $template['ObjectTemplate']['active'] = 0;
            $this->save($template, true, ['active']);
            return 0;
        }
        $similar_templates = $this->find('all', array(
            'recursive' => -1,
            'fields' => ['ObjectTemplate.id'],
            'conditions' => array(
                'ObjectTemplate.uuid' => $template['ObjectTemplate']['uuid'],
                'NOT' => array(
                    'ObjectTemplate.id' => $template['ObjectTemplate']['id']
                )
            )
        ));
        $template['ObjectTemplate']['active'] = 1;
        $this->save($template, true, ['active']);
        foreach ($similar_templates as $st) {
            $st['ObjectTemplate']['active'] = 0;
            $this->save($st, true, ['active']);
        }
        return 1;
    }

    /**
     * What the index shows of each template beyond its own row: how many
     * attributes it defines and of how many types, how many are optional
     * (in no requirement) and the first of those by UI priority, and the
     * version the misp-objects library ships (null when the library does
     * not ship this template).
     *
     * @param array $templates ObjectTemplate rows, one page of the index
     * @param int $sampleSize
     * @return array keyed by template id
     */
    public function indexFacts(array $templates, $sampleSize = 8)
    {
        $facts = $needed = [];
        foreach ($templates as $template) {
            $t = $template['ObjectTemplate'];
            $requirements = is_array($t['requirements'] ?? null) ? $t['requirements'] : [];
            $needed[(int)$t['id']] = array_flip(array_merge(
                (array)($requirements['required'] ?? []),
                (array)($requirements['requiredOneOf'] ?? [])
            ));
            $facts[(int)$t['id']] = [
                'count' => 0,
                'types' => [],
                'optional' => 0,
                'sample' => [],
                'shipped' => $this->shippedVersion($t['name'], $t['uuid']),
            ];
        }
        if (empty($facts)) {
            return [];
        }
        $elements = $this->ObjectTemplateElement->find('all', [
            'recursive' => -1,
            'conditions' => ['ObjectTemplateElement.object_template_id' => array_keys($facts)],
            'fields' => [
                'ObjectTemplateElement.object_template_id', 'ObjectTemplateElement.object_relation',
                'ObjectTemplateElement.type',
            ],
            'order' => ['ObjectTemplateElement.ui-priority DESC', 'ObjectTemplateElement.object_relation'],
        ]);
        foreach ($elements as $element) {
            $e = $element['ObjectTemplateElement'];
            $id = (int)$e['object_template_id'];
            $fact = &$facts[$id];
            $fact['count']++;
            $fact['types'][$e['type']] = true;
            if (!isset($needed[$id][$e['object_relation']])) {
                $fact['optional']++;
                if (count($fact['sample']) < $sampleSize) {
                    $fact['sample'][] = ['relation' => $e['object_relation'], 'type' => $e['type']];
                }
            }
            unset($fact);
        }
        foreach ($facts as $id => $fact) {
            $facts[$id]['types'] = count($fact['types']);
        }
        return $facts;
    }

    /**
     * @param string $name
     * @param string $uuid
     * @return int|null
     */
    public function shippedVersion($name, $uuid)
    {
        $path = $this->getFullPathFromTemplateName(basename((string)$name));
        if (!is_readable($path)) {
            return null;
        }
        try {
            $template = FileAccessTool::readJsonFromFile($path);
        } catch (Exception $e) {
            return null;
        }
        return ($template['uuid'] ?? null) === $uuid ? (int)($template['version'] ?? 0) : null;
    }

    public function getRawFromDisk($uuidOrName)
    {
        if (Validation::uuid($uuidOrName)) {
            foreach ($this->readTemplatesFromDisk() as $templateFromDisk) {
                if ($templateFromDisk['uuid'] === $uuidOrName) {
                    return $templateFromDisk;
                }
            }
        } else {
            $allTemplateNames = $this->getTemplateDirectoryPaths(false);
            if (in_array($uuidOrName, $allTemplateNames, true)) { // ensure the path is not out of scope
                return $this->readTemplateFromDisk($this->getFullPathFromTemplateName($uuidOrName));
            }
        }
        return [];
    }

    /**
     * @throws Exception
     */
    private function readTemplateFromDisk($path)
    {
        if (!file_exists($path)) {
            return false;
        }
        return FileAccessTool::readJsonFromFile($path);
    }

    /**
     * @return Generator<array>
     * @throws Exception
     */
    private function readTemplatesFromDisk()
    {
        foreach ($this->getTemplateDirectoryPaths() as $dirpath) {
            $filepath = $dirpath . DS . 'definition.json';
            $template = $this->readTemplateFromDisk($filepath);
            if (isset($template['uuid'])) {
                yield $template;
            }
        }
    }

    /**
     * @param bool $fullPath
     * @return array
     */
    private function getTemplateDirectoryPaths($fullPath=true)
    {
        App::uses('Folder', 'Utility');
        $dir = new Folder(self::OBJECTS_DIR, false);
        return $dir->read(true, false, $fullPath)[0];
    }

    private function getFullPathFromTemplateName($templateName)
    {
        return self::OBJECTS_DIR . DS . $templateName . DS . 'definition.json';
    }
}
