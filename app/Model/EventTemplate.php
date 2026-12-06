<?php
App::uses('AppModel', 'Model');
App::uses('CakeText', 'Utility');
App::uses('JsonTool', 'Tools');
App::uses('Folder', 'Utility');
App::uses('File', 'Utility');
App::uses('EventTemplateValidator', 'Tools');

/**
 * EventTemplate — v2 event templating system.
 *
 * Storage model is a thin relational envelope around a JSON `definition`
 * document. See docs/dev/event-templating-prd.md §6.2 and §7 for the shape.
 *
 * This model:
 *   - lazy-decodes the JSON blob on read (afterFind),
 *   - encodes on save (beforeSave) after running semantic validation,
 *   - generates the uuid and bumps `version` on every update (beforeValidate),
 *   - regenerates the `event_template_object_dependencies` sidecar after save,
 *   - wraps the whole save in a transaction so parent row + dependency rebuild
 *     either both commit or both roll back.
 *
 * Structural validation of the JSON (types, required fields, non-empty label,
 * info_template grammar) is deferred to the EventTemplateValidator lib added
 * in Phase 1.4 via league/json-schema. The semantic checks below assume a
 * valid structural shape and are defensive against missing keys.
 */
class EventTemplate extends AppModel
{
    public $actsAs = array('AuditLog', 'Containable');

    public $displayField = 'name';

    public $belongsTo = array(
        'Organisation' => array(
            'className' => 'Organisation',
            'foreignKey' => 'org_id',
        ),
        'CreatorUser' => array(
            'className' => 'User',
            'foreignKey' => 'creator_user_id',
        ),
    );

    public $hasMany = array(
        'EventTemplateObjectDependency' => array(
            'className' => 'EventTemplateObjectDependency',
            'foreignKey' => 'event_template_id',
            'dependent' => true,
        ),
    );

    public $validate = array(
        'uuid' => array(
            'notBlank' => array(
                'rule' => 'notBlank',
                'message' => 'uuid is required',
            ),
            'uuid' => array(
                'rule' => 'uuid',
                'message' => 'uuid must be a valid UUID',
            ),
            'unique' => array(
                'rule' => 'isUnique',
                'message' => 'uuid must be unique',
                'on' => 'create',
            ),
        ),
        'name' => array(
            'notBlank' => array(
                'rule' => 'notBlank',
                'message' => 'name is required',
            ),
            'maxLength' => array(
                'rule' => array('maxLength', 255),
                'message' => 'name must be 255 characters or fewer',
            ),
        ),
        'org_id' => array(
            'rule' => 'naturalNumber',
            'message' => 'org_id is required and must be a natural number',
        ),
        'creator_user_id' => array(
            'rule' => 'naturalNumber',
            'message' => 'creator_user_id is required and must be a natural number',
        ),
        'distribution' => array(
            'rule' => array('inList', array('0', '1', 0, 1)),
            'message' => 'distribution must be 0 (org only) or 1 (community)',
        ),
        'active' => array(
            'rule' => 'boolean',
            'message' => 'active must be 0 or 1',
        ),
        'exposed' => array(
            'rule' => 'boolean',
            'message' => 'exposed must be 0 or 1',
        ),
        'version' => array(
            'rule' => 'naturalNumber',
            'message' => 'version must be a positive integer',
        ),
        'definition' => array(
            'rule' => 'notBlank',
            'message' => 'definition is required',
        ),
    );

    public function beforeValidate($options = array())
    {
        $alias = $this->alias;
        if (!isset($this->data[$alias])) {
            return true;
        }
        $row = &$this->data[$alias];

        if (empty($row['uuid'])) {
            $row['uuid'] = CakeText::uuid();
        } else {
            $row['uuid'] = strtolower($row['uuid']);
        }

        $now = date('Y-m-d H:i:s');
        if (empty($this->id)) {
            if (empty($row['created'])) {
                $row['created'] = $now;
            }
            if (empty($row['version'])) {
                $row['version'] = 1;
            }
        } else {
            if (!isset($row['version'])) {
                $existing = $this->find('first', array(
                    'conditions' => array($alias . '.id' => $this->id),
                    'recursive' => -1,
                    'fields' => array($alias . '.version'),
                ));
                $current = isset($existing[$alias]['version']) ? (int)$existing[$alias]['version'] : 1;
                $row['version'] = $current + 1;
            } else {
                $row['version'] = (int)$row['version'] + 1;
            }
        }
        $row['modified'] = $now;

        // Definition handling happens before CakePHP's $validate rules fire.
        // We run semantic validation on the array the caller passed and encode
        // to JSON so `notBlank` (and any downstream rule) sees a string.
        //
        // Anything that is not an array is refused outright. This used to fall
        // through: the check was `is_array()`, so a pre-encoded string skipped
        // validateDefinition() entirely and only had to satisfy `notBlank`,
        // which accepts any non-empty scalar. No caller in the tree passes
        // anything but an array - both builders POST a nested JSON object and
        // EventTemplateImporter rejects a non-object definition itself - so
        // there is nothing legitimate to preserve here.
        if (isset($row['definition'])) {
            if (!is_array($row['definition'])) {
                $this->validationErrors['definition'][] = 'definition must be an object';
                return false;
            }
            $errors = $this->validateDefinition($row['definition']);
            if (!empty($errors)) {
                foreach ($errors as $err) {
                    $this->validationErrors['definition'][] = $err;
                }
                return false;
            }
            $row['definition'] = JsonTool::encode($row['definition']);
        }

        return true;
    }

    public function afterSave($created, $options = array())
    {
        $alias = $this->alias;
        if (!isset($this->data[$alias]) || empty($this->id)) {
            return true;
        }

        $row = $this->data[$alias];
        $definition = null;
        if (isset($row['definition'])) {
            if (is_array($row['definition'])) {
                $definition = $row['definition'];
            } elseif (is_string($row['definition'])) {
                $decoded = JsonTool::decode($row['definition']);
                if (is_array($decoded)) {
                    $definition = $decoded;
                }
            }
        }

        if ($definition === null) {
            return true;
        }

        $this->EventTemplateObjectDependency->deleteAll(
            array('EventTemplateObjectDependency.event_template_id' => $this->id),
            false
        );

        $deps = $this->extractObjectDependencies($definition);
        foreach ($deps as $dep) {
            $dep['event_template_id'] = $this->id;
            $this->EventTemplateObjectDependency->create();
            if (!$this->EventTemplateObjectDependency->save($dep)) {
                throw new RuntimeException(
                    'Failed to write event-template object-dependency row: '
                    . JsonTool::encode($this->EventTemplateObjectDependency->validationErrors)
                );
            }
        }

        return true;
    }

    public function afterFind($results, $primary = false)
    {
        if (!is_array($results)) {
            return $results;
        }
        foreach ($results as &$row) {
            if (isset($row[$this->alias]['definition']) && is_string($row[$this->alias]['definition'])) {
                // A row stored before the beforeValidate guard can hold something
                // that is not JSON at all, and JsonTool::decode() throws on it.
                // Unguarded, that threw out of every find() on this model - which
                // 500s eventTemplates/index, an ACL ['*'] action, for every user
                // on the instance until an administrator repairs the row by hand.
                // Degrade to an empty definition instead: one template renders as
                // unusable and repairable, rather than the whole index being
                // unreachable. Valid JSON that decodes to a non-array is the same
                // kind of poison - consumers index into it - so it lands here too.
                try {
                    $decoded = JsonTool::decode($row[$this->alias]['definition']);
                } catch (Throwable $e) {
                    $decoded = null;
                }
                if (!is_array($decoded)) {
                    $this->log(sprintf(
                        'Event template %s holds a definition that is not a JSON object; ' .
                        'treating it as empty. The row needs repairing.',
                        isset($row[$this->alias]['id']) ? '#' . $row[$this->alias]['id'] : '(unknown id)'
                    ), LOG_ERR);
                    $decoded = array();
                }
                $row[$this->alias]['definition'] = $decoded;
            }
        }
        return $results;
    }

    /**
     * Wraps the save in a transaction so the parent row and the dependency
     * sidecar rebuild (in afterSave) either both commit or both roll back.
     */
    public function save($data = null, $validate = true, $fieldList = array())
    {
        $dataSource = $this->getDataSource();
        $transactionBegun = $dataSource->begin();

        try {
            $result = parent::save($data, $validate, $fieldList);
            if (!$result) {
                if ($transactionBegun) {
                    $dataSource->rollback();
                }
                return false;
            }
            if ($transactionBegun) {
                $dataSource->commit();
            }
            return $result;
        } catch (Exception $e) {
            if ($transactionBegun) {
                $dataSource->rollback();
            }
            throw $e;
        }
    }

    /**
     * Delegate to EventTemplateValidator (Phase 1.4), which runs structural
     * validation (against app/files/schemas/event-template-v1.schema.json)
     * and semantic validation (cross-element + DB-backed checks). Returns an
     * array of human-readable error strings; empty array means valid.
     */
    public function validateDefinition(array $definition)
    {
        App::uses('EventTemplateValidator', 'Tools');
        $validator = new EventTemplateValidator();
        return $validator->validate($definition);
    }

    /**
     * Walks the definition's structure and returns a deduplicated array of
     * {object_template_uuid, object_template_name, minimum_version} rows, one
     * per distinct object template referenced by the template.
     */
    public function extractObjectDependencies(array $definition)
    {
        if (!isset($definition['structure']) || !is_array($definition['structure'])) {
            return array();
        }

        $seen = array();
        $rows = array();
        foreach ($definition['structure'] as $element) {
            if (!is_array($element) || !isset($element['type']) || $element['type'] !== 'object_field') {
                continue;
            }
            $ot = isset($element['object_template']) && is_array($element['object_template'])
                ? $element['object_template']
                : array();
            $uuid = isset($ot['uuid']) ? strtolower((string)$ot['uuid']) : null;
            $name = isset($ot['name']) ? (string)$ot['name'] : null;
            $pinned = isset($ot['minimum_version']) ? (int)$ot['minimum_version'] : null;
            if ($uuid === null || $name === null || $pinned === null) {
                continue;
            }
            if (isset($seen[$uuid])) {
                if ($pinned > $rows[$seen[$uuid]]['minimum_version']) {
                    $rows[$seen[$uuid]]['minimum_version'] = $pinned;
                }
                continue;
            }
            $seen[$uuid] = count($rows);
            $rows[] = array(
                'object_template_uuid' => $uuid,
                'object_template_name' => $name,
                'minimum_version' => $pinned,
            );
        }
        return $rows;
    }

    /**
     * Path to the bundled library submodule. The library is checked in
     * via .gitmodules and shipped alongside other content submodules
     * (misp-objects, misp-galaxy, etc.). Each `templates/<slug>/definition.json`
     * is a self-contained event-template definition; see the library's
     * README + schema_event_template.json for the shape.
     */
    const LIBRARY_DIR = APP . 'files' . DS . 'misp-event-templates' . DS . 'templates';

    /**
     * Whether a structure element is something the reporter fills in.
     * Sections and text blocks lay the form out; an object reference is
     * added on its own.
     */
    public static function isFormField($element)
    {
        return is_array($element) && !empty($element['type'])
            && !in_array($element['type'], array('section', 'text_block', 'object_reference'), true);
    }

    /**
     * What a structure asks of the reporter: its sections, its fields and
     * how many of them are mandatory. Every count of a template's fields
     * reads it.
     *
     * @param array $structure
     * @return array sections, fields, mandatory
     */
    public static function shape(array $structure)
    {
        $shape = array('sections' => 0, 'fields' => 0, 'mandatory' => 0);
        foreach ($structure as $element) {
            if (is_array($element) && ($element['type'] ?? '') === 'section') {
                $shape['sections']++;
            } elseif (self::isFormField($element)) {
                $shape['fields']++;
                $shape['mandatory'] += empty($element['mandatory']) ? 0 : 1;
            }
        }
        return $shape;
    }

    /**
     * The event a definition creates, as a MISP-format body held in memory:
     * its defaults, one attribute per attribute or file field, one object
     * per object field and one report per report field. Values stay empty;
     * the body only carries what the event overview counts and names.
     *
     * The lead report is the one an instantiation writes, its filled values
     * standing in as what each field takes.
     *
     * @param array $definition
     * @param array $template the EventTemplate row: name, uuid, version
     * @return array Event row with Tag, Attribute, Object (each carrying its
     *               ObjectReference), EventReport and ObjectReference (field
     *               labels on both ends)
     */
    public function previewEvent(array $definition, array $template = array())
    {
        $defaults = isset($definition['event_defaults']) && is_array($definition['event_defaults'])
            ? $definition['event_defaults']
            : array();
        $structure = isset($definition['structure']) && is_array($definition['structure'])
            ? $definition['structure']
            : array();
        $types = ClassRegistry::init('MispAttribute')->typeDefinitions;

        $tagNames = array();
        foreach ((array)(isset($defaults['tags']) ? $defaults['tags'] : array()) as $tag) {
            $name = is_array($tag) ? (string)(isset($tag['name']) ? $tag['name'] : '') : (string)$tag;
            if ($name !== '') {
                $tagNames[] = $name;
            }
        }
        $clusters = isset($defaults['galaxy_clusters']) ? (array)$defaults['galaxy_clusters'] : array();
        foreach ($clusters as $cluster) {
            if (!empty($cluster['galaxy_type']) && !empty($cluster['value'])) {
                $tagNames[] = sprintf('misp-galaxy:%s="%s"', $cluster['galaxy_type'], $cluster['value']);
            }
        }
        $colours = empty($tagNames) ? array() : ClassRegistry::init('Tag')->find('list', array(
            'recursive' => -1,
            'conditions' => array('Tag.name' => $tagNames),
            'fields' => array('Tag.name', 'Tag.colour'),
        ));
        $tags = array();
        foreach (array_unique($tagNames) as $name) {
            $tags[] = array('name' => $name, 'colour' => isset($colours[$name]) ? $colours[$name] : null);
        }

        $attribute = function ($type, $category, array $el) use ($types) {
            $known = isset($types[$type]) ? $types[$type] : array();
            return array(
                'type' => $type,
                'category' => $category !== '' ? $category
                    : (isset($known['default_category']) ? $known['default_category'] : ''),
                'to_ids' => isset($el['misp']['to_ids'])
                    ? (int)(bool)$el['misp']['to_ids']
                    : (int)!empty($known['to_ids']),
                'distribution' => 5,
                'value' => '',
                'comment' => isset($el['label']) ? (string)$el['label'] : '',
            );
        };
        $labels = array();
        $attributes = array();
        $objects = array();
        $reports = array();
        $references = array();
        foreach ($structure as $el) {
            if (!is_array($el) || empty($el['type'])) {
                continue;
            }
            $label = isset($el['label']) ? (string)$el['label'] : '';
            if (!empty($el['id'])) {
                $labels[$el['id']] = $label;
            }
            switch ($el['type']) {
                case 'attribute_field':
                    if (!empty($el['misp']['type'])) {
                        $attributes[] = $attribute(
                            (string)$el['misp']['type'],
                            (string)(isset($el['misp']['category']) ? $el['misp']['category'] : ''),
                            $el
                        );
                    }
                    break;
                case 'file_field':
                    $as = isset($el['as']) && $el['as'] === 'malware-sample' ? 'malware-sample' : 'attachment';
                    $attributes[] = $attribute($as, '', $el);
                    break;
                case 'object_field':
                    $objects[$el['id']] = array(
                        'uuid' => CakeText::uuid(),
                        'name' => isset($el['object_template']['name']) ? (string)$el['object_template']['name'] : '',
                        'template_uuid' => isset($el['object_template']['uuid']) ? (string)$el['object_template']['uuid'] : '',
                        'comment' => $label,
                        'distribution' => 5,
                        'mandatory' => !empty($el['mandatory']),
                        'repeatable' => !empty($el['repeatable']),
                        'Attribute' => array(),
                        'ObjectReference' => array(),
                    );
                    break;
                case 'event_report':
                    $reports[] = array(
                        'name' => $label,
                        'content' => isset($el['default_content']) ? (string)$el['default_content'] : '',
                    );
                    break;
                case 'object_reference':
                    $references[] = array(
                        'from' => isset($el['from']) ? (string)$el['from'] : '',
                        'to' => isset($el['to']) ? (string)$el['to'] : '',
                        'relationship_type' => isset($el['relationship_type']) ? (string)$el['relationship_type'] : '',
                    );
                    break;
            }
        }
        foreach ($references as &$reference) {
            if (isset($objects[$reference['from']], $objects[$reference['to']])) {
                $objects[$reference['from']]['ObjectReference'][] = array(
                    'uuid' => CakeText::uuid(),
                    'object_uuid' => $objects[$reference['from']]['uuid'],
                    'referenced_uuid' => $objects[$reference['to']]['uuid'],
                    'referenced_type' => 1,
                    'relationship_type' => $reference['relationship_type'],
                    'comment' => '',
                );
            }
            $reference['from'] = isset($labels[$reference['from']]) ? $labels[$reference['from']] : $reference['from'];
            $reference['to'] = isset($labels[$reference['to']]) ? $labels[$reference['to']] : $reference['to'];
        }
        unset($reference);
        $objects = array_values($objects);
        $templateUuids = array_filter(array_column($objects, 'template_uuid'));
        $metaCategories = empty($templateUuids) ? array() : ClassRegistry::init('ObjectTemplate')->find('list', array(
            'recursive' => -1,
            'conditions' => array('ObjectTemplate.uuid' => $templateUuids),
            'fields' => array('ObjectTemplate.uuid', 'ObjectTemplate.meta-category'),
        ));
        foreach ($objects as &$object) {
            $object['meta-category'] = isset($metaCategories[$object['template_uuid']])
                ? $metaCategories[$object['template_uuid']]
                : '';
        }
        unset($object);

        if (!empty($template['name'])) {
            array_unshift($reports, $this->previewInstantiationReport($definition, $template));
        }

        $threatLevel = Configure::read('MISP.default_event_threat_level');
        return array(
            'info' => isset($defaults['info_template'])
                ? (string)$defaults['info_template']
                : (string)(isset($definition['name']) ? $definition['name'] : ''),
            'date' => date('Y-m-d'),
            'distribution' => isset($defaults['distribution'])
                ? (int)$defaults['distribution']
                : (int)Configure::read('MISP.default_event_distribution'),
            'sharing_group_id' => isset($defaults['sharing_group_id']) ? (int)$defaults['sharing_group_id'] : 0,
            'analysis' => isset($defaults['analysis']) ? (int)$defaults['analysis'] : 0,
            'threat_level_id' => isset($defaults['threat_level_id'])
                ? (int)$defaults['threat_level_id']
                : ($threatLevel ? (int)$threatLevel : 4),
            'published' => false,
            'Tag' => $tags,
            'Attribute' => $attributes,
            'Object' => $objects,
            'EventReport' => $reports,
            'ObjectReference' => $references,
        );
    }

    /**
     * The report an instantiation writes (EventTemplateInstantiator), each
     * field's value replaced by what the field takes.
     *
     * @param array $definition
     * @param array $template name, uuid, version
     * @return array name, content
     */
    private function previewInstantiationReport(array $definition, array $template)
    {
        App::uses('EventTemplateInstantiator', 'Tools');
        $name = (string)$template['name'];
        $version = isset($template['version']) ? (int)$template['version'] : 0;
        $bullets = array();
        $first = function ($list, $fallback) {
            return is_array($list) && !empty($list) ? (string)reset($list) : $fallback;
        };
        foreach ((array)(isset($definition['structure']) ? $definition['structure'] : array()) as $el) {
            if (!is_array($el) || empty($el['type'])) {
                continue;
            }
            switch ($el['type']) {
                case 'attribute_field':
                    $takes = __('%s value', isset($el['misp']['type']) ? $el['misp']['type'] : __('attribute'));
                    break;
                case 'object_field':
                    $relations = array_slice(array_filter(array_column(
                        isset($el['relations']) ? (array)$el['relations'] : array(),
                        'object_relation'
                    )), 0, 3);
                    $takes = __('%s object', isset($el['object_template']['name']) ? $el['object_template']['name'] : '')
                        . (empty($relations) ? '' : ': ' . implode(', ', $relations) . '…');
                    break;
                case 'tag_field':
                    $takes = __('%s tag', $first(isset($el['restrict_taxonomies']) ? $el['restrict_taxonomies'] : null, __('any')));
                    break;
                case 'galaxy_field':
                    $takes = __('%s cluster', $first(isset($el['restrict_galaxy_types']) ? $el['restrict_galaxy_types'] : null, __('galaxy')));
                    break;
                case 'file_field':
                    $takes = __('file name');
                    break;
                default:
                    continue 2;
            }
            $bullets[] = sprintf(
                '- **%s**: _%s_%s',
                isset($el['label']) ? $el['label'] : $el['id'],
                str_replace('_', '\\_', $takes),
                empty($el['mandatory']) ? ' · ' . __('optional') : ''
            );
        }
        return array(
            'name' => EventTemplateInstantiator::summaryReportName($name, $version),
            'content' => EventTemplateInstantiator::summaryIntro(
                $name,
                isset($template['uuid']) ? (string)$template['uuid'] : '',
                $version,
                gmdate('c')
            ) . (empty($bullets) ? "_(no fields were filled)_\n" : implode("\n", $bullets) . "\n"),
        );
    }

    /**
     * Sharing group ids only mean something on the instance that wrote the
     * definition, so one brought in from elsewhere distributes to the org.
     *
     * @param array $definition
     * @return array
     */
    public function withoutSharingGroup(array $definition)
    {
        if (empty($definition['event_defaults'])
            || !is_array($definition['event_defaults'])
        ) {
            return $definition;
        }
        $defaults = &$definition['event_defaults'];
        if (isset($defaults['distribution'])
            && (int)$defaults['distribution'] === 4
        ) {
            $defaults['distribution'] = 0;
        }
        if (array_key_exists('sharing_group_id', $defaults)) {
            $defaults['sharing_group_id'] = null;
        }
        unset($defaults);
        return $definition;
    }

    /**
     * Walk the bundled misp-event-templates submodule and reconcile its
     * contents with this instance's `event_templates` table. Each on-disk
     * `definition.json` is parsed, validated against the v1 schema +
     * semantic checks, and routed to one of four outcomes per PRD §5.3:
     *
     *   - install        — uuid not present locally → insert with
     *                      misp_default = 1, active = 0, distribution = 1.
     *   - updated        — present locally with misp_default = 1 AND
     *                      content differs from the library version →
     *                      overwrite, preserving id and ownership.
     *   - skipped_current — present locally with misp_default = 1 but
     *                      content already matches the library version
     *                      → no-op.
     *   - skipped_forked — present locally with misp_default = 0 →
     *                      operator has explicitly forked this row;
     *                      library updates leave it alone
     *                      (PRD §5.3 / §15.3).
     *
     * Failures (parse errors, schema validation, save failures) land
     * under `failed` with a message and the offending file path.
     *
     * Site-admin gating is the controller's responsibility — this model
     * method is permission-agnostic. The importing user is recorded as
     * the row's creator_user_id / org_id on every install.
     *
     * @param array $user CakePHP Auth user shape (id, org_id, …)
     * @return array {
     *     installed: array<int, array{slug,uuid,name,id}>,
     *     updated: array<int, array{slug,uuid,name,id}>,
     *     skipped_current: array<int, array{slug,uuid,name,id}>,
     *     skipped_forked: array<int, array{slug,uuid,name,id}>,
     *     failed: array<int, array{slug,error}>,
     *   }
     */
    public function updateFromLibrary(array $user)
    {
        $summary = array(
            'installed' => array(),
            'updated' => array(),
            'skipped_current' => array(),
            'skipped_forked' => array(),
            'failed' => array(),
        );

        if (!is_dir(self::LIBRARY_DIR)) {
            $summary['failed'][] = array(
                'slug' => null,
                'error' => sprintf(
                    'Library path %s does not exist. Run `git submodule update --init app/files/misp-event-templates`.',
                    self::LIBRARY_DIR
                ),
            );
            return $summary;
        }

        $folder = new Folder(self::LIBRARY_DIR);
        list($subdirs,) = $folder->read(true, false, true);
        if (empty($subdirs)) {
            return $summary;
        }

        $validator = new EventTemplateValidator();

        foreach ($subdirs as $dir) {
            $slug = basename($dir);
            $path = $dir . DS . 'definition.json';
            if (!file_exists($path)) {
                $summary['failed'][] = array(
                    'slug' => $slug,
                    'error' => 'definition.json missing in template directory',
                );
                continue;
            }

            $raw = @file_get_contents($path);
            if ($raw === false) {
                $summary['failed'][] = array(
                    'slug' => $slug,
                    'error' => 'cannot read definition.json',
                );
                continue;
            }

            $definition = json_decode($raw, true);
            if (!is_array($definition)) {
                $summary['failed'][] = array(
                    'slug' => $slug,
                    'error' => 'definition.json is not valid JSON',
                );
                continue;
            }

            $errs = $validator->validate($definition);
            if (!empty($errs)) {
                $summary['failed'][] = array(
                    'slug' => $slug,
                    'error' => 'schema/semantic validation failed: ' . implode('; ', $errs),
                );
                continue;
            }
            $definition = $this->withoutSharingGroup($definition);

            $libraryUuid = isset($definition['uuid']) ? strtolower((string)$definition['uuid']) : '';
            if ($libraryUuid === '') {
                $summary['failed'][] = array(
                    'slug' => $slug,
                    'error' => 'definition.json has no uuid',
                );
                continue;
            }

            $existing = $this->find('first', array(
                'recursive' => -1,
                'conditions' => array('EventTemplate.uuid' => $libraryUuid),
            ));

            $libraryName = isset($definition['name']) ? (string)$definition['name'] : '';

            if (empty($existing)) {
                // INSTALL — fresh row, library-managed, inactive by default.
                $row = array(
                    'uuid' => $libraryUuid,
                    'name' => $libraryName,
                    'description' => isset($definition['description']) ? $definition['description'] : null,
                    'org_id' => isset($user['org_id']) ? (int)$user['org_id'] : 0,
                    'creator_user_id' => isset($user['id']) ? (int)$user['id'] : 0,
                    'distribution' => 1,
                    'active' => 0,
                    'misp_default' => 1,
                    // Library-installed templates are never exposed to
                    // Draugnet by default; exposing is an explicit operator
                    // opt-in. Library refreshes (the UPDATE path below) omit
                    // `exposed` so an operator's choice is preserved.
                    'exposed' => 0,
                    'definition' => $definition,
                );
                $this->create();
                $ok = $this->save(array('EventTemplate' => $row));
                if (!$ok) {
                    $summary['failed'][] = array(
                        'slug' => $slug,
                        'error' => 'install save failed: '
                            . $this->__flattenValidationErrors($this->validationErrors),
                    );
                    continue;
                }
                $summary['installed'][] = array(
                    'slug' => $slug,
                    'uuid' => $libraryUuid,
                    'name' => $libraryName,
                    'id' => (int)$this->id,
                );
                continue;
            }

            // Existing row.
            if ((int)$existing['EventTemplate']['misp_default'] !== 1) {
                // SKIPPED_FORKED — operator has flipped default to 0.
                $summary['skipped_forked'][] = array(
                    'slug' => $slug,
                    'uuid' => $libraryUuid,
                    'name' => $libraryName,
                    'id' => (int)$existing['EventTemplate']['id'],
                );
                continue;
            }

            // default = 1 → eligible for update. Compare content to skip
            // no-op overwrites. Comparison is on the schema-relevant
            // bits of the definition only — name and description are
            // also part of the contract.
            $existingDefinition = $existing['EventTemplate']['definition'];
            if (is_string($existingDefinition)) {
                $existingDefinition = json_decode($existingDefinition, true);
            }
            $sameDefinition = $this->__definitionsEqual(
                is_array($existingDefinition) ? $existingDefinition : array(),
                $definition
            );
            $sameMeta = (
                ((string)$existing['EventTemplate']['name']) === $libraryName
                && (string)($existing['EventTemplate']['description'] ?? '')
                    === (string)($definition['description'] ?? '')
            );
            if ($sameDefinition && $sameMeta) {
                $summary['skipped_current'][] = array(
                    'slug' => $slug,
                    'uuid' => $libraryUuid,
                    'name' => $libraryName,
                    'id' => (int)$existing['EventTemplate']['id'],
                );
                continue;
            }

            // UPDATED — overwrite preserving id, ownership, active flag.
            $row = array(
                'id' => (int)$existing['EventTemplate']['id'],
                'uuid' => $libraryUuid,
                'name' => $libraryName,
                'description' => isset($definition['description']) ? $definition['description'] : null,
                'distribution' => isset($existing['EventTemplate']['distribution'])
                    ? (int)$existing['EventTemplate']['distribution']
                    : 1,
                'active' => isset($existing['EventTemplate']['active'])
                    ? (int)$existing['EventTemplate']['active']
                    : 0,
                'misp_default' => 1,
                'definition' => $definition,
            );
            $this->id = (int)$existing['EventTemplate']['id'];
            $ok = $this->save(array('EventTemplate' => $row));
            if (!$ok) {
                $summary['failed'][] = array(
                    'slug' => $slug,
                    'error' => 'update save failed: '
                        . $this->__flattenValidationErrors($this->validationErrors),
                );
                continue;
            }
            $summary['updated'][] = array(
                'slug' => $slug,
                'uuid' => $libraryUuid,
                'name' => $libraryName,
                'id' => (int)$existing['EventTemplate']['id'],
            );
        }

        return $summary;
    }

    /**
     * Deep-equal two decoded template definitions. Used by
     * updateFromLibrary to skip no-op overwrites in the summary.
     * Order-sensitive on arrays (which is correct for `structure[]`)
     * and order-insensitive on object keys via canonical JSON encode.
     */
    private function __definitionsEqual(array $a, array $b)
    {
        $canon = function ($v) use (&$canon) {
            if (is_array($v)) {
                if (array_keys($v) === range(0, count($v) - 1)) {
                    return array_map($canon, $v);
                }
                ksort($v);
                $out = array();
                foreach ($v as $k => $vv) {
                    $out[$k] = $canon($vv);
                }
                return $out;
            }
            return $v;
        };
        return json_encode($canon($a)) === json_encode($canon($b));
    }

    /**
     * Auto-populate the event_templates table from the bundled
     * misp-event-templates submodule when it's currently empty.
     * Mirrors ObjectTemplate::populateIfEmpty() — same pattern,
     * same name. Site-admin gating is the controller's responsibility.
     *
     * Returns the loader's summary if a populate ran, or null if
     * the table was non-empty (no work done).
     *
     * @param array $user CakePHP Auth user (id + org_id)
     * @return array|null
     */
    public function populateIfEmpty(array $user)
    {
        if ($this->hasAny()) {
            return null;
        }
        return $this->updateFromLibrary($user);
    }

    private function __flattenValidationErrors($validationErrors)
    {
        if (!is_array($validationErrors) || empty($validationErrors)) {
            return '(no detail)';
        }
        $out = array();
        foreach ($validationErrors as $field => $msgs) {
            if (is_array($msgs)) {
                foreach ($msgs as $m) {
                    $out[] = sprintf('%s: %s', $field, (string)$m);
                }
            } else {
                $out[] = sprintf('%s: %s', $field, (string)$msgs);
            }
        }
        return implode('; ', $out);
    }

}
