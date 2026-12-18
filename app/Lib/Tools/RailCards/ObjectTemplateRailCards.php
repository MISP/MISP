<?php
App::uses('LazyRailCards', 'Tools/RailCards');

/**
 * Rail cards for an object template. $template is ['ObjectTemplate' => [...]]
 * as ObjectTemplatesController::view loads it.
 */
class ObjectTemplateRailCards extends LazyRailCards
{
    const USAGE_LIMIT = 10;
    // Attribute fill is counted on the latest objects only: one template can
    // back millions of them
    const USAGE_SAMPLE = 1000;

    private $elements = [];

    protected function railCardUrl()
    {
        return '/object_templates/railCard/';
    }

    protected function lazyCards()
    {
        return [
            'template-usage' => ['list', __('Most used'), 'fas fa-ranking-star', 'usage'],
        ];
    }

    /**
     * The template's attributes filled on the most objects the user can see
     * (ObjectTemplates/Rail/usage), and those objects by template version.
     *
     * @param array $user
     * @param array $template
     * @return array
     */
    public function usage(array $user, array $template)
    {
        $Object = ClassRegistry::init('MispObject');
        $conditions = [
            'Object.template_uuid' => $template['ObjectTemplate']['uuid'],
            'Object.deleted' => 0,
        ];
        $acl = $Object->buildConditions($user);
        if (!empty($acl)) {
            $conditions['AND'][] = $acl;
        }
        $query = [
            'recursive' => -1,
            'conditions' => $conditions,
        ];
        if (!empty($acl)) {
            // A join, not contain: contain adds Event.id to the grouped selects
            $query['joins'] = [[
                'table' => 'events',
                'alias' => 'Event',
                'type' => 'INNER',
                'conditions' => ['Event.id = Object.event_id'],
            ]];
        }
        $byVersion = $Object->find('all', $query + [
            'fields' => ['Object.template_version', 'COUNT(Object.id) AS object_count'],
            'group' => ['Object.template_version'],
        ]);
        $totals = $Object->find('first', $query + [
            'fields' => ['COUNT(DISTINCT Object.event_id) AS event_count', 'MAX(Object.timestamp) AS last_ts'],
        ]);

        $installed = (int)$template['ObjectTemplate']['version'];
        $current = $older = $newer = 0;
        foreach ($byVersion as $row) {
            $version = (int)$row['Object']['template_version'];
            $count = (int)$row[0]['object_count'];
            if ($version === $installed) {
                $current += $count;
            } else if ($version < $installed) {
                $older += $count;
            } else {
                $newer += $count;
            }
        }
        $total = $current + $older + $newer;
        $versions = [
            ['label' => __('Installed version (v%s)', $installed), 'count' => $current, 'tone' => 'ok'],
            ['label' => __('Older versions'), 'count' => $older, 'tone' => 'warn'],
            ['label' => __('Newer than installed'), 'count' => $newer, 'tone' => 'info'],
        ];

        $elements = $this->elements((int)$template['ObjectTemplate']['id']);
        $sample = [];
        $filled = [];
        if ($total) {
            $sample = array_map('intval', array_column(array_column($Object->find('all', $query + [
                'fields' => ['Object.id'],
                'order' => ['Object.id' => 'DESC'],
                'limit' => self::USAGE_SAMPLE,
            ]), 'Object'), 'id'));
            $filled = $this->filledRelations($user, $sample);
        }
        $rows = [];
        foreach ($elements as $element) {
            $relation = $element['object_relation'];
            if (!empty($filled[$relation])) {
                $rows[] = [
                    'relation' => $relation,
                    'type' => $element['type'],
                    'description' => (string)$element['description'],
                    'count' => $filled[$relation],
                ];
            }
        }
        usort($rows, function ($a, $b) {
            return $b['count'] <=> $a['count'];
        });

        list(, $title, $icon) = $this->head('template-usage');
        return RailCard::element(
            'template-usage',
            $title,
            $icon,
            'ObjectTemplates/Rail/usage',
            [
                'attributes' => count($elements),
                'inUse' => count($rows),
                'objects' => $total,
                'sampled' => count($sample),
                'events' => (int)($totals[0]['event_count'] ?? 0),
                'rows' => array_slice($rows, 0, self::USAGE_LIMIT),
                'versions' => $versions,
                'last' => RailCard::last($totals[0]['last_ts'] ?? null, __('Last used')),
            ],
            $total === 0,
            ['empty' => __('No object uses this template yet.'), 'lazy' => true]
        );
    }

    /**
     * How many of the objects each relation is filled on, counting only the
     * attributes the user can see.
     *
     * @param array $user
     * @param int[] $objectIds objects the user can see
     * @return array relation => object count
     */
    private function filledRelations(array $user, array $objectIds)
    {
        if (empty($objectIds)) {
            return [];
        }
        $Attribute = ClassRegistry::init('MispAttribute');
        $query = [
            'recursive' => -1,
            'conditions' => [
                'Attribute.object_id' => $objectIds,
                'Attribute.deleted' => 0,
            ],
            'fields' => ['Attribute.object_relation', 'COUNT(DISTINCT Attribute.object_id) AS object_count'],
            'group' => ['Attribute.object_relation'],
            'order' => [],
        ];
        $acl = $Attribute->buildConditions($user);
        if (!empty($acl)) {
            $query['conditions']['AND'][] = $acl;
            $query['joins'] = [
                [
                    'table' => 'events',
                    'alias' => 'Event',
                    'type' => 'INNER',
                    'conditions' => ['Event.id = Attribute.event_id'],
                ],
                [
                    'table' => 'objects',
                    'alias' => 'Object',
                    'type' => 'INNER',
                    'conditions' => ['Object.id = Attribute.object_id'],
                ],
            ];
        }
        $filled = [];
        foreach ($Attribute->find('all', $query) as $row) {
            $filled[$row['Attribute']['object_relation']] = (int)$row[0]['object_count'];
        }
        return $filled;
    }

    /**
     * The template's attributes (ObjectTemplates/Rail/composition): how many
     * an object needs, their types, and each of them, the ones it needs first.
     *
     * @param array $template
     * @return array
     */
    public function composition(array $template)
    {
        $requirements = $template['ObjectTemplate']['requirements'] ?? [];
        $required = array_flip((array)($requirements['required'] ?? []));
        $oneOf = array_flip((array)($requirements['requiredOneOf'] ?? []));
        $order = ['required' => 0, 'oneof' => 1, 'optional' => 2];

        $need = ['required' => 0, 'oneof' => 0, 'optional' => 0];
        $types = [];
        $multiple = $noCorrelation = 0;
        $rows = [];
        foreach ($this->elements((int)$template['ObjectTemplate']['id']) as $i => $e) {
            $relation = $e['object_relation'];
            if (isset($required[$relation])) {
                $level = 'required';
            } else if (isset($oneOf[$relation])) {
                $level = 'oneof';
            } else {
                $level = 'optional';
            }
            $need[$level]++;
            $types[$e['type']] = ($types[$e['type']] ?? 0) + 1;
            $multiple += $e['multiple'] ? 1 : 0;
            $noCorrelation += $e['disable_correlation'] ? 1 : 0;
            $rows[] = [
                'relation' => $relation,
                'type' => $e['type'],
                'description' => (string)$e['description'],
                'need' => $level,
                'multiple' => (bool)$e['multiple'],
                'noCorrelation' => (bool)$e['disable_correlation'],
                'rank' => [$order[$level], $i],
            ];
        }
        usort($rows, function ($a, $b) {
            return $a['rank'] <=> $b['rank'];
        });
        arsort($types);
        $total = count($rows);
        return RailCard::element(
            'template-composition',
            __('Composition'),
            'fas fa-cubes',
            'ObjectTemplates/Rail/composition',
            [
                'total' => $total,
                'need' => $need,
                'types' => $types,
                'multiple' => $multiple,
                'noCorrelation' => $noCorrelation,
                'elements' => $rows,
            ],
            $total === 0,
            [
                'link' => ['label' => __('Elements'), 'href' => '#tab-elements'],
                'empty' => __('This template defines no attributes.'),
            ]
        );
    }

    /**
     * The template's attributes in the order its form offers them.
     *
     * @param int $templateId
     * @return array
     */
    private function elements($templateId)
    {
        if (!isset($this->elements[$templateId])) {
            $this->elements[$templateId] = array_column(ClassRegistry::init('ObjectTemplateElement')->find('all', [
                'recursive' => -1,
                'conditions' => ['ObjectTemplateElement.object_template_id' => $templateId],
                'fields' => ['object_relation', 'type', 'multiple', 'disable_correlation', 'description', 'ui-priority'],
                'order' => ['ObjectTemplateElement.ui-priority DESC', 'ObjectTemplateElement.object_relation'],
            ]), 'ObjectTemplateElement');
        }
        return $this->elements[$templateId];
    }
}
