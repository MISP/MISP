<?php

/**
 * The records of one event an analyst can review, with their organisation's
 * review state. Objects stand for their attributes, which are not queued.
 *
 * The queue is the list of sources in a fixed order, each sorted by id.
 * Everything is counted and paged in SQL: an event can hold 10^6 records.
 */
class EventReviewQueue
{
    const KINDS = ['Event', 'EventReport', 'Object', 'Attribute', 'Note'];
    const PAGE_SIZE = 8;
    const MAX_FIELDS = 200;

    /** @var array */
    private $user;

    /** @var array the Event fields: id, uuid and org_id at least */
    private $event;

    /** @var array q, type (of attribute), object (name) */
    private $filters;

    /** @var array|null */
    private $sources;

    /**
     * @param array $user whose access and organisation apply
     * @param array $event an event that user can see
     * @param array $filters
     */
    public function __construct(array $user, array $event, array $filters = [])
    {
        $this->user = $user;
        $this->event = $event;
        $this->filters = array_filter(array_map(function ($value) {
            return is_string($value) ? trim($value) : '';
        }, array_intersect_key($filters, ['q' => 1, 'type' => 1, 'object' => 1])), 'strlen');
    }

    /**
     * @return array source => ['total' => int, 'reviewed' => int]
     */
    public function counts(): array
    {
        $counts = [];
        foreach ($this->sources() as $name => $source) {
            $row = $source['filter'] === null ? null : $source['model']->find('first', $this->query($source, [
                'fields' => ['COUNT(*) AS total', 'SUM(' . $this->fresh($source) . ') AS reviewed'],
                'conditions' => $source['filter'],
                'callbacks' => 'before',
                'order' => false,
            ]));
            $counts[$name] = [
                'total' => (int)($row[0]['total'] ?? 0),
                'reviewed' => (int)($row[0]['reviewed'] ?? 0),
            ];
        }
        return $counts;
    }

    /**
     * @param array $counts as counts() returns them
     * @return array kind => ['pending' => int, 'reviewed' => int, 'all' => int]
     */
    public function totals(array $counts): array
    {
        $totals = [];
        foreach ($counts as $name => $count) {
            foreach (['', $this->sources()[$name]['kind']] as $kind) {
                $totals[$kind] = $totals[$kind] ?? ['pending' => 0, 'reviewed' => 0, 'all' => 0];
                $totals[$kind]['pending'] += $count['total'] - $count['reviewed'];
                $totals[$kind]['reviewed'] += $count['reviewed'];
                $totals[$kind]['all'] += $count['total'];
            }
        }
        return $totals;
    }

    /**
     * @param array $counts as counts() returns them
     * @param string $kind '' for every kind
     * @param string $status pending, reviewed or all
     * @param int $page from 1; one past the end gives the last page
     * @return array ['rows' => array, 'page' => int, 'pages' => int, 'total' => int]
     */
    public function page(array $counts, string $kind, string $status, int $page): array
    {
        $sizes = [];
        foreach ($this->sources() as $name => $source) {
            if ($kind === '' || $kind === $source['kind']) {
                $count = $counts[$name];
                $sizes[$name] = $status === 'all' ? $count['total']
                    : ($status === 'reviewed' ? $count['reviewed'] : $count['total'] - $count['reviewed']);
            }
        }
        $total = array_sum($sizes);
        $pages = (int)ceil($total / self::PAGE_SIZE);
        $page = max(1, min($page, $pages));
        $offset = ($page - 1) * self::PAGE_SIZE;
        $rows = [];
        foreach ($sizes as $name => $size) {
            $missing = self::PAGE_SIZE - count($rows);
            if ($missing > 0 && $offset < $size) {
                $rows = array_merge($rows, $this->fetch($name, [
                    'conditions' => $this->narrowed($name, $status),
                    'limit' => $missing,
                    'offset' => $offset,
                ]));
            }
            $offset = max(0, $offset - $size);
        }
        return ['rows' => $this->label($rows), 'page' => $page, 'pages' => $pages, 'total' => $total];
    }

    /**
     * The first pending record after a given one, starting over at the end.
     *
     * @param string $kind '' for every kind
     * @param array|null $after a record as find() returns it
     * @return array|null
     */
    public function nextPending(string $kind = '', ?array $after = null): ?array
    {
        $steps = [];
        $names = array_keys($this->sources());
        $position = $after === null ? false : array_search($after['source'], $names, true);
        if ($position === false) {
            $steps = array_fill_keys($names, []);
            $steps = array_map(null, array_keys($steps), $steps);
        } else {
            $id = $this->sources()[$after['source']]['alias'] . '.id';
            $steps[] = [$after['source'], [$id . ' >' => $after['queueId']]];
            foreach (array_merge(array_slice($names, $position + 1), array_slice($names, 0, $position)) as $name) {
                $steps[] = [$name, []];
            }
            $steps[] = [$after['source'], [$id . ' <' => $after['queueId']]];
        }
        foreach ($steps as list($name, $conditions)) {
            $source = $this->sources()[$name];
            if ($source['filter'] === null || ($kind !== '' && $kind !== $source['kind'])) {
                continue;
            }
            $rows = $this->fetch($name, [
                'conditions' => array_merge($this->narrowed($name, 'pending'), [$conditions]),
                'limit' => 1,
            ]);
            if ($rows) {
                return $this->label($rows)[0];
            }
        }
        return null;
    }

    /**
     * A record of this event the user can see, queued or an object's attribute.
     *
     * @param string $uuid
     * @return array|null
     */
    public function find(string $uuid): ?array
    {
        return $this->findAll([$uuid])[$uuid] ?? null;
    }

    /**
     * @param string[] $uuids
     * @return array uuid => record
     */
    public function findAll(array $uuids): array
    {
        $found = [];
        if (!$uuids) {
            return $found;
        }
        foreach (array_merge(array_keys($this->sources()), ['Field']) as $name) {
            $source = $this->source($name);
            foreach ($this->fetch($name, ['conditions' => [$source['alias'] . '.uuid' => $uuids]]) as $row) {
                $found[$row['uuid']] = $row;
            }
            if (count($found) === count($uuids)) {
                break;
            }
        }
        return array_column($this->label(array_values($found)), null, 'uuid');
    }

    /**
     * The attributes of an object in this event.
     *
     * @param int $objectId
     * @return array
     */
    public function fields(int $objectId): array
    {
        return $this->label($this->fetch('Field', [
            'conditions' => ['Attribute.object_id' => $objectId],
            'limit' => self::MAX_FIELDS,
        ]));
    }

    /**
     * What the type filters can choose from.
     *
     * @return array ['type' => string[], 'object' => string[]]
     */
    public function choices(): array
    {
        $choices = [];
        foreach (['type' => ['Attribute', 'type'], 'object' => ['Object', 'name']] as $filter => list($name, $column)) {
            $source = $this->source($name);
            $values = [];
            // An attribute type offers the objects holding it too
            foreach ($filter === 'type' ? [$source, $this->source('Field')] : [$source] as $from) {
                $values = array_merge($values, $from['model']->find('column', [
                    'recursive' => -1,
                    'callbacks' => false,
                    'fields' => [$name . '.' . $column],
                    'conditions' => $from['conditions'],
                    'unique' => true,
                    'order' => false,
                ]));
            }
            $values = array_values(array_unique($values));
            natcasesort($values);
            $choices[$filter] = array_values($values);
        }
        return $choices;
    }

    private function sources(): array
    {
        if ($this->sources === null) {
            foreach (['Event', 'EventReport', 'Object', 'Attribute', 'NoteOnEvent', 'NoteOnEventReport', 'NoteOnObject', 'NoteOnAttribute'] as $name) {
                $this->sources[$name] = $this->source($name);
            }
        }
        return $this->sources;
    }

    /**
     * @param string $name
     * @return array model, alias, kind, fields, joins, conditions; stamp, the
     *               unix time the record last changed; filter, null when the
     *               filters leave nothing of it
     */
    private function source(string $name): array
    {
        $id = (int)$this->event['id'];
        if (strpos($name, 'NoteOn') === 0) {
            $parent = $this->source(substr($name, 6));
            $model = ClassRegistry::init('Note');
            $conditions = $parent['conditions'];
            if ($parent['alias'] === 'Attribute') {
                unset($conditions['Attribute.object_id']);
            }
            return [
                'model' => $model,
                'alias' => 'Note',
                'kind' => 'Note',
                'fields' => ['id', 'uuid', 'note', 'authors', 'modified', 'distribution', 'object_type', 'object_uuid'],
                'joins' => array_merge([[
                    'table' => $parent['model']->table,
                    'alias' => $parent['alias'],
                    'type' => 'INNER',
                    'conditions' => [$parent['alias'] . '.uuid = Note.object_uuid'],
                ]], $parent['joins']),
                'conditions' => ['Note.object_type' => $parent['kind'], $model->analystDataConditions($this->user), $conditions],
                'stamp' => null,
                'filter' => array_diff_key($this->filters, ['q' => 1]) ? null : $this->like('Note.note'),
            ];
        }
        $source = ['alias' => $name, 'kind' => $name, 'joins' => [], 'stamp' => $name . '.timestamp'];
        switch ($name) {
            case 'Event':
                return [
                    'model' => ClassRegistry::init('Event'),
                    'fields' => ['id', 'uuid', 'info'],
                    'conditions' => ['Event.id' => $id],
                    // Any change inside the event moves its timestamp
                    'stamp' => null,
                    'filter' => array_diff_key($this->filters, ['q' => 1]) ? null : $this->like('Event.info'),
                ] + $source;
            case 'EventReport':
                $model = ClassRegistry::init('EventReport');
                return [
                    'model' => $model,
                    'fields' => ['id', 'uuid', 'name', 'timestamp'],
                    'joins' => [[
                        'table' => 'events',
                        'alias' => 'Event',
                        'type' => 'INNER',
                        'conditions' => ['Event.id = EventReport.event_id'],
                    ]],
                    'conditions' => [
                        'EventReport.event_id' => $id,
                        'EventReport.deleted' => 0,
                        $model->buildACLConditions($this->user),
                    ],
                    'filter' => array_diff_key($this->filters, ['q' => 1]) ? null : $this->like('EventReport.name'),
                ] + $source;
            case 'Object':
                $model = ClassRegistry::init('MispObject');
                return [
                    'model' => $model,
                    'fields' => ['id', 'uuid', 'name', 'comment', 'timestamp'],
                    'conditions' => [
                        'Object.event_id' => $id,
                        'Object.deleted' => 0,
                        $model->buildConditionsInEvent($this->user, $this->event['org_id']),
                    ],
                    'filter' => $this->objectFilter($model),
                ] + $source;
        }
        $model = ClassRegistry::init('MispAttribute');
        $filter = $this->like('Attribute.value');
        if (isset($this->filters['type'])) {
            $filter['Attribute.type'] = $this->filters['type'];
        }
        return [
            'model' => $model,
            'alias' => 'Attribute',
            'kind' => 'Attribute',
            'fields' => ['id', 'uuid', 'type', 'category', 'value', 'comment', 'timestamp', 'object_id', 'object_relation'],
            'conditions' => [
                'Attribute.event_id' => $id,
                'Attribute.deleted' => 0,
                $name === 'Field' ? 'Attribute.object_id !=' : 'Attribute.object_id' => 0,
                $model->buildConditionsInEvent($this->user, $this->event['org_id']),
            ],
            'stamp' => 'Attribute.timestamp',
            'filter' => isset($this->filters['object']) ? null : $filter,
        ] + $source;
    }

    private function like(string $column): array
    {
        return isset($this->filters['q']) ? [$column . ' LIKE' => '%' . $this->filters['q'] . '%'] : [];
    }

    /**
     * An object matches by its own name or by an attribute the user can see.
     */
    private function objectFilter($model): array
    {
        $filter = [];
        if (isset($this->filters['object'])) {
            $filter['Object.name'] = $this->filters['object'];
        }
        $fields = $this->filters;
        unset($fields['object']);
        if ($fields) {
            $attribute = ClassRegistry::init('MispAttribute');
            $holding = function (array $conditions) use ($model, $attribute) {
                return $model->subQueryGenerator($attribute, [
                    'fields' => ['Attribute.object_id'],
                    'conditions' => array_merge($conditions, [
                        'Attribute.event_id' => (int)$this->event['id'],
                        'Attribute.deleted' => 0,
                        $attribute->buildConditionsInEvent($this->user, $this->event['org_id']),
                    ]),
                ], 'Object.id');
            };
            if (isset($fields['type'])) {
                $filter[] = $holding(['Attribute.type' => $fields['type']]);
            }
            if (isset($fields['q'])) {
                $filter[] = ['OR' => [$this->like('Object.name'), $holding($this->like('Attribute.value'))]];
            }
        }
        return $filter;
    }

    private function narrowed(string $name, string $status): array
    {
        $source = $this->sources()[$name];
        $conditions = [$source['filter']];
        if ($status !== 'all') {
            $conditions[] = $this->fresh($source) . ' = ' . ($status === 'reviewed' ? 1 : 0);
        }
        return $conditions;
    }

    /**
     * SQL giving 1 for a record reviewed since it last changed, 0 otherwise.
     */
    private function fresh(array $source): string
    {
        $db = $source['model']->getDataSource();
        $test = $source['stamp'] === null
            ? $db->name('Review.id') . ' IS NOT NULL'
            : $db->name('Review.created') . ' >= ' . $db->name($source['stamp']);
        return '(CASE WHEN ' . $test . ' THEN 1 ELSE 0 END)';
    }

    private function query(array $source, array $options): array
    {
        $options['conditions'] = [$source['conditions'], $options['conditions']];
        $options['recursive'] = -1;
        $options['joins'] = array_merge($source['joins'], [$this->reviewJoin('Review', $source['alias'])]);
        return $options;
    }

    private function reviewJoin(string $as, string $of): array
    {
        return [
            'table' => 'reviews',
            'alias' => $as,
            'type' => 'LEFT',
            'conditions' => [$as . '.uuid = ' . $of . '.uuid', $as . '.org_id' => (int)$this->user['org_id']],
        ];
    }

    private function fetch(string $name, array $options): array
    {
        $source = $this->source($name);
        $alias = $source['alias'];
        $fields = array_map(function ($field) use ($alias) {
            return $alias . '.' . $field;
        }, $source['fields']);
        $query = $this->query($source, $options + ['order' => [$alias . '.id' => 'ASC']]);
        if ($name === 'Field') {
            $query['joins'][] = [
                'table' => 'objects',
                'alias' => 'Parent',
                'type' => 'INNER',
                'conditions' => ['Parent.id = Attribute.object_id'],
            ];
            $query['joins'][] = $this->reviewJoin('ParentReview', 'Parent');
            $fields = array_merge($fields, ['Parent.uuid', 'Parent.name', 'ParentReview.created', 'ParentReview.user_id']);
        }
        $query['fields'] = array_merge($fields, ['Review.created', 'Review.user_id']);
        // An attribute's value is read in its callbacks
        $query['callbacks'] = $alias === 'Attribute';
        $rows = [];
        foreach ($source['model']->find('all', $query) as $row) {
            $rows[] = $this->record($name, $source, $row);
        }
        return $rows;
    }

    private function record(string $name, array $source, array $row): array
    {
        $data = $row[$source['alias']];
        $record = [
            'source' => $name === 'Field' ? 'Object' : $name,
            'kind' => $source['kind'],
            'id' => (int)$data['id'],
            'queueId' => (int)$data['id'],
            'uuid' => $data['uuid'],
            'data' => $data,
        ];
        $reviews = [$row['Review'] ?? []];
        if ($name === 'Field') {
            // "Next" from an attribute starts at its object
            $record['queueId'] = (int)$data['object_id'] - 1;
            $record['parent'] = ['uuid' => $row['Parent']['uuid'], 'name' => $row['Parent']['name'], 'id' => (int)$data['object_id']];
            $reviews[] = $row['ParentReview'] ?? [];
        }
        $changed = $source['stamp'] === null ? 0 : (int)$data['timestamp'];
        return $record + self::state($reviews, $changed);
    }

    /**
     * An attribute counts as reviewed through its own review or its object's.
     *
     * @param array $reviews the record's own first, then its object's
     * @param int $changed unix time of the record's last change
     * @return array reviewed; changed, when it was reviewed before that;
     *               viaObject; reviewer and reviewedAt of the review that counts
     */
    public static function state(array $reviews, int $changed): array
    {
        $state = ['reviewed' => false, 'changed' => false, 'viaObject' => false, 'reviewer' => null, 'reviewedAt' => null];
        foreach ($reviews as $i => $review) {
            if (empty($review['created'])) {
                continue;
            }
            $fresh = (int)$review['created'] >= $changed;
            if ($state['reviewedAt'] === null || ($fresh && !$state['reviewed'])) {
                $state = [
                    'reviewed' => $fresh,
                    'changed' => !$fresh,
                    'viaObject' => $i > 0,
                    'reviewer' => (int)$review['user_id'],
                    'reviewedAt' => (int)$review['created'],
                ];
            }
        }
        return $state;
    }

    /**
     * A one-line label per record; an object's includes its leading attribute.
     */
    private function label(array $rows): array
    {
        $objects = [];
        foreach ($rows as $row) {
            if ($row['kind'] === 'Object') {
                $objects[] = ['type' => 'Object', 'address' => $row['uuid']];
            }
        }
        $described = $objects ? ClassRegistry::init('Note')->describeTargets($this->user, $objects) : [];
        $columns = ['Event' => 'info', 'EventReport' => 'name', 'Object' => 'name', 'Attribute' => 'value', 'Note' => 'note'];
        foreach ($rows as &$row) {
            $label = (string)$row['data'][$columns[$row['kind']]];
            if ($row['kind'] === 'Object') {
                $headline = $described[$row['uuid']]['headline'] ?? null;
                $headline = is_array($headline) ? ($headline['value'] ?? '') : (string)$headline;
                $label = $headline === '' ? $label . ' #' . $row['id'] : $label . ' · ' . $headline;
            } elseif (isset($row['parent'])) {
                $label = $row['data']['object_relation'] . ' · ' . $label;
            }
            $row['label'] = mb_strimwidth($label, 0, 160, '…');
        }
        unset($row);
        return $rows;
    }
}
