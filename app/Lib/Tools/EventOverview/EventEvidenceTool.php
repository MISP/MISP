<?php

/**
 * Build a review queue over the visible records of one event and their direct Notes.
 * The selected record's discussion is the regular Analyst Data thread.
 */
class EventEvidenceTool
{
    public static function review(array $event, array $user, array $models, string $selected = '', bool $includeLinked = false): array
    {
        [$targets, $records] = self::records($event);
        $note = $models['Note'];
        $notes = self::rows($note, 'Note', $user, array_keys($targets), [
            'Note.uuid', 'Note.note', 'Note.authors', 'Note.modified', 'Note.distribution',
        ]);
        $direct = [];
        foreach ($notes as $item) {
            $parent = $item['object_uuid'];
            if (($targets[$parent]['type'] ?? null) === $item['object_type']
                && $item['object_type'] !== 'Note' && !isset($targets[$item['uuid']])) {
                $targets[$parent]['reviewed'] = true;
                $direct[] = $item['uuid'];
                $targets[$item['uuid']] = [
                    'type' => 'Note', 'label' => $item['note'], 'parent' => $parent,
                    'authors' => $item['authors'] ?? '', 'modified' => $item['modified'] ?? '',
                    'distribution' => $item['distribution'] ?? null, 'reviewed' => false,
                ];
            }
        }
        $eventUuid = $event['Event']['uuid'];
        if ($selected !== '' && !isset($targets[$selected])) {
            return [];
        }

        // Review is visible activity on the subject, never a stored approval.
        // Replies count on their direct Note. Being cited does not review the destination.
        foreach (['Note', 'Opinion', 'Relationship'] as $kind) {
            $subjects = $kind === 'Note' ? $direct : array_keys($targets);
            $fields = $kind === 'Relationship'
                ? ['Relationship.related_object_type', 'Relationship.related_object_uuid'] : [];
            foreach (self::rows($models[$kind], $kind, $user, $subjects, $fields) as $item) {
                $uuid = $item['object_uuid'];
                if (($targets[$uuid]['type'] ?? null) !== $item['object_type']) {
                    continue;
                }
                // A hidden or external endpoint must not affect the local queue.
                if ($kind === 'Relationship'
                    && ($targets[$item['related_object_uuid']]['type'] ?? null) !== $item['related_object_type']) {
                    continue;
                }
                $targets[$uuid]['reviewed'] = true;
            }
        }

        if ($selected === '') {
            $selected = $eventUuid;
            foreach ($targets as $uuid => $target) {
                if (!$target['reviewed']) {
                    $selected = $uuid;
                    break;
                }
            }
        }
        self::addContext($targets, $records[$selected] ?? [], $selected);
        $type = $targets[$selected]['type'];
        $thread = $note->fetchThreadForObject($user, $type, $selected);
        $linked = $includeLinked ? self::linkedRecords($thread, $targets, $type, $selected, $note, $user) : [];
        $summary = [];
        foreach ($thread as $kind => $items) {
            $inbound = $kind === 'RelationshipInbound';
            $here = $inbound ? 'related_object' : 'object';
            $other = $inbound ? 'object' : 'related_object';
            foreach ($items as $i => $item) {
                if ($item[$here . '_type'] !== $type || $item[$here . '_uuid'] !== $selected) {
                    unset($thread[$kind][$i]);
                    continue;
                }
                if ($kind === 'Relationship' || $inbound) {
                    // Discard embedded copies, which may have been resolved for a different reader.
                    unset($thread[$kind][$i]['related_object']);
                    $uuid = $item[$other . '_uuid'] ?? '';
                    $target = $targets[$uuid] ?? $linked[$item[$other . '_type']][$uuid] ?? null;
                    if (!$target || $target['type'] !== $item[$other . '_type']) {
                        unset($thread[$kind][$i]);
                        continue;
                    }
                    $group = self::group($item['relationship_type'] ?? '', $inbound);
                    if ($type === 'Note' && $group !== null) {
                        $summary[$group][$target['type']][$uuid] = true;
                    }
                }
            }
        }
        return compact('eventUuid', 'targets', 'selected', 'thread', 'includeLinked', 'linked', 'summary');
    }

    // Match the thread's reader ACL without resolving a full thread per queue row.
    private static function rows($model, string $kind, array $user, array $uuids, array $fields): Generator
    {
        if (!$uuids) {
            return;
        }
        $acl = $model->analystDataConditions($user);
        foreach (array_chunk($uuids, 1000) as $chunk) {
            $rows = $model->find('all', [
                'conditions' => ['AND' => [$acl, [$kind . '.object_uuid' => $chunk]]],
                'fields' => array_merge([$kind . '.object_uuid', $kind . '.object_type'], $fields),
                'recursive' => -1,
                'callbacks' => false,
                'order' => $kind === 'Note' && $fields ? ['Note.created' => 'DESC', 'Note.id' => 'DESC'] : [],
            ]);
            foreach ($rows as $row) {
                yield $row[$kind];
            }
        }
    }

    private static function group(string $verb, bool $inbound): ?string
    {
        // Only group explicit verbs in their recorded direction.
        $groups = $inbound ? [
            'supports' => 'support', 'contradicts' => 'contrary', 'cited-by' => 'context',
            'supersedes' => 'later', 'superseded-by' => 'earlier',
        ] : [
            'supported-by' => 'support', 'contradicted-by' => 'contrary',
            'supersedes' => 'earlier', 'superseded-by' => 'later', 'cites' => 'context',
        ];
        return $groups[$verb] ?? null;
    }

    private static function linkedRecords(array $thread, array $targets, string $type, string $selected, $note, array $user): array
    {
        $allowed = ['Event', 'EventReport', 'Attribute', 'Object', 'Collection', 'GalaxyCluster', 'Note', 'Opinion', 'Relationship'];
        $requests = [];
        foreach (['Relationship', 'RelationshipInbound'] as $kind) {
            $here = $kind === 'Relationship' ? 'object' : 'related_object';
            $other = $kind === 'Relationship' ? 'related_object' : 'object';
            foreach ($thread[$kind] ?? [] as $item) {
                if ($item[$here . '_type'] !== $type || $item[$here . '_uuid'] !== $selected) {
                    continue;
                }
                $otherType = $item[$other . '_type'] ?? '';
                $uuid = $item[$other . '_uuid'] ?? '';
                if ($uuid !== '' && !isset($targets[$uuid]) && in_array($otherType, $allowed, true)) {
                    $requests[$otherType][$uuid] = ['type' => $otherType, 'address' => $uuid];
                }
            }
        }
        // describeTargets keys its results by UUID. Keep types separate even
        // when a UUID is reused, and retain only the label and navigation ID.
        $linked = [];
        foreach ($requests as $otherType => $rows) {
            foreach (array_chunk($rows, 500, true) as $chunk) {
                foreach ($note->describeTargets($user, array_values($chunk)) as $uuid => $row) {
                    if (isset($chunk[$uuid]) && ($row['type'] ?? '') === $otherType && !empty($row['record']['id'])) {
                        $linked[$otherType][$uuid] = [
                            'type' => $otherType, 'label' => $row['label'], 'id' => (int)$row['record']['id'],
                        ];
                    }
                }
            }
        }
        return $linked;
    }

    // Resolve only the open row's full value, sibling links and tags.
    private static function addContext(array &$targets, array $row, string $uuid): void
    {
        $current = &$targets[$uuid];
        $type = $current['type'];
        if ($type === 'Object') {
            foreach ($targets as $id => $target) {
                if (($target['object'] ?? null) === $uuid) {
                    $current['attributes'][] = $id;
                }
            }
        } elseif ($type === 'Attribute' || $type === 'EventReport') {
            if (isset($current['object'])) {
                $current['detail'] = $row['object_relation'] . ' · ' . $row['value'];
            }
            foreach ($row[$type . 'Tag'] ?? [] as $link) {
                if (isset($link['Tag']['name']) && empty($link['Tag']['hide_tag'])) {
                    $current['tags'][] = [
                        'name' => $link['Tag']['name'],
                        'local' => !empty($link['local']) || !empty($link['Tag']['local_only']),
                    ];
                }
            }
        }
    }

    private static function records(array $event): array
    {
        $targets = [];
        // Keep the source rows separate until the first pending UUID is known.
        $records = [];
        $add = function ($type, $row, $label, $objectUuid = null) use (&$targets, &$records) {
            if (!empty($row['deleted']) || empty($row['uuid'])) {
                return;
            }
            $uuid = $row['uuid'];
            $records[$uuid] = $row;
            $targets[$uuid] = ['type' => $type, 'label' => $label, 'reviewed' => false];
            if ($type === 'Object') {
                $targets[$uuid]['objectType'] = $row['name'];
            } elseif ($type === 'Attribute') {
                $targets[$uuid]['attributeType'] = $row['type'];
                if (isset($targets[$objectUuid])) {
                    $targets[$uuid]['object'] = $objectUuid;
                    $targets[$uuid]['objectType'] = $targets[$objectUuid]['objectType'];
                }
            }
        };
        $add('Event', $event['Event'], $event['Event']['info']);
        foreach ($event['EventReport'] ?? [] as $report) {
            $add('EventReport', $report, $report['name']);
        }
        foreach ($event['Object'] ?? [] as $object) {
            if (!empty($object['deleted'])) {
                continue;
            }
            $name = $object['name'] . ' #' . (int)$object['id'];
            $add('Object', $object, $name);
            foreach ($object['Attribute'] ?? [] as $attribute) {
                $label = $name . ' · ' . $attribute['object_relation'] . ' · ' . $attribute['value'];
                $add('Attribute', $attribute, $label, $object['uuid'] ?? null);
            }
        }
        foreach ($event['Attribute'] ?? [] as $attribute) {
            if (empty($attribute['object_id'])) {
                $add('Attribute', $attribute, $attribute['value']);
            }
        }
        return [$targets, $records];
    }
}
