<?php

/**
 * Build a picker over the visible records of one event and their direct Notes.
 * The selected record's discussion is the regular Analyst Data thread.
 */
class EventEvidenceTool
{
    public static function review(array $event, array $user, $note, string $selected = '', bool $includeLinked = false): array
    {
        $targets = self::records($event, $selected);
        // Use the effective reader explicitly, including during site-admin preview.
        // Only fetch labels for the picker. Load a single full thread below.
        $acl = $note->analystDataConditions($user);
        foreach (array_chunk(array_keys($targets), 1000) as $chunk) {
            $notes = $note->find('all', [
                'conditions' => ['AND' => [$acl, ['Note.object_uuid' => $chunk]]],
                'fields' => [
                    'Note.uuid', 'Note.object_uuid', 'Note.object_type', 'Note.note',
                    'Note.authors', 'Note.modified', 'Note.distribution',
                ],
                'recursive' => -1,
                'callbacks' => false,
                'order' => ['Note.created' => 'DESC', 'Note.id' => 'DESC'],
            ]);
            foreach ($notes as $row) {
                $item = $row['Note'];
                $parent = $item['object_uuid'];
                if (($targets[$parent]['type'] ?? null) === $item['object_type']
                    && $item['object_type'] !== 'Note' && !isset($targets[$item['uuid']])) {
                    $targets[$item['uuid']] = [
                        'type' => 'Note', 'label' => $item['note'], 'parent' => $parent,
                        'authors' => $item['authors'] ?? '', 'modified' => $item['modified'] ?? '',
                        'distribution' => $item['distribution'] ?? null,
                    ];
                }
            }
        }
        if ($selected === '') {
            $selected = $event['Event']['uuid'];
        }
        if (!isset($targets[$selected])) {
            return [];
        }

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
        return compact('targets', 'selected', 'thread', 'includeLinked', 'linked', 'summary');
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

    private static function records(array $event, string $selected): array
    {
        $targets = [];
        $add = function ($type, $row, $label, $objectUuid = null) use (&$targets, $selected) {
            if (!empty($row['deleted']) || empty($row['uuid'])) {
                return;
            }
            $uuid = $row['uuid'];
            $targets[$uuid] = ['type' => $type, 'label' => $label];
            if ($objectUuid === $selected && isset($targets[$objectUuid])) {
                $targets[$objectUuid]['attributes'][] = $uuid;
            }
            if ($uuid !== $selected || !in_array($type, ['Attribute', 'EventReport'], true)) {
                return;
            }
            if (isset($targets[$objectUuid])) {
                $targets[$uuid]['object'] = $objectUuid;
                $targets[$uuid]['detail'] = $row['object_relation'] . ' · ' . $row['value'];
            }
            // Only the selected record's own tags from the reader's event.
            foreach ($row[$type . 'Tag'] ?? [] as $link) {
                if (isset($link['Tag']['name']) && empty($link['Tag']['hide_tag'])) {
                    $targets[$uuid]['tags'][] = [
                        'name' => $link['Tag']['name'],
                        'local' => !empty($link['local']) || !empty($link['Tag']['local_only']),
                    ];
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
                $add('Attribute', $attribute, $attribute['type'] . ' · ' . $attribute['value']);
            }
        }
        return $targets;
    }
}
