<?php

/**
 * Build a picker over the visible records of one event and their direct Notes.
 * The selected record's discussion is the regular Analyst Data thread.
 */
class EventEvidenceTool
{
    public static function review(array $event, array $user, $note, string $selected = ''): array
    {
        $targets = self::records($event);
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
                    // Ignore embedded copies. Both ends must be visible in this event.
                    unset($thread[$kind][$i]['related_object']);
                    $uuid = $item[$other . '_uuid'] ?? '';
                    if (!isset($targets[$uuid]) || $targets[$uuid]['type'] !== $item[$other . '_type']) {
                        unset($thread[$kind][$i]);
                    }
                }
            }
        }
        return compact('targets', 'selected', 'thread');
    }

    private static function records(array $event): array
    {
        $targets = [];
        $add = function ($type, $row, $label) use (&$targets) {
            if (empty($row['deleted']) && !empty($row['uuid'])) {
                $targets[$row['uuid']] = ['type' => $type, 'label' => $label];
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
                $add('Attribute', $attribute, $name . ' · ' . $attribute['object_relation'] . ' · ' . $attribute['value']);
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
