<?php

/**
 * Project one ACL-filtered event into a judgment review. A reference can
 * carry a copy of an invisible endpoint. Resolve only against visible rows.
 */
class EventEvidenceTool
{
    const LABEL_FIELDS = [
        'judgment', 'report-id', 'title', 'archive-record-id',
        'source-summary', 'narrative-summary', 'post-id', 'filename',
    ];

    public static function review(array $event, string $selected = ''): array
    {
        $inverse = [
            'supports' => 'supported-by',
            'contradicts' => 'contradicted-by',
            'cited-by' => 'cites',
        ];
        $nodes = [];
        $claims = [];
        $updated = [];
        $fields = [];
        $objectIds = [];
        $edges = [];
        $revisions = [];
        foreach ($event['Attribute'] ?? [] as $attribute) {
            if (empty($attribute['deleted']) && empty($attribute['object_id'])
                && !empty($attribute['uuid'])) {
                $nodes[$attribute['uuid']] = $attribute['value'];
            }
        }
        foreach ($event['Object'] ?? [] as $object) {
            if (!empty($object['deleted'])) {
                continue;
            }
            $id = $object['uuid'];
            $values = [];
            foreach ($object['Attribute'] ?? [] as $attribute) {
                if (!empty($attribute['deleted'])) {
                    continue;
                }
                $values[$attribute['object_relation']][] = $attribute['value'];
                if (!empty($attribute['uuid'])) {
                    $nodes[$attribute['uuid']] = $attribute['value'];
                }
            }
            if (!$values) {
                continue;
            }
            $name = $object['name'];
            if ($name === 'intelligence-judgment') {
                if (trim($values['judgment'][0] ?? '') === '') {
                    continue;
                }
                $claims[$id] = $values['judgment'][0];
                if (!empty($object['timestamp'])) {
                    $updated[$id] = gmdate('Y-m-d H:i:s', (int)$object['timestamp']);
                }
            }
            $nodes[$id] = $name . (isset($object['id']) ? ' #' . (int)$object['id'] : '');
            foreach (self::LABEL_FIELDS as $field) {
                if (isset($values[$field])) {
                    $nodes[$id] = $values[$field][0];
                    break;
                }
            }
            $objectIds[$id] = (int)($object['id'] ?? 0);
            if (in_array($name, ['intelligence-judgment', 'evidence-use', 'collection-scope'], true)) {
                $fields[$id] = $values;
            }
            foreach ($object['ObjectReference'] ?? [] as $ref) {
                if (!empty($ref['deleted'])) {
                    continue;
                }
                $target = $ref['referenced_uuid'];
                $type = $ref['relationship_type'];
                if (isset($inverse[$type])) {
                    $edges[$target][$inverse[$type]][$id] = '';
                } else {
                    $edges[$id][$type][$target] = $ref['comment'] ?? '';
                }
            }
        }
        if (!$claims || ($selected !== '' && !isset($claims[$selected]))) {
            return ['claims' => []];
        }

        foreach (array_keys($claims) as $id) {
            $revisions[$id] = array_intersect_key(
                $edges[$id]['supersedes'] ?? [], $claims
            );
        }
        // Prefer a judgment without a visible successor. Keep competing
        // revisions available and never infer that any of them is approved.
        $replaced = [];
        foreach ($revisions as $newer => $prior) {
            foreach ($prior as $older => $reason) {
                $replaced[$older][$newer] = $reason;
            }
        }
        if ($selected === '') {
            $selected = array_key_first(array_diff_key($claims, $replaced) ?: $claims);
        }
        $review = [
            'claims' => $claims,
            'updated' => $updated,
            'objects' => [],
            'selected' => $selected,
            'fields' => $fields[$selected],
            'prior' => $revisions[$selected],
            'later' => $replaced[$selected] ?? [],
            'evidence' => [], 'uses' => [], 'coverage' => [],
            'reports' => [], 'origins' => [],
            'cycle' => self::hasCycle($revisions),
        ];
        foreach (['supported-by', 'contradicted-by', 'cites', 'based-on'] as $type) {
            $targets = $edges[$selected][$type] ?? [];
            $review['evidence'][$type] = self::labels($targets, $nodes);
            foreach ($review['evidence'][$type] as $target => $_) {
                if (!empty($objectIds[$target])) {
                    $review['objects'][$target] = $objectIds[$target];
                }
            }
        }
        foreach ($event['Object'] ?? [] as $object) {
            $id = $object['uuid'];
            if (!isset($fields[$id], $edges[$id]['describes'][$selected])) {
                continue;
            }
            if ($object['name'] === 'collection-scope') {
                $review['coverage'][] = $fields[$id];
            } elseif ($object['name'] === 'evidence-use') {
                $sources = self::labels($edges[$id]['references'] ?? [], $nodes);
                $origins = self::labels($edges[$id]['based-on'] ?? [], $nodes);
                $review['uses'][] = [
                    'fields' => $fields[$id],
                    'sources' => $sources,
                    'origins' => $origins,
                ];
                $review['origins'] += $origins;
            }
        }
        // Include reports citing earlier judgments, even after several revisions.
        $history = self::history($selected, $revisions);
        foreach ($event['EventReport'] ?? [] as $report) {
            if (!empty($report['deleted'])) {
                continue;
            }
            preg_match_all('/@\[object\]\(([^)\s]+)\)/', $report['content'], $matches);
            $cited = array_intersect_key(array_flip($matches[1]), $history);
            if ($cited) {
                unset($cited[$selected]);
                $review['reports'][] = [
                    'id' => (int)($report['id'] ?? 0),
                    'name' => $report['name'],
                    'check' => $cited || isset($replaced[$selected]),
                ];
            }
        }
        return $review;
    }

    private static function labels(array $links, array $nodes): array
    {
        $labels = [];
        foreach ($links as $target => $_) {
            if (isset($nodes[$target])) {
                $labels[$target] = $nodes[$target];
            }
        }
        return $labels;
    }

    private static function history($start, array $revisions): array
    {
        $pending = [$start];
        $seen = [];
        while ($pending) {
            $id = array_pop($pending);
            if (!isset($seen[$id])) {
                $seen[$id] = true;
                foreach ($revisions[$id] as $prior => $_) {
                    $pending[] = $prior;
                }
            }
        }
        return $seen;
    }

    // Peel the acyclic portion without recursively walking long revision chains.
    private static function hasCycle(array $revisions): bool
    {
        $incoming = array_fill_keys(array_keys($revisions), 0);
        foreach ($revisions as $prior) {
            foreach ($prior as $id => $_) {
                $incoming[$id]++;
            }
        }
        $pending = array_keys($incoming, 0, true);
        $remaining = count($incoming);
        while ($pending) {
            $remaining--;
            foreach ($revisions[array_pop($pending)] as $id => $_) {
                if (--$incoming[$id] === 0) {
                    $pending[] = $id;
                }
            }
        }
        return $remaining > 0;
    }
}
