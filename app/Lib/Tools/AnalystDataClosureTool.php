<?php

/**
 * Completes the analyst data of an exported record tree, such as an event
 * from Event::fetchEvent(): every Note, Opinion and Relationship whose parent
 * is analyst data already in the tree, at any depth. Rows already present
 * stay where they are; added rows go flat, with their own object_type and
 * object_uuid, beside the record their thread starts at.
 */
class AnalystDataClosureTool
{
    const TYPES = ['Note', 'Opinion', 'Relationship'];

    const BATCH = 1000;

    /**
     * @param array $tree the root record, its analyst data at the top level
     * @param array $anchors the keys of the record lists that carry analyst
     *     data, each with its own nested lists: ['Object' => ['Attribute' => []]]
     * @param callable $fetch function (string $type, array $uuids): array,
     *     the visible rows of $type on those uuids as [uuid => [$type => rows]]
     */
    public static function complete(array &$tree, array $anchors, callable $fetch)
    {
        $seen = [];
        $frontier = [];
        self::indexRecord($tree, [], $anchors, $seen, $frontier);
        $added = [];
        while (!empty($frontier)) {
            $next = [];
            $uuids = array_keys($frontier);
            foreach (self::TYPES as $type) {
                foreach (array_chunk($uuids, self::BATCH) as $chunk) {
                    foreach ($fetch($type, $chunk) as $rows) {
                        foreach ($rows[$type] ?? [] as $row) {
                            $parent = $frontier[$row['object_uuid'] ?? ''] ?? null;
                            if (
                                $parent === null ||
                                empty($row['uuid']) ||
                                isset($seen[$row['uuid']]) ||
                                ($row['object_type'] ?? null) !== $parent[0]
                            ) {
                                continue;
                            }
                            $seen[$row['uuid']] = true;
                            $added[] = [$parent[1], $type, $row];
                            $next[$row['uuid']] = [$type, $parent[1]];
                        }
                    }
                }
            }
            $frontier = $next;
        }
        foreach ($added as [$path, $type, $row]) {
            $node = &$tree;
            foreach ($path as $key) {
                $node = &$node[$key];
            }
            $node[$type][] = $row;
            unset($node);
        }
    }

    private static function indexRecord(array $record, array $path, array $anchors, array &$seen, array &$frontier)
    {
        self::indexThreads($record, $path, $seen, $frontier);
        foreach ($anchors as $key => $nested) {
            if (empty($record[$key]) || !is_array($record[$key])) {
                continue;
            }
            foreach ($record[$key] as $i => $child) {
                if (is_array($child)) {
                    self::indexRecord($child, array_merge($path, [$key, $i]), $nested, $seen, $frontier);
                }
            }
        }
    }

    /**
     * Rows nested in other rows (the event's own threads) keep the record's
     * path: what is added to them goes beside the record, flat.
     */
    private static function indexThreads(array $record, array $path, array &$seen, array &$frontier)
    {
        foreach (self::TYPES as $type) {
            if (empty($record[$type]) || !is_array($record[$type])) {
                continue;
            }
            foreach ($record[$type] as $row) {
                if (!is_array($row) || empty($row['uuid'])) {
                    continue;
                }
                $seen[$row['uuid']] = true;
                $frontier[$row['uuid']] = [$type, $path];
                self::indexThreads($row, $path, $seen, $frontier);
            }
        }
    }
}
