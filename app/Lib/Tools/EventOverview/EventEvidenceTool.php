<?php

/**
 * The regular Analyst Data thread of a record under review, reduced to what
 * the reader can resolve, with a note's explicit links grouped by meaning.
 */
class EventEvidenceTool
{
    /**
     * @param array $thread as AnalystData::fetchThreadForObject() returns it
     * @param string $type of the record under review
     * @param string $uuid
     * @return array [type, address] of the other end of each relationship
     */
    public static function linkedTargets(array $thread, string $type, string $uuid): array
    {
        $targets = [];
        foreach (['Relationship', 'RelationshipInbound'] as $kind) {
            foreach ($thread[$kind] ?? [] as $item) {
                if (self::isOn($item, $kind, $type, $uuid)) {
                    $target = self::otherEnd($item, $kind);
                    $targets[$target['type'] . $target['address']] = $target;
                }
            }
        }
        return array_values($targets);
    }

    /**
     * @param array $thread
     * @param string $type of the record under review
     * @param string $uuid
     * @param array $described the targets visible to the reader, as
     *                         AnalystData::describeTargets() returns them
     * @return array ['thread' => array, 'summary' => group => address => type]
     */
    public static function resolve(array $thread, string $type, string $uuid, array $described): array
    {
        $summary = [];
        foreach ($thread as $kind => $items) {
            foreach ($items as $i => $item) {
                if (!self::isOn($item, $kind, $type, $uuid)) {
                    unset($thread[$kind][$i]);
                    continue;
                }
                if ($kind !== 'Relationship' && $kind !== 'RelationshipInbound') {
                    continue;
                }
                // The embedded copy was resolved for the signed-in user, who may be previewing another
                unset($thread[$kind][$i]['related_object']);
                $target = self::otherEnd($item, $kind);
                $found = $described[$target['address']] ?? null;
                // A described value has no type
                if (!$found || ($found['type'] ?? 'AttributeValue') !== $target['type']) {
                    unset($thread[$kind][$i]);
                    continue;
                }
                $group = self::group($item['relationship_type'] ?? '', $kind === 'RelationshipInbound');
                if ($type === 'Note' && $group !== null) {
                    $summary[$group][$target['address']] = $target['type'];
                }
            }
        }
        return ['thread' => $thread, 'summary' => $summary];
    }

    private static function isOn(array $item, string $kind, string $type, string $uuid): bool
    {
        $here = $kind === 'RelationshipInbound' ? 'related_object' : 'object';
        return ($item[$here . '_type'] ?? null) === $type && ($item[$here . '_uuid'] ?? null) === $uuid;
    }

    private static function otherEnd(array $item, string $kind): array
    {
        $other = $kind === 'RelationshipInbound' ? 'object' : 'related_object';
        // A value is addressed by its SHA-256
        $address = $item[$other . '_uuid'] ?? strtolower($item[$other . '_sha256'] ?? '');
        return ['type' => (string)($item[$other . '_type'] ?? ''), 'address' => (string)$address];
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
}
