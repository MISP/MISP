<?php
App::uses('MispAttribute', 'Model');
App::uses('ValueNewEventTool', 'Tools/ValueIntelligence');

/**
 * The Enrichment tab's findings: what the stored answers returned, as one
 * list across modules. A row is an object, named by its key value; a loose
 * attribute or element is a row when MISP would correlate on it. Rows with
 * the same template, record type and key value merge, whichever module
 * returned them. The value being enriched is never a row.
 *
 * A pure function of the answers: no model, no query.
 */
class ValueFindingsTool
{
    /**
     * Relations that are the two ends of one interval, read by the
     * findings, the enrichment timeline and the Timeline tab alike. A
     * relation named `first-*` is not reliably half of anything:
     * `last-submission` would read as the far end of a window MISP does
     * not record the near end of.
     */
    const DATE_PAIRS = array(
        'time_first' => 'time_last',
        'first-seen' => 'last-seen',
        'validity-not-before' => 'validity-not-after',
    );

    /** Types a key value avoids while the object holds anything else. */
    const FREE_TEXT_TYPES = array('text', 'comment', 'other');

    /** Never a key value, a chip or a fallback label. */
    const DATE_TYPES = array('datetime', 'date');

    /** Rows one topic ships, newest first; its count takes every row. */
    const TOPIC_ROWS_CAP = 2000;

    /** Other values a row ships; the rest are in its detail. */
    const OTHERS_CAP = 5;

    /** A key value longer than this is free text and ships cut. */
    const KEY_VALUE_CAP = 512;

    const KEY_LABEL_CAP = 160;

    const TOPIC_SHAPE = 'shape';

    const TOPIC_TEMPLATE = 'template';

    const TOPIC_TYPE = 'type';

    /** Past this many rows a topic with a headline fact is a list. */
    const SUGGEST_FACT_ROWS = 3;

    /** The topic whose undated rows are what a live lookup says now. */
    const SUGGEST_NOW_TOPIC = 'shape:resolution-timeline';

    /**
     * @param array $runs Whole runs from the store, each with `module` and
     *     `type`; any not in state `ok` is skipped
     * @param string $subject The value being enriched
     * @param array $byTemplate Template name => shape id
     * @param array $shapeOrder Shape ids, first first
     * @return array `rows`, `topics`, `modules`, `total`
     */
    public static function build(array $runs, $subject, array $byTemplate,
        array $shapeOrder = array()
    ) {
        return self::cap(self::all($runs, $subject, $byTemplate, $shapeOrder));
    }

    /**
     * Every row, in reading order, before a topic's rows are cut.
     *
     * @param array $runs As build() takes them
     * @param string $subject
     * @param array $byTemplate
     * @param array $shapeOrder
     * @return array `rows`, `topics`, `modules`, `total`, and `pairs`:
     *     template => [near, far], the relations its spans were read from
     */
    public static function all(array $runs, $subject, array $byTemplate,
        array $shapeOrder = array()
    ) {
        $modules = array();
        $pairs = array();
        $rows = self::collect($runs, $subject, $byTemplate, $modules, $pairs);

        $out = array();
        foreach ($rows as $row) {
            foreach ($row['sources'] as $module) {
                $modules[$module]['rows']++;
            }
            $out[] = self::finish($row);
        }
        $topics = self::topics($out, $shapeOrder);
        $rank = array_flip(array_column($topics, 'id'));
        usort($out, function ($a, $b) use ($rank) {
            return array($rank[$a['topic']], $b['sort'], $a['seq'])
                <=> array($rank[$b['topic']], $a['sort'], $b['seq']);
        });
        foreach ($out as $i => $row) {
            unset($out[$i]['sort'], $out[$i]['seq']);
        }
        return array(
            'rows' => $out,
            'topics' => $topics,
            'modules' => array_values($modules),
            'total' => count($out),
            'pairs' => $pairs,
        );
    }

    /**
     * What the page ships of all(): at most TOPIC_ROWS_CAP rows a topic.
     *
     * @param array $all From all()
     * @return array `rows`, `topics` (with `listed`), `modules`, `total`
     */
    public static function cap(array $all)
    {
        $listed = array();
        $shipped = array();
        foreach ($all['rows'] as $row) {
            $topic = $row['topic'];
            $listed[$topic] = ($listed[$topic] ?? 0) + 1;
            if ($listed[$topic] <= self::TOPIC_ROWS_CAP) {
                $shipped[] = $row;
            }
        }
        $topics = $all['topics'];
        foreach ($topics as $i => $topic) {
            $topics[$i]['listed'] = min($topic['total'], self::TOPIC_ROWS_CAP);
        }
        return array(
            'rows' => $shipped,
            'topics' => $topics,
            'modules' => $all['modules'],
            'total' => $all['total'],
        );
    }

    /**
     * Mark the rows worth picking first: `suggest` is `fact` on every row
     * of a topic that states one fact and holds few rows, `now` on an
     * undated resolution, which only a live lookup returns.
     *
     * @param array $findings From cap()
     * @param array $facts Shape ids whose renderer read a headline fact
     * @return array $findings, its rows marked
     */
    public static function suggest(array $findings, array $facts)
    {
        $small = array();
        foreach ($findings['topics'] as $topic) {
            if ($topic['kind'] === self::TOPIC_SHAPE
                && in_array($topic['name'], $facts, true)
                && $topic['total'] <= self::SUGGEST_FACT_ROWS
            ) {
                $small[$topic['id']] = true;
            }
        }
        foreach ($findings['rows'] as $i => $row) {
            if (isset($small[$row['topic']])) {
                $findings['rows'][$i]['suggest'] = 'fact';
            } elseif ($row['topic'] === self::SUGGEST_NOW_TOPIC
                && empty($row['first']) && empty($row['last'])
                && empty($row['dates'])
            ) {
                $findings['rows'][$i]['suggest'] = 'now';
            }
        }
        return $findings;
    }

    /**
     * Every source behind one row: the objects, attributes or elements that
     * merged into it, each by the fingerprint its module's answer gives it.
     *
     * @param array $runs As build() takes them
     * @param string $subject
     * @param array $byTemplate
     * @param string $rowId A row's `id`
     * @return array [`fp`, `module`, `type`, `kind`], or empty when no row
     *     has that id
     */
    public static function sourcesOf(array $runs, $subject, array $byTemplate,
        $rowId
    ) {
        $modules = array();
        $pairs = array();
        $rows = self::collect($runs, $subject, $byTemplate, $modules, $pairs);
        foreach ($rows as $row) {
            if ($row['id'] === $rowId) {
                return array_map(function ($pick) {
                    unset($pick['size']);
                    return $pick;
                }, $row['picks']);
            }
        }
        return array();
    }

    /**
     * @param array $runs
     * @param string $subject
     * @param array $byTemplate
     * @param array $modules Filled: module => `module`, `type`, `objects`,
     *     `rows`
     * @param array $pairs Filled: template => the pair its spans came from
     * @return array Merged rows, by merge key, in the order first returned
     */
    private static function collect(array $runs, $subject, array $byTemplate,
        array &$modules, array &$pairs
    ) {
        $rows = array();
        foreach ($runs as $run) {
            if (!is_array($run) || ($run['state'] ?? null) !== 'ok') {
                continue;
            }
            $module = (string)($run['module'] ?? '');
            $asked = (string)($run['type'] ?? '');
            $modules[$module] = array(
                'module' => $module,
                'type' => $asked,
                'objects' => 0,
                'rows' => 0,
            );
            foreach (self::listOf($run, 'objects') as $object) {
                $modules[$module]['objects']++;
                $row = self::objectRow($object, $subject, $byTemplate);
                if ($row['pair'] !== null && !isset($pairs[$row['template']])) {
                    $pairs[$row['template']] = $row['pair'];
                }
                unset($row['pair']);
                self::merge($rows, $row, $module, $asked, array(
                    'item' => $object,
                    'kind' => 'object',
                    'size' => count($object['attributes'] ?? array()),
                ));
            }
            foreach (self::listOf($run, 'attributes') as $attribute) {
                $row = self::looseRow(
                    $attribute['type'] ?? null,
                    $attribute['value'] ?? null,
                    !empty($attribute['correlates']),
                    $subject
                );
                if ($row !== null) {
                    list($row['first'], $row['last'])
                        = self::ownSpan($attribute);
                    self::merge($rows, $row, $module, $asked, array(
                        'item' => $attribute,
                        'kind' => 'attribute',
                        'size' => 1,
                    ));
                }
            }
            foreach (self::listOf($run, 'elements') as $element) {
                $types = (array)($element['types'] ?? array());
                $row = self::looseRow(
                    $types[0] ?? null,
                    $element['value'] ?? null,
                    self::elementCorrelates($types),
                    $subject
                );
                if ($row !== null) {
                    self::merge($rows, $row, $module, $asked, array(
                        'item' => $element,
                        'kind' => 'element',
                        'size' => 1,
                    ));
                }
            }
        }
        return $rows;
    }

    /**
     * The row an object makes, before merging.
     *
     * @param array $object A shaped object, attributes in template order
     * @param string $subject
     * @param array $byTemplate
     * @return array
     */
    public static function objectRow(array $object, $subject,
        array $byTemplate
    ) {
        $template = (string)($object['name'] ?? '');
        $attributes = array_values(array_filter(
            (array)($object['attributes'] ?? array()),
            'is_array'
        ));
        $key = self::keyOf($attributes, $subject);
        $record = self::recordOf($attributes, $key);
        $span = self::spanOf($attributes);
        $pair = $span[3];
        if ($span[0] === null && $span[1] === null) {
            list($span[0], $span[1]) = self::ownSpan($object);
            if ($span[0] !== null || $span[1] !== null) {
                $pair = array('first_seen', 'last_seen');
            }
        }
        if (isset($byTemplate[$template])) {
            $topic = array(self::TOPIC_SHAPE, $byTemplate[$template]);
        } else {
            $topic = array(self::TOPIC_TEMPLATE, $template);
        }
        return array(
            'topic' => $topic,
            'template' => $template,
            'record' => $record,
            'key' => $key,
            'first' => $span[0],
            'last' => $span[1],
            'dates' => $span[2],
            'others' => self::othersOf($attributes, $subject, $key),
            'pair' => $pair,
        );
    }

    /**
     * The value that names an object: the first one MISP would correlate
     * on that is not the value itself, an indicator before free text. An
     * object with none is named by its first value that is neither the
     * value itself nor a date, marked as such.
     *
     * @param array $attributes
     * @param string $subject
     * @return array|null `value`, `type`, `relation`, `label`, `weak`
     */
    public static function keyOf(array $attributes, $subject)
    {
        $loose = null;
        $text = null;
        foreach ($attributes as $attribute) {
            $value = self::text($attribute['value'] ?? null);
            $type = (string)($attribute['type'] ?? '');
            if ($value === '' || self::same($value, $subject)
                || in_array($type, self::DATE_TYPES, true)
            ) {
                continue;
            }
            if (empty($attribute['correlates'])) {
                if ($loose === null) {
                    $loose = $attribute;
                }
                continue;
            }
            if (!in_array($type, self::FREE_TEXT_TYPES, true)) {
                return self::key($attribute, false);
            }
            if ($text === null) {
                $text = $attribute;
            }
        }
        if ($text !== null) {
            return self::key($text, false);
        }
        return $loose === null ? null : self::key($loose, true);
    }

    /**
     * The record type a DNS-shaped object carries: passive DNS states it,
     * a dns-record names it in the key's relation.
     *
     * @param array $attributes
     * @param array|null $key
     * @return string|null
     */
    public static function recordOf(array $attributes, $key)
    {
        foreach ($attributes as $attribute) {
            if (($attribute['relation'] ?? null) === 'rrtype') {
                $value = strtoupper(self::text($attribute['value'] ?? null));
                return $value === '' ? null : $value;
            }
        }
        if ($key !== null
            && preg_match('/^([a-z]+)-record$/', (string)$key['relation'], $m)
        ) {
            return strtoupper($m[1]);
        }
        return null;
    }

    /**
     * When an object says it was true: the earliest near end and the
     * latest far end of its paired dates, and its other dates apart.
     *
     * @param array $attributes
     * @return array [first|null, last|null, dates, pair|null], the pair
     *     being the two relations the first paired date was read from
     */
    public static function spanOf(array $attributes)
    {
        $ends = array_flip(self::DATE_PAIRS);
        $first = null;
        $last = null;
        $dates = array();
        $pair = null;
        foreach ($attributes as $attribute) {
            $relation = (string)($attribute['relation'] ?? '');
            $type = (string)($attribute['type'] ?? '');
            $isPair = isset(self::DATE_PAIRS[$relation])
                || isset($ends[$relation]);
            if (!$isPair && !in_array($type, self::DATE_TYPES, true)) {
                continue;
            }
            $at = self::stamp($attribute['value'] ?? null);
            if ($at === null) {
                continue;
            }
            if (isset(self::DATE_PAIRS[$relation])) {
                $first = $first === null ? $at : min($first, $at);
                $pair = $pair ?? array($relation, self::DATE_PAIRS[$relation]);
            } elseif (isset($ends[$relation])) {
                $last = $last === null ? $at : max($last, $at);
                $pair = $pair ?? array($ends[$relation], $relation);
            } else {
                $dates[] = array('relation' => $relation, 'at' => $at);
            }
        }
        return array($first, $last, $dates, $pair);
    }

    /**
     * An object's or attribute's own first_seen and last_seen.
     *
     * @param array $item
     * @return array [first|null, last|null]
     */
    public static function ownSpan(array $item)
    {
        return array(
            self::stamp($item['first_seen'] ?? null),
            self::stamp($item['last_seen'] ?? null),
        );
    }

    /**
     * The object's other values worth opening: those MISP would correlate
     * on, not free text, not dates, not the key and not the value itself.
     *
     * @param array $attributes
     * @param string $subject
     * @param array|null $key
     * @return array [`value`, `type`, `relation`]
     */
    public static function othersOf(array $attributes, $subject, $key)
    {
        $out = array();
        $seen = array();
        if ($key !== null) {
            $seen[self::fold($key['value'])] = true;
        }
        foreach ($attributes as $attribute) {
            $value = self::text($attribute['value'] ?? null);
            $type = (string)($attribute['type'] ?? '');
            if ($value === '' || empty($attribute['correlates'])
                || in_array($type, self::FREE_TEXT_TYPES, true)
                || in_array($type, self::DATE_TYPES, true)
                || self::same($value, $subject)
                || isset($seen[self::fold($value)])
            ) {
                continue;
            }
            $seen[self::fold($value)] = true;
            $out[] = array(
                'value' => $value,
                'type' => $type,
                'relation' => (string)($attribute['relation'] ?? ''),
            );
        }
        return $out;
    }

    /**
     * A loose attribute or element as a row, when MISP would correlate on
     * it and it is not the value itself.
     *
     * @param string|null $type
     * @param mixed $value
     * @param bool $correlates
     * @param string $subject
     * @return array|null
     */
    private static function looseRow($type, $value, $correlates, $subject)
    {
        $value = self::text($value);
        $type = (string)$type;
        if (!$correlates || $value === '' || self::same($value, $subject)) {
            return null;
        }
        return array(
            'topic' => array(self::TOPIC_TYPE, $type === '' ? 'other' : $type),
            'template' => null,
            'record' => null,
            'key' => self::key(array(
                'value' => $value,
                'type' => $type,
                'relation' => null,
            ), false),
            'first' => null,
            'last' => null,
            'dates' => array(),
            'others' => array(),
        );
    }

    /**
     * Fold one returned row into the list, on its template, record type
     * and key value. The object picked for a merged row is the fullest.
     *
     * @param array $rows By merge key
     * @param array $row
     * @param string $module
     * @param string $asked The type the module was asked as
     * @param array $source `item`, `kind`, `size`
     */
    private static function merge(array &$rows, array $row, $module, $asked,
        array $source
    ) {
        $fp = ValueNewEventTool::fingerprint(
            $source['item'],
            $source['kind'],
            $module
        );
        $mergeKey = implode("\0", array(
            implode(':', $row['topic']),
            (string)$row['template'],
            (string)$row['record'],
            $row['key'] === null ? "\0" . $fp : self::fold($row['key']['value']),
        ));
        $pick = array(
            'fp' => $fp,
            'module' => $module,
            'type' => $asked,
            'kind' => $source['kind'],
            'size' => $source['size'],
        );
        if (!isset($rows[$mergeKey])) {
            $row['id'] = 'f' . substr(sha1($mergeKey), 0, 12);
            $row['seq'] = count($rows);
            $row['sources'] = array($module);
            $row['picks'] = array($pick);
            $rows[$mergeKey] = $row;
            return;
        }
        $into = &$rows[$mergeKey];
        if (!in_array($module, $into['sources'], true)) {
            $into['sources'][] = $module;
        }
        $into['picks'][] = $pick;
        if ($row['first'] !== null) {
            $into['first'] = $into['first'] === null
                ? $row['first'] : min($into['first'], $row['first']);
        }
        if ($row['last'] !== null) {
            $into['last'] = $into['last'] === null
                ? $row['last'] : max($into['last'], $row['last']);
        }
        $seen = array();
        foreach ($into['others'] as $other) {
            $seen[self::fold($other['value'])] = true;
        }
        foreach ($row['others'] as $other) {
            if (!isset($seen[self::fold($other['value'])])) {
                $into['others'][] = $other;
            }
        }
        foreach ($row['dates'] as $date) {
            if (!in_array($date, $into['dates'], true)) {
                $into['dates'][] = $date;
            }
        }
        // An indicator-typed key names the row over a free-text one.
        if ($row['key'] !== null && $into['key'] !== null
            && in_array($into['key']['type'], self::FREE_TEXT_TYPES, true)
            && !in_array($row['key']['type'], self::FREE_TEXT_TYPES, true)
        ) {
            $into['key'] = $row['key'];
        }
    }

    /**
     * A merged row as the page reads it.
     *
     * @param array $row
     * @return array
     */
    private static function finish(array $row)
    {
        $pick = $row['picks'][0];
        foreach ($row['picks'] as $one) {
            if ($one['size'] > $pick['size']) {
                $pick = $one;
            }
        }
        $out = array(
            'id' => $row['id'],
            'topic' => implode(':', $row['topic']),
            'kind' => $pick['kind'],
            'template' => $row['template'],
            'record' => $row['record'],
            'key' => $row['key'],
            'sources' => $row['sources'],
            'first' => $row['first'],
            'last' => $row['last'],
            'dates' => $row['dates'],
            'others' => array_slice($row['others'], 0, self::OTHERS_CAP),
            'more' => max(0, count($row['others']) - self::OTHERS_CAP),
            'objects' => count($row['picks']),
            'pick' => array('fp' => $pick['fp'], 'module' => $pick['module']),
        );
        // Shipped for every row of a large answer, so defaults are left out.
        $defaults = array('kind' => 'object', 'objects' => 1, 'more' => 0);
        foreach ($out as $field => $value) {
            if ($value === null || $value === array()
                || (isset($defaults[$field]) && $defaults[$field] === $value)
            ) {
                unset($out[$field]);
            }
        }
        $out['sort'] = $row['last'] ?? $row['first'] ?? PHP_INT_MIN;
        $out['seq'] = $row['seq'];
        return $out;
    }

    /**
     * The topics the rows fall into, in reading order: shapes as ranked,
     * then templates no renderer claims, most rows first, then loose
     * values by type.
     *
     * @param array $rows Finished rows
     * @param array $shapeOrder
     * @return array [`id`, `kind`, `name`, `label`, `total`, `modules`]
     */
    private static function topics(array $rows, array $shapeOrder)
    {
        $topics = array();
        foreach ($rows as $row) {
            $id = $row['topic'];
            if (!isset($topics[$id])) {
                list($kind, $name) = explode(':', $id, 2);
                $topics[$id] = array(
                    'id' => $id,
                    'kind' => $kind,
                    'name' => $name,
                    'label' => $kind === self::TOPIC_TYPE
                        ? $name : ucfirst(str_replace('-', ' ', $name)),
                    'total' => 0,
                    'modules' => array(),
                );
            }
            $topics[$id]['total']++;
            foreach ($row['sources'] as $module) {
                if (!in_array($module, $topics[$id]['modules'], true)) {
                    $topics[$id]['modules'][] = $module;
                }
            }
        }
        $kindRank = array(
            self::TOPIC_SHAPE => 0,
            self::TOPIC_TEMPLATE => 1,
            self::TOPIC_TYPE => 2,
        );
        $shapeRank = array_flip(array_values(array_unique($shapeOrder)));
        uasort($topics, function ($a, $b) use ($kindRank, $shapeRank) {
            $rankA = $a['kind'] === self::TOPIC_SHAPE
                ? ($shapeRank[$a['name']] ?? PHP_INT_MAX) : 0;
            $rankB = $b['kind'] === self::TOPIC_SHAPE
                ? ($shapeRank[$b['name']] ?? PHP_INT_MAX) : 0;
            return array($kindRank[$a['kind']], $rankA, -$a['total'], $a['name'])
                <=> array($kindRank[$b['kind']], $rankB, -$b['total'], $b['name']);
        });
        return array_values($topics);
    }

    /**
     * @param array $attribute
     * @param bool $weak Named by a value MISP would not correlate on
     * @return array
     */
    private static function key(array $attribute, $weak)
    {
        $value = self::text($attribute['value'] ?? null);
        $type = (string)($attribute['type'] ?? '');
        $relation = $attribute['relation'] ?? null;
        $label = preg_replace('/\s+/u', ' ', $value);
        if (($type === 'AS' || $relation === 'asn') && ctype_digit($value)) {
            $label = 'AS' . $value;
        }
        $out = array('value' => $value, 'type' => $type);
        if (strlen($value) > self::KEY_VALUE_CAP) {
            $out['value'] = self::cut($value, self::KEY_VALUE_CAP);
            $out['cut'] = true;
        }
        if ($relation !== null) {
            $out['relation'] = (string)$relation;
        }
        if (strlen($label) > self::KEY_LABEL_CAP) {
            $label = self::cut($label, self::KEY_LABEL_CAP) . '…';
        }
        if ($label !== $out['value']) {
            $out['label'] = $label;
        }
        if ($weak) {
            $out['weak'] = true;
        }
        return $out;
    }

    /**
     * @param string $text
     * @param int $bytes
     * @return string At most $bytes, never splitting a character
     */
    private static function cut($text, $bytes)
    {
        $text = substr($text, 0, $bytes);
        return preg_match('//u', $text)
            ? $text
            : preg_replace('/[\x80-\xBF]*[\xC0-\xFF]?[\x80-\xBF]*$/', '', $text);
    }

    /**
     * @param array $types
     * @return bool
     */
    private static function elementCorrelates(array $types)
    {
        if (empty($types)) {
            return true;
        }
        foreach ($types as $type) {
            if (!in_array($type, MispAttribute::NON_CORRELATING_TYPES, true)) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param mixed $value
     * @return int|null Unix seconds
     */
    private static function stamp($value)
    {
        if (is_int($value)) {
            return $value;
        }
        $value = self::text($value);
        if ($value === '') {
            return null;
        }
        if (ctype_digit($value)) {
            return (int)$value;
        }
        $at = strtotime($value);
        return $at === false ? null : $at;
    }

    /**
     * @param mixed $value
     * @return string
     */
    private static function text($value)
    {
        if ($value === null || is_array($value)) {
            return '';
        }
        return trim((string)$value);
    }

    /**
     * @param string $value
     * @return string
     */
    private static function fold($value)
    {
        return strtolower(trim((string)$value));
    }

    /**
     * @param string $value
     * @param string $subject
     * @return bool
     */
    private static function same($value, $subject)
    {
        return self::fold($value) === self::fold($subject);
    }

    /**
     * @param array $run
     * @param string $key
     * @return array
     */
    private static function listOf(array $run, $key)
    {
        return isset($run[$key]) && is_array($run[$key])
            ? $run[$key]
            : array();
    }
}
