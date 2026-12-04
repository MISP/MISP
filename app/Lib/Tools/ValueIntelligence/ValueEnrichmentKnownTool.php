<?php
App::uses('ValueEnrichmentTimelineTool', 'Tools/ValueIntelligence');
App::uses('ValueFindingsTool', 'Tools/ValueIntelligence');
App::uses('ValueUrlTool', 'Tools/ValueIntelligence');

/**
 * Which values the Enrichment tab's findings return that MISP already holds
 * for this reader, which are on a warninglist, and what the known ones
 * share. The caller asks MISP; this decides what to ask about and says what
 * came back.
 *
 * A pure function: no model, no query. Every sentence is built here.
 */
class ValueEnrichmentKnownTool
{
    /** Known values read for what they share, rarest first. */
    const SHARED_VALUES_MAX = 20;

    /** Newest events read per known value. */
    const EVENTS_EACH = 20;

    /** Events a known value's count lists, newest first. */
    const EVENTS_SHOWN = 10;

    /** Tags read per known value, per kind. */
    const LABELS_EACH = 50;

    const SHARED_LABELS_MAX = 8;

    const SHARED_EVENTS_MAX = 3;

    /** Values a sentence names before it counts them instead. */
    const NAMES_MAX = 3;

    /** A cluster's description, as its chip's title carries it. */
    const DESCRIPTION_CAP = 300;

    /** Tag namespaces that say how a record is handled, not what it is. */
    const SKIP_NAMESPACES = array(
        'tlp', 'pap', 'misp', 'osint', 'type', 'workflow',
    );

    /**
     * The values worth asking MISP about, in the order they are asked:
     * topics with fewest rows first, then the list's own order, a row's
     * key value before its other values. A weak or cut key is not a value
     * anyone could hold.
     *
     * @param array $rows Shipped rows, from `ValueFindingsTool::cap()`
     * @return array [`value`, `type`], distinct by value
     */
    public static function asks(array $rows)
    {
        $byTopic = array();
        foreach ($rows as $row) {
            $byTopic[$row['topic']][] = $row;
        }
        $order = array_keys($byTopic);
        $rank = array_flip($order);
        usort($order, function ($a, $b) use ($byTopic, $rank) {
            return array(count($byTopic[$a]), $rank[$a])
                <=> array(count($byTopic[$b]), $rank[$b]);
        });

        $out = array();
        $seen = array();
        $add = function ($value, $type) use (&$out, &$seen) {
            $value = (string)$value;
            if ($value === '' || isset($seen[$value])) {
                return;
            }
            $seen[$value] = true;
            $out[] = array('value' => $value, 'type' => (string)$type);
        };
        foreach ($order as $topic) {
            foreach ($byTopic[$topic] as $row) {
                $key = $row['key'] ?? null;
                if ($key !== null && empty($key['weak']) && empty($key['cut'])) {
                    $add($key['value'], $key['type'] ?? '');
                }
                foreach ((array)($row['others'] ?? array()) as $other) {
                    $add($other['value'], $other['type'] ?? '');
                }
            }
        }
        return $out;
    }

    /**
     * Which known values to read for what they share: those MISP could
     * count, fewest events first, since a rare value says more than one
     * every event holds.
     *
     * @param array $counts value => events, from `Value::prevalenceFor`
     * @return string[]
     */
    public static function sharedCandidates(array $counts)
    {
        $values = array_map('strval', array_keys($counts));
        usort($values, function ($a, $b) use ($counts) {
            return array($counts[$a], $a) <=> array($counts[$b], $b);
        });
        return array_slice($values, 0, self::SHARED_VALUES_MAX);
    }

    /**
     * Whether a tag says what a value is, rather than how its record is
     * handled. Galaxy tags always do.
     *
     * @param string $name
     * @param bool $galaxy
     * @return bool
     */
    public static function countsAsLabel($name, $galaxy)
    {
        if ($galaxy) {
            return true;
        }
        if (!preg_match('/^([^:=]+)[:=]/', (string)$name, $m)) {
            return true;
        }
        return !in_array(strtolower(trim($m[1])), self::SKIP_NAMESPACES, true);
    }

    /**
     * Events that hold two or more of the known values read, most values
     * first, then newest; at most SHARED_EVENTS_MAX.
     *
     * @param array $events value => event ids
     * @param array $last event id => newest occurrence, unix seconds
     * @return array event id => values, in that order
     */
    public static function sharedEvents(array $events, array $last = array())
    {
        $held = array();
        foreach ($events as $value => $ids) {
            foreach ($ids as $id) {
                $held[(int)$id][] = (string)$value;
            }
        }
        $held = array_filter($held, function ($values) {
            return count($values) >= 2;
        });
        uksort($held, function ($a, $b) use ($held, $last) {
            return array(-count($held[$a]), -($last[$a] ?? 0), $a)
                <=> array(-count($held[$b]), -($last[$b] ?? 0), $b);
        });
        return array_slice($held, 0, self::SHARED_EVENTS_MAX, true);
    }

    /**
     * @param array $in
     *     `rows` (shipped Findings rows), `asks` (from asks(), already cut
     *     to what was asked), `of` (how many there were before the cut),
     *     `counts` and `capped` (from `Value::prevalenceFor`), `hits`
     *     (value => lists, from `ValueWarninglistTool::hitsFor`),
     *     `crowded` (topic ids whose lane draws notable rows only),
     *     `labels` (value => tag name => `tag` row, for the values read),
     *     `clusters` (tag name => `value`, `type`: the clusters the reader
     *     may know), `events` (value => event ids), `eventInfo` (event id
     *     => `info`, `date`, `org`, `last`)
     * @return array The payload the page reads
     */
    public static function build(array $in)
    {
        $in += array(
            'rows' => array(), 'asks' => array(), 'of' => null,
            'counts' => array(), 'capped' => array(), 'hits' => array(),
            'crowded' => array(), 'labels' => array(), 'clusters' => array(),
            'events' => array(), 'eventInfo' => array(),
        );
        $asked = count($in['asks']);
        $of = $in['of'] === null ? $asked : max($asked, (int)$in['of']);
        $labelOf = array();
        foreach ($in['rows'] as $row) {
            if (isset($row['key']['label'], $row['key']['value'])) {
                $labelOf[(string)$row['key']['value']] = (string)$row['key']['label'];
            }
        }

        $values = array();
        $lists = array();
        $counted = array();
        $common = array();
        $listed = array();
        foreach ($in['asks'] as $ask) {
            $value = $ask['value'];
            $facts = array();
            if (isset($in['counts'][$value])) {
                $facts['events'] = (int)$in['counts'][$value];
                $counted[] = $value;
            } elseif (isset($in['capped'][$value])) {
                $facts['common'] = true;
                $common[] = $value;
            }
            if (!empty($in['hits'][$value])) {
                $facts['lists'] = array();
                foreach ($in['hits'][$value] as $list) {
                    $id = (int)$list['id'];
                    $facts['lists'][] = $id;
                    $lists[$id] = array(
                        'name' => (string)$list['name'],
                        'category' => (string)($list['category'] ?? ''),
                    );
                }
                $listed[] = $value;
            }
            if (!empty($facts)) {
                $facts['address'] = ValueUrlTool::address($value);
                $values[$value] = $facts;
            }
        }

        $rows = 0;
        $byLane = array();
        $crowded = array_flip($in['crowded']);
        foreach ($in['rows'] as $row) {
            $key = $row['key']['value'] ?? null;
            if ($key === null || !isset($values[$key])
                || !(isset($values[$key]['events']) || isset($values[$key]['common']))
            ) {
                continue;
            }
            $rows++;
            if (isset($crowded[$row['topic']])) {
                $byLane[$row['topic']][] = array(
                    'id' => $row['id'],
                    'rank' => $values[$key]['events'] ?? PHP_INT_MAX,
                );
            }
        }
        $notable = array();
        foreach ($byLane as $topic => $known) {
            usort($known, function ($a, $b) {
                return $a['rank'] <=> $b['rank'];
            });
            $notable[$topic] = array_column(
                array_slice($known, 0, ValueEnrichmentTimelineTool::NOTABLE_EACH),
                'id'
            );
        }

        return array(
            'asked' => $asked,
            'of' => $of,
            'counted' => count($counted),
            'common' => count($common),
            'listed' => count($listed),
            'rows' => $rows,
            'values' => (object)$values,
            'lists' => (object)$lists,
            'notable' => (object)$notable,
            'line' => self::line($asked, $of, self::labelled($counted, $labelOf),
                self::labelled($common, $labelOf), self::labelled($listed, $labelOf)),
            'shared' => self::shared($in, count($counted), $labelOf),
        );
    }

    /**
     * @param int $asked
     * @param int $of
     * @param array $counted
     * @param array $common
     * @param array $listed
     * @return string|null
     */
    private static function line($asked, $of, array $counted, array $common,
        array $listed
    ) {
        if ($asked === 0) {
            return null;
        }
        $parts = array();
        if (empty($counted) && empty($common)) {
            $parts[] = sprintf(
                __n('The returned value is not in MISP.',
                    'None of the %s returned values is in MISP.', $asked),
                number_format($asked)
            );
        } else {
            $known = count($counted) + count($common);
            $sentence = sprintf(
                __n('%1$s of the %2$s returned values is in MISP',
                    '%1$s of the %2$s returned values are in MISP', $known),
                number_format($known),
                number_format($asked)
            );
            if (!empty($common)) {
                $sentence .= sprintf(
                    __n('; %s is too common to count',
                        '; %s are too common to count', count($common)),
                    self::names($common, count($common))
                );
            }
            $parts[] = $sentence . '.';
        }
        if (!empty($listed)) {
            $parts[] = sprintf(
                __n('%s is on a warninglist.', '%s are on a warninglist.',
                    count($listed)),
                self::names($listed, count($listed))
            );
        }
        if ($asked < $of) {
            $parts[] = sprintf(
                __('Only the first %1$s of %2$s were checked.'),
                number_format($asked),
                number_format($of)
            );
        }
        return implode(' ', $parts);
    }

    /**
     * What the known values read share: labels two or more of them carry,
     * events two or more of them sit in, and one sentence for the
     * strongest of those.
     *
     * @param array $in As build()
     * @param int $counted Known values MISP could count
     * @param array $labelOf value => how its Findings row names it
     * @return array|null
     */
    private static function shared(array $in, $counted, array $labelOf)
    {
        $read = array_keys($in['labels'] + $in['events']);
        if (count($read) < 2) {
            return null;
        }

        $labels = array();
        foreach ($in['labels'] as $value => $tags) {
            foreach ($tags as $name => $tag) {
                $galaxy = !empty($tag['is_galaxy']);
                if ($galaxy && !isset($in['clusters'][$name])) {
                    continue;
                }
                if (!self::countsAsLabel($name, $galaxy)) {
                    continue;
                }
                if (!isset($labels[$name])) {
                    $labels[$name] = array(
                        'name' => (string)$name,
                        'label' => $galaxy
                            ? (string)$in['clusters'][$name]['value']
                            : (string)$name,
                        'colour' => (string)($tag['colour'] ?? ''),
                        'tag_id' => (int)($tag['id'] ?? 0),
                        'values' => array(),
                    );
                    if ($galaxy) {
                        $cluster = $in['clusters'][$name];
                        $labels[$name]['galaxy'] = (string)$cluster['type'];
                        $labels[$name]['cluster'] = array(
                            'id' => (int)($cluster['id'] ?? 0),
                            'value' => (string)$cluster['value'],
                            'galaxy' => (string)($cluster['galaxy'] ?? $cluster['type']),
                            'galaxy_id' => (int)($cluster['galaxy_id'] ?? 0),
                            'iconClass' => $cluster['iconClass'] ?? null,
                            'description' => self::cutText(
                                (string)($cluster['description'] ?? ''),
                                self::DESCRIPTION_CAP
                            ),
                            'tag_id' => (int)($tag['id'] ?? 0),
                        );
                    }
                }
                if (!in_array((string)$value, $labels[$name]['values'], true)) {
                    $labels[$name]['values'][] = (string)$value;
                }
            }
        }
        $labels = array_values(array_filter($labels, function ($label) {
            return count($label['values']) >= 2;
        }));
        usort($labels, function ($a, $b) {
            return array(isset($a['galaxy']) ? 0 : 1, -count($a['values']), $a['name'])
                <=> array(isset($b['galaxy']) ? 0 : 1, -count($b['values']), $b['name']);
        });
        $labels = array_slice($labels, 0, self::SHARED_LABELS_MAX);

        $last = array();
        foreach ($in['eventInfo'] as $id => $info) {
            $last[(int)$id] = (int)($info['last'] ?? 0);
        }
        $events = array();
        foreach (self::sharedEvents($in['events'], $last) as $id => $values) {
            if (!isset($in['eventInfo'][$id])) {
                continue;
            }
            $info = $in['eventInfo'][$id];
            $events[] = array(
                'id' => (int)$id,
                'info' => (string)$info['info'],
                'date' => (string)($info['date'] ?? ''),
                'org' => (string)($info['org'] ?? ''),
                'values' => $values,
            );
        }

        if (empty($labels) && empty($events)) {
            return null;
        }
        return array(
            'values' => count($read),
            'of' => max($counted, count($read)),
            'labels' => $labels,
            'events' => $events,
            'line' => self::sharedLine($labels, $events, $labelOf),
        );
    }

    /**
     * @param array $values
     * @param array $labelOf
     * @return array The values as their Findings rows name them
     */
    private static function labelled(array $values, array $labelOf)
    {
        return array_map(function ($value) use ($labelOf) {
            return $labelOf[$value] ?? $value;
        }, array_values($values));
    }

    /**
     * @param array $labels
     * @param array $events
     * @param array $labelOf
     * @return string
     */
    private static function sharedLine(array $labels, array $events,
        array $labelOf
    ) {
        if (!empty($labels)) {
            $label = $labels[0];
            $n = count($label['values']);
            $who = $n <= self::NAMES_MAX
                ? self::names(self::labelled($label['values'], $labelOf), $n)
                : sprintf(__('%s of the known values'), number_format($n));
            if (isset($label['galaxy'])) {
                $format = array(
                    2 => __('%1$s both carry the %2$s cluster %3$s in MISP.'),
                    3 => __('%1$s all carry the %2$s cluster %3$s in MISP.'),
                );
                return sprintf(
                    $format[$n] ?? __('%1$s carry the %2$s cluster %3$s in MISP.'),
                    $who,
                    $label['galaxy'],
                    $label['label']
                );
            }
            $format = array(
                2 => __('%1$s are both tagged %2$s in MISP.'),
                3 => __('%1$s are all tagged %2$s in MISP.'),
            );
            return sprintf(
                $format[$n] ?? __('%1$s are tagged %2$s in MISP.'),
                $who,
                $label['label']
            );
        }
        $event = $events[0];
        return sprintf(
            __('%1$s are in the same event: %2$s.'),
            self::names(self::labelled($event['values'], $labelOf),
                count($event['values'])),
            $event['info']
        );
    }

    /**
     * @param string $text
     * @param int $chars
     * @return string At most $chars characters, an ellipsis when cut
     */
    private static function cutText($text, $chars)
    {
        $text = trim($text);
        if (preg_match_all('/./us', $text) <= $chars) {
            return $text;
        }
        preg_match('/^.{' . (int)$chars . '}/us', $text, $m);
        return rtrim($m[0]) . '…';
    }

    /**
     * @param array $values
     * @param int $total
     * @return string `a`, `a and b`, `a, b and c`, or `a, b, c and 2 more`
     */
    private static function names(array $values, $total)
    {
        $shown = array_slice(array_values($values), 0, self::NAMES_MAX);
        $more = $total - count($shown);
        if ($more > 0) {
            return sprintf(
                __n('%1$s and %2$s more', '%1$s and %2$s more', $more),
                implode(', ', $shown),
                number_format($more)
            );
        }
        if (count($shown) === 1) {
            return $shown[0];
        }
        $tail = array_pop($shown);
        return sprintf(__('%1$s and %2$s'), implode(', ', $shown), $tail);
    }
}
