<?php
App::uses('ValueFindingsTool', 'Tools/ValueIntelligence');

/**
 * The Enrichment tab's timeline: what the Findings rows do not carry about
 * their own dates. A row's `first`/`last` is a span and each of its `dates`
 * a single date; this adds, per topic, the counts over every row, the rows
 * worth drawing one by one when a lane holds too many, when each module was
 * asked, MISP's own first and last record of the value, and the range.
 *
 * A pure function of the rows and the runs: no model, no query.
 */
class ValueEnrichmentTimelineTool
{
    /** Dated rows a lane draws one by one; past it, a density. */
    const BARS_CAP = 25;

    /** Rows named for each reason a lane past BARS_CAP gives. */
    const NOTABLE_EACH = 5;

    /** A far end this close to when its module was asked is current. */
    const CURRENT_DAYS = 7;

    /**
     * @param array $all From ValueFindingsTool::all()
     * @param array $runs The stored runs, each with `module`, `state` and
     *     `ran_at`
     * @param array|null $record `first`, `last` (unix seconds or null),
     *     `first_observed`, `last_observed`; null when the reader sees no
     *     occurrence
     * @param int $now
     * @return array `today`, `range`, `lanes`, `asked`, `record`, `pairs`
     */
    public static function build(array $all, array $runs, $record, $now)
    {
        $asked = array();
        $askedAt = array();
        foreach ($runs as $run) {
            if (!is_array($run) || empty($run['module'])
                || !isset($run['ran_at'])
            ) {
                continue;
            }
            $at = (int)$run['ran_at'];
            $state = (string)($run['state'] ?? '');
            $asked[] = array(
                'module' => (string)$run['module'],
                'at' => $at,
                'state' => $state,
            );
            if ($state === 'ok') {
                $askedAt[(string)$run['module']] = $at;
            }
        }
        usort($asked, function ($a, $b) {
            return array($a['at'], $a['module'])
                <=> array($b['at'], $b['module']);
        });

        $lanes = array();
        foreach ($all['topics'] as $topic) {
            $lanes[$topic['id']] = array(
                'topic' => $topic['id'],
                'label' => $topic['label'],
                'dated' => 0,
                'spans' => 0,
                'instants' => 0,
                'undated' => 0,
                'from' => null,
                'to' => null,
                'current' => 0,
                'cut' => $topic['total'] > ValueFindingsTool::TOPIC_ROWS_CAP,
            );
        }

        $low = null;
        $high = null;
        $listed = array();
        $candidates = array();
        foreach ($all['rows'] as $row) {
            $id = $row['topic'];
            $lane = &$lanes[$id];
            $listed[$id] = ($listed[$id] ?? 0) + 1;
            $shipped = $listed[$id] <= ValueFindingsTool::TOPIC_ROWS_CAP;
            $first = $row['first'] ?? null;
            $last = $row['last'] ?? null;
            $stamps = array_column($row['dates'] ?? array(), 'at');
            if ($first !== null) {
                $stamps[] = $first;
            }
            if ($last !== null) {
                $stamps[] = $last;
            }
            if (empty($stamps)) {
                $lane['undated']++;
                unset($lane);
                continue;
            }
            $lane['dated']++;
            $lane['instants'] += count($row['dates'] ?? array());
            if ($first !== null && $last !== null) {
                $lane['spans']++;
            } elseif ($first !== null || $last !== null) {
                $lane['instants']++;
            }
            $lane['from'] = min($lane['from'] ?? PHP_INT_MAX, min($stamps));
            $lane['to'] = max($lane['to'] ?? PHP_INT_MIN, max($stamps));
            $low = min($low ?? PHP_INT_MAX, $lane['from']);
            $high = max($high ?? PHP_INT_MIN, $lane['to']);

            $current = $last !== null
                && self::isCurrent($last, $row['sources'] ?? array(), $askedAt);
            if ($current) {
                $lane['current']++;
            }
            if ($shipped) {
                $candidates[$id][] = array(
                    'id' => $row['id'],
                    'first' => $first,
                    'last' => $last,
                    'current' => $current,
                );
            }
            unset($lane);
        }

        foreach ($lanes as $id => $lane) {
            $lanes[$id]['bars'] = $lane['dated'] <= self::BARS_CAP;
            if (!$lanes[$id]['bars']) {
                $lanes[$id]['notable'] = self::notable(
                    $candidates[$id] ?? array()
                );
            }
            foreach (array('from', 'to') as $end) {
                if ($lanes[$id][$end] === null) {
                    unset($lanes[$id][$end]);
                }
            }
            if (!$lanes[$id]['cut']) {
                unset($lanes[$id]['cut']);
            }
        }

        $marks = array_column($asked, 'at');
        $marks[] = (int)$now;
        if ($record !== null) {
            foreach (array('first', 'last') as $end) {
                if ($record[$end] !== null) {
                    $marks[] = (int)$record[$end];
                }
            }
        }
        if ($low !== null) {
            $marks[] = $low;
            $marks[] = $high;
        }

        return array(
            'today' => (int)$now,
            'range' => array('from' => min($marks), 'to' => max($marks)),
            'lanes' => array_values($lanes),
            'asked' => $asked,
            'record' => $record,
            'pairs' => (object)($all['pairs'] ?? array()),
        );
    }

    /**
     * Whether a far end was still true when a module that returned it was
     * asked: within CURRENT_DAYS of the newest such ask.
     *
     * @param int $last
     * @param array $sources Module names
     * @param array $askedAt Module => when it was asked
     * @return bool
     */
    private static function isCurrent($last, array $sources, array $askedAt)
    {
        $when = null;
        foreach ($sources as $module) {
            if (isset($askedAt[$module])) {
                $when = max($when ?? PHP_INT_MIN, $askedAt[$module]);
            }
        }
        return $when !== null && $last >= $when - self::CURRENT_DAYS * 86400;
    }

    /**
     * The rows a crowded lane still draws: the longest-lived of those
     * current when asked, the newest to appear and the longest.
     *
     * @param array $rows `id`, `first`, `last`, `current`
     * @return array `current`, `newest`, `longest`: row ids
     */
    private static function notable(array $rows)
    {
        $spans = array_values(array_filter($rows, function ($row) {
            return $row['first'] !== null && $row['last'] !== null;
        }));
        $current = array_values(array_filter($rows, function ($row) {
            return $row['current'];
        }));
        usort($current, function ($a, $b) {
            return ($a['first'] ?? $a['last']) <=> ($b['first'] ?? $b['last']);
        });
        $newest = $rows;
        usort($newest, function ($a, $b) {
            return ($b['first'] ?? $b['last']) <=> ($a['first'] ?? $a['last']);
        });
        usort($spans, function ($a, $b) {
            return ($b['last'] - $b['first']) <=> ($a['last'] - $a['first']);
        });
        $ids = function (array $list) {
            $first = array_slice($list, 0, self::NOTABLE_EACH);
            return array_column($first, 'id');
        };
        return array(
            'current' => $ids($current),
            'newest' => $ids($newest),
            'longest' => $ids($spans),
        );
    }
}
