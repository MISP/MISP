<?php
App::uses('ValueSignalLoader', 'Tools/ValueIntelligence');
App::uses('ValueTrustTool', 'Tools/ValueIntelligence');
App::uses('ValueVerdictTool', 'Tools/ValueIntelligence');
App::uses('AnalystProfileFormTool', 'Tools/AnalystProfile');

/**
 * How the enrichment answers held for one value counted in its
 * assessment, module by module: what each said, the kind it counted as,
 * its grade and window, the points it moved, and why an answer moved
 * none. Built from the verdict the page already shows, never from a
 * second reading of the answers.
 */
class ValueEnrichmentBreakdownTool
{
    const SIGNALS = array('enrichment.answer', 'enrichment.registration_age');

    /**
     * @param array $in `verdict` (the engine's), `context` (the one it
     *                  scored), `stored` (store rows, any state),
     *                  `profile`, `eligible` (modules that take this
     *                  value), `declared` (module => what it returns,
     *                  `ValueRendererTool::declaredIn`), `now`
     * @return array `rows`, `context_only`, `failed`, `idle`, `totals`,
     *               `counted`, `answered`
     */
    public static function build(array $in)
    {
        $verdict = $in['verdict'];
        $now = (int)($in['now'] ?? time());
        $read = self::read($in);
        $scoring = ValueTrustTool::scoringModules(null,
            (array)($in['declared'] ?? array()));

        $rows = array();
        $contextOnly = array();
        $failed = array();
        $asked = array();
        foreach ((array)$in['stored'] as $run) {
            $module = (string)$run['module'];
            $asked[$module] = true;
            $could = $scoring[$module] ?? null;
            $row = self::rowFor($run, $could, $read, $now);
            if ($row !== null) {
                $rows[] = $row;
            } elseif ($run['state'] === 'ok') {
                $contextOnly[] = $module;
            } else {
                $failed[] = array(
                    'module' => $module,
                    'message' => trim((string)($run['message'] ?? '')),
                );
            }
        }

        $idle = array();
        $eligible = array_flip(array_map('strval',
            (array)($in['eligible'] ?? array())));
        foreach ($read['plan']['grades'] as $module => $grade) {
            if (isset($asked[$module]) || !isset($scoring[$module])
                || !isset($eligible[$module])
                || ValueTrustTool::moduleFactor($read['plan'], $module) <= 0
            ) {
                continue;
            }
            $idle[] = array('module' => (string)$module, 'grade' => $grade);
        }

        $totals = array('lean' => 0, 'strength' => 0);
        $counted = 0;
        foreach ($rows as $row) {
            $counted += empty($row['parts']) ? 0 : 1;
            foreach ($row['parts'] as $part) {
                $totals[$part['axis']] += $part['points'];
            }
        }
        // What counted, then what answered and did not, then what failed.
        $rank = function (array $row) {
            if (!empty($row['parts'])) {
                return 0;
            }
            return $row['state'] === 'ok' ? 1 : 2;
        };
        usort($rows, function ($a, $b) use ($rank) {
            return $rank($a) - $rank($b)
                ?: strcmp($a['module'], $b['module']);
        });
        $answered = 0;
        foreach ((array)$in['stored'] as $run) {
            $answered += $run['state'] === 'ok' ? 1 : 0;
        }
        $lean = $verdict['lean'] ?? null;
        $threat = ($totals['lean'] >= 0) !== ($lean === 'benign');
        return array(
            'rows' => $rows,
            'context_only' => array_values(array_unique($contextOnly)),
            'failed' => $failed,
            'idle' => $idle,
            'totals' => $totals + array(
                'argues' => $totals['lean'] === 0
                    ? null
                    : ($threat ? 'threat' : 'harmless'),
            ),
            'counted' => $counted,
            'answered' => $answered,
            'asked' => count($asked),
        );
    }

    /**
     * Everything the rows are read against: the verdict's points and
     * notes per module, each module's verdict and registration reading,
     * the profile's entries, plan and kind labels.
     *
     * @param array $in As `build()`
     * @return array
     */
    private static function read(array $in)
    {
        $verdict = $in['verdict'];
        $context = $in['context'];
        $answer = ValueSignalLoader::get('enrichment.answer');
        $registration = ValueSignalLoader::get(
            'enrichment.registration_age');
        $entries = self::entries($in['profile']);
        $read = array(
            'lean' => $verdict['lean'] ?? null,
            'answer' => $answer,
            'answer_entry' => $entries['enrichment.answer'] ?? array(),
            'plan' => ValueTrustTool::modulePlanFor($in['profile']),
            'labels' => self::kindLabels($answer),
            'points' => self::pointsByModule($verdict),
            'notes' => array(),
            'verdicts' => array(),
            'readings' => array(),
            'young' => null,
        );
        foreach ((array)($verdict['not_counted'] ?? array()) as $note) {
            if (in_array($note['id'] ?? null, self::SIGNALS, true)
                && !empty($note['module'])
            ) {
                $read['notes'][$note['module']][] = (string)$note['note'];
            }
        }
        if ($answer !== null) {
            foreach ($answer->verdicts($context, $read['answer_entry'])
                as $one
            ) {
                $read['verdicts'] += array((string)$one['module'] => $one);
            }
        }
        if ($registration !== null) {
            $readings = $registration->readings($context,
                $entries['enrichment.registration_age'] ?? array());
            if ($readings !== null) {
                $read['young'] = $readings['thresholds']['young_days'];
                foreach ($readings['readings'] as $one) {
                    $read['readings'] += array($one['module'] => $one);
                }
            }
        }
        return $read;
    }

    /**
     * One stored answer's row, or null for one that is only context
     * (`ok`) or failed and could never score.
     *
     * @param array $run A store row
     * @param array|null $could The shapes the module can score through
     * @param array $read From `read()`
     * @param int $now
     * @return array|null
     */
    private static function rowFor(array $run, $could, array $read, $now)
    {
        $module = (string)$run['module'];
        $labels = $read['labels'];
        $factor = ValueTrustTool::moduleFactor($read['plan'], $module);
        $row = array(
            'module' => $module,
            'state' => $run['state'],
            'ran_at' => (int)$run['last_run'],
            'ago' => self::ago((int)$run['last_run'], $now),
            'grade' => ValueTrustTool::moduleGrade($read['plan'], $module),
            'factor' => $factor,
            'parts' => self::parts($read['points'][$module] ?? null,
                $read['lean']),
            'reasons' => $read['notes'][$module] ?? array(),
            'kind' => null,
            'said' => null,
            'said_full' => null,
            'window' => null,
        );
        $kindOf = function () use ($could, $run, $labels) {
            $kind = EnrichmentAnswer::kindOf($could[0],
                $run['type'] ?? null);
            return $labels[$kind] ?? $kind;
        };
        if ($run['state'] !== 'ok') {
            if ($could === null) {
                return null;
            }
            $message = trim((string)($run['message'] ?? ''));
            $row['said'] = $message === ''
                ? __('no answer')
                : self::firstSentence($message);
            $row['said_full'] = $message;
            $row['kind'] = $kindOf();
            $row['reasons'] = array(sprintf($factor > 0.0
                ? __('Failed, so it counted nothing. Once it answers, it'
                    . ' counts as %s.')
                : __('Failed, and this profile does not grade it. Graded'
                    . ' and answering, it would count as %s.'),
                $row['kind']));
            return $row;
        }
        if (isset($read['verdicts'][$module])) {
            $one = $read['verdicts'][$module];
            $window = $read['answer']->windowOf($read['answer_entry'], $one);
            $row['said'] = (string)$one['word'];
            $row['kind'] = $labels[$one['kind']] ?? $one['kind'];
            $row['window'] = self::windowText((int)$window['hours'],
                (int)$one['ran_at'], $now);
            return $row;
        }
        if (isset($read['readings'][$module])) {
            $one = $read['readings'][$module];
            $row['said'] = sprintf(
                __('registered %1$s, %2$s days before its first report'),
                date('Y-m-d', (int)$one['created']),
                number_format((int)$one['age_days'])
            );
            $row['kind'] = $labels['registration'];
            if (empty($row['parts']) && empty($row['reasons'])
                && $one['tier'] === null && $read['young'] !== null
            ) {
                $row['reasons'][] = sprintf(__('No points: only a domain'
                    . ' registered at most %s days before its first report'
                    . ' counts.'), $read['young']);
            }
            return $row;
        }
        if ($could === null) {
            return null;
        }
        $row['said'] = __('answered without a verdict');
        $row['kind'] = $kindOf();
        if (empty($row['reasons'])) {
            $row['reasons'][] = __('Nothing in this answer was strong'
                . ' enough to count either way.');
        }
        return $row;
    }

    /**
     * How many modules moved the score, from the verdict alone: what the
     * button on the verdict says before its breakdown is fetched.
     *
     * @param array $verdict
     * @return int
     */
    public static function countedIn(array $verdict)
    {
        return count(self::pointsByModule($verdict));
    }

    /**
     * Each enrichment signal row's points, per module and axis.
     *
     * @param array $verdict
     * @return array module => `lean` and/or `strength`
     */
    private static function pointsByModule(array $verdict)
    {
        $rows = array();
        foreach ((array)($verdict['ledger'] ?? array()) as $group) {
            foreach ((array)($group['signals'] ?? array()) as $row) {
                $rows[] = array('strength', $row);
            }
        }
        foreach ((array)($verdict['lean_ledger'] ?? array()) as $row) {
            $rows[] = array('lean', $row);
        }
        $out = array();
        foreach ($rows as list($axis, $row)) {
            if (!in_array($row['id'] ?? null, self::SIGNALS, true)
                || empty($row['module']) || !isset($row['contribution'])
            ) {
                continue;
            }
            $out[$row['module']][$axis] = ($out[$row['module']][$axis] ?? 0)
                + (int)$row['contribution'];
        }
        return $out;
    }

    /**
     * @param array|null $points `lean` and/or `strength`
     * @param string|null $lean
     * @return array
     */
    private static function parts($points, $lean)
    {
        $parts = array();
        foreach (array('lean', 'strength') as $axis) {
            if (isset($points[$axis])) {
                $parts[] = AnalystProfileFormTool::contributionPart($axis,
                    $points[$axis], $lean, true);
            }
        }
        return $parts;
    }

    /**
     * The profile's entry for each enrichment signal.
     *
     * @param array|null $profile
     * @return array id => entry
     */
    private static function entries($profile)
    {
        $signals = $profile['parameters']['signals']
            ?? ($profile['signals'] ?? array());
        $out = array();
        foreach ((array)$signals as $entry) {
            if (is_array($entry)
                && in_array($entry['id'] ?? null, self::SIGNALS, true)
            ) {
                $out[$entry['id']] = $entry;
            }
        }
        return $out;
    }

    /**
     * @param object|null $answer The enrichment.answer signal
     * @return array kind id => label
     */
    private static function kindLabels($answer)
    {
        $labels = array('registration' => __('Registration date'));
        foreach ((array)($answer->tuning_by_kind['kinds'] ?? array()) as $kind) {
            $labels[$kind['id']] = $kind['label'];
        }
        return $labels;
    }

    /**
     * @param int $hours
     * @param int $ranAt
     * @param int $now
     * @return string
     */
    private static function windowText($hours, $ranAt, $now)
    {
        if ($hours <= 0) {
            return __('never stops counting');
        }
        $until = $ranAt + $hours * 3600;
        return $until > $now
            ? sprintf(__('counts until %s'), date('j M Y', $until))
            : sprintf(__('stopped counting on %s'), date('j M Y', $until));
    }

    /**
     * A module's error, cut to its first sentence: the popover never
     * scrolls, and the whole message is its tooltip.
     *
     * @param string $message
     * @return string
     */
    private static function firstSentence($message)
    {
        $first = preg_split('/(?<=[.!?])\s+/', $message, 2)[0];
        return mb_strlen($first) > 90 ? mb_substr($first, 0, 89) . '…' : $first;
    }

    /**
     * @param int $then
     * @param int $now
     * @return string
     */
    private static function ago($then, $now)
    {
        $days = (int)floor(max(0, $now - $then) / 86400);
        if ($days === 0) {
            return __('today');
        }
        if ($days === 1) {
            return __('yesterday');
        }
        if ($days < 60) {
            return sprintf(__('%s days ago'), $days);
        }
        return sprintf(__('%s months ago'), (int)round($days / 30));
    }
}
