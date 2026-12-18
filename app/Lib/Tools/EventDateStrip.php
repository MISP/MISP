<?php
App::uses('ValueStatsTool', 'Tools/ValueIntelligence');
App::uses('RailCard', 'Tools/RailCards');

/**
 * The Event date strip an events index draws in its filter bar: how many
 * events fall on each day of their date over every filter but the date's
 * own, at the strip's grain, and the figures of the events the date keeps.
 */
class EventDateStrip
{
    /**
     * A filter bound as a day: `7d` (that long ago), a timestamp or a date.
     *
     * @param mixed $value
     * @return string|null `Y-m-d`, null when empty or unreadable
     */
    public static function day($value)
    {
        $value = trim((string)$value);
        if ($value === '' || $value === '0') {
            return null;
        }
        if (preg_match('/^(\d+)([dhms])$/i', $value, $match)) {
            $seconds = ['d' => 86400, 'h' => 3600, 'm' => 60, 's' => 1][strtolower($match[2])];
            return date('Y-m-d', time() - (int)$match[1] * $seconds);
        }
        $time = ctype_digit($value) ? (int)$value : strtotime($value);
        return $time ? date('Y-m-d', $time) : null;
    }

    /**
     * @param Model $Event
     * @param array $conditions the index's conditions without its date filter
     * @param string|null $from first day the date filter keeps
     * @param string|null $to last day it keeps
     * @param string $today `Y-m-d`
     * @return array histogram (`ValueStatsTool::timeHistogram()` plus its
     *               scale, null without events), total (events beside the
     *               date filter), count, attributes, latest, latest_ago and
     *               period (whether a date filter is on), for the events kept
     */
    public static function build(Model $Event, array $conditions, $from, $to, $today)
    {
        $rows = $Event->find('all', [
            'recursive' => -1,
            'callbacks' => false,
            'conditions' => $conditions,
            'fields' => [
                'Event.date',
                'COUNT(Event.id) AS event_count',
                'SUM(Event.attribute_count) AS attribute_count',
            ],
            'group' => ['Event.date'],
        ]);
        $days = [];
        $out = [
            'total' => 0,
            'count' => 0,
            'attributes' => 0,
            'latest' => null,
            'latest_ago' => null,
            'period' => $from !== null || $to !== null,
        ];
        foreach ($rows as $row) {
            $day = (string)$row['Event']['date'];
            if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $day)) {
                continue;
            }
            $count = (int)$row[0]['event_count'];
            $days[$day] = $count;
            $out['total'] += $count;
            if (($from !== null && $day < $from) || ($to !== null && $day > $to)) {
                continue;
            }
            $out['count'] += $count;
            $out['attributes'] += (int)$row[0]['attribute_count'];
            if ($out['latest'] === null || $day > $out['latest']) {
                $out['latest'] = $day;
            }
        }
        if ($out['latest'] !== null) {
            $out['latest_ago'] = $out['latest'] >= $today
                ? __('today')
                : RailCard::ago(strtotime($out['latest']));
        }

        $out['histogram'] = null;
        if (!empty($days)) {
            ksort($days);
            // A year back at least, so a recent organisation's bars sit in context.
            $yearAgo = date('Y-m-d', strtotime(substr($today, 0, 7) . '-01 -12 months'));
            $span = [
                'from' => min(array_key_first($days), $yearAgo),
                'to' => max(array_key_last($days), $today),
            ];
            $histogram = ValueStatsTool::timeHistogram($span, $days);
            $histogram['scale'] = ValueStatsTool::timeScale($histogram);
            $out['histogram'] = $histogram;
        }
        return $out;
    }
}
