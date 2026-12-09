<?php

/**
 * The figures of a periodic summary, read from the events
 * User::collectPeriodicSummary() fetched: the email template and the
 * summary page draw the same counts and rankings from here.
 */
class PeriodicSummaryTool
{
    const MITRE_TAG_PREFIX = 'misp-galaxy:mitre-attack-pattern="';

    /**
     * @param array $events fetchEvent() rows
     * @param DateTime $start the period's first moment: a correlation is new
     *                        when its attribute changed since
     * @return array
     */
    public static function digest(array $events, DateTime $start)
    {
        $digest = [
            'event_number' => count($events),
            'attribute_number' => 0,
            'object_number' => 0,
            'event_report_number' => 0,
            'proposal_number' => 0,
            'attribute_types' => [],
            'object_types' => [],
            'all_event_report' => [],
            'all_tag_amount' => [],
            'tag_color_mapping' => [],
            'tag_rows' => [],
            'mitre_attack_techniques' => [],
            'new_correlations' => [],
            'creator_orgs' => [],
        ];
        $processed = [];
        $startTs = intval($start->format('U'));

        foreach ($events as $event) {
            $seen = [];
            if (isset($event['Orgc']['id'])) {
                $digest['creator_orgs'][$event['Orgc']['id']] = true;
            }
            $digest['attribute_number'] += count($event['Attribute']);
            $digest['object_number'] += count($event['Object']);
            $digest['event_report_number'] += count($event['EventReport']);
            $digest['proposal_number'] += count($event['ShadowAttribute']);

            foreach ($event['EventTag'] as $eventTag) {
                self::countTag($digest, $seen, $eventTag);
            }

            $lightAttributes = [];
            foreach ($event['Attribute'] as $attribute) {
                self::countAttribute($digest, $seen, $lightAttributes, $attribute);
            }
            foreach ($event['Object'] as $object) {
                if (empty($object['Attribute'])) {
                    continue;
                }
                if (empty($digest['object_types'][$object['name']])) {
                    $digest['object_types'][$object['name']] = 0;
                }
                $digest['object_types'][$object['name']]++;
                $digest['attribute_number'] += count($object['Attribute']);
                foreach ($object['Attribute'] as $attribute) {
                    self::countAttribute($digest, $seen, $lightAttributes, $attribute);
                }
            }

            foreach ($event['EventReport'] as $report) {
                $digest['all_event_report'][] = [
                    'uuid' => $report['uuid'],
                    'name' => $report['name'],
                    'event_id' => $report['event_id'],
                    'event_info' => $event['Event']['info'],
                    'timestamp' => $report['timestamp'] ?? null,
                ];
            }

            if (empty($event['RelatedEvent'])) {
                continue;
            }
            $relatedById = [];
            foreach ($event['RelatedEvent'] as $related) {
                $relatedById[$related['Event']['id']] = $related['Event'];
            }
            foreach ($event['RelatedAttribute'] as $attributeId => $relatedAttributes) {
                $changed = intval($lightAttributes[$attributeId]['timestamp']) >= $startTs;
                foreach ($relatedAttributes as $relatedAttribute) {
                    $id = sprintf('%s-%s', $relatedAttribute['attribute_id'], $attributeId);
                    $reversed = sprintf('%s-%s', $attributeId, $relatedAttribute['attribute_id']);
                    // The same correlation seen from its other side
                    if (!$changed || isset($processed[$id])) {
                        continue;
                    }
                    $source = $event['Event'];
                    $source['Orgc'] = $event['Orgc'];
                    $digest['new_correlations'][] = [
                        'source_event' => $source,
                        'target_event' => $relatedById[$relatedAttribute['id']],
                        'attribute_value' => $relatedAttribute['value'],
                        'attribute_type' => $lightAttributes[$attributeId]['type'],
                    ];
                    $processed[$reversed] = true;
                }
            }
        }

        $digest['creator_orgs'] = count($digest['creator_orgs']);
        $digest['unique_tag_number'] = count($digest['all_tag_amount']);
        arsort($digest['attribute_types']);
        arsort($digest['object_types']);
        arsort($digest['all_tag_amount']);
        $amounts = $digest['all_tag_amount'];
        uasort($digest['mitre_attack_techniques'], function ($tag1, $tag2) use ($amounts) {
            return ($amounts[$tag1['Tag']['name']] < $amounts[$tag2['Tag']['name']]) ? 1 : -1;
        });

        $digest['top_attribute_types'] = array_slice($digest['attribute_types'], 0, 10);
        $digest['top_object_types'] = array_slice($digest['object_types'], 0, 10);
        $digest['top_all_tag_amount'] = array_slice($digest['all_tag_amount'], 0, 10);
        $digest['top_mitre_attack_techniques'] = array_slice($digest['mitre_attack_techniques'], 0, 10);
        return $digest;
    }

    /**
     * The trend analysis of User::collectPeriodicSummary() laid out for a
     * table: periods oldest first, and per namespace its tags, the most
     * frequent in the latest period first. A cell holds how many of the
     * period's events carry the tag, their share, and the change in events
     * since the period before.
     *
     * @param array $trendData ['trendAnalysis' => Event::getTrendsForTagsFromEvents(), 'tagFilterPrefixes' => string[]]
     * @return array ['periods' => [['start', 'end', 'events']], 'namespaces' => [prefix => [['tag', 'cells' => [['count', 'share', 'change']]]]], 'max' => float]
     */
    public static function trends(array $trendData)
    {
        $analysis = $trendData['trendAnalysis'];
        $starts = $analysis['all_timestamps'];
        $now = time();
        $periods = [];
        foreach ($starts as $i => $start) {
            $periods[] = [
                'start' => (int)$start,
                'end' => $i === 0 ? $now : (int)$starts[$i - 1],
                'events' => (int)($analysis['clustered_events'][$start] ?? 0),
            ];
        }
        $periods = array_reverse($periods);

        $namespaces = [];
        $max = 0;
        foreach ($trendData['tagFilterPrefixes'] as $prefix) {
            if (empty($analysis['all_tags'][$prefix])) {
                continue;
            }
            $rows = [];
            foreach ($analysis['all_tags'][$prefix] as $tag) {
                $cells = [];
                $previous = null;
                foreach ($periods as $period) {
                    $count = (int)($analysis['tag_counts'][$period['start']][$tag] ?? 0);
                    $share = $period['events'] ? $count / $period['events'] : 0;
                    $cells[] = [
                        'count' => $count,
                        'share' => $share,
                        'change' => $previous === null ? null : $count - $previous,
                    ];
                    $previous = $count;
                    $max = max($max, $share);
                }
                $rows[] = ['tag' => $tag, 'cells' => $cells];
            }
            usort($rows, function ($a, $b) {
                $last = count($a['cells']) - 1;
                $byLatest = $b['cells'][$last]['count'] <=> $a['cells'][$last]['count'];
                return $byLatest !== 0 ? $byLatest : strcmp($a['tag'], $b['tag']);
            });
            $namespaces[$prefix] = $rows;
        }
        return ['periods' => $periods, 'namespaces' => $namespaces, 'max' => $max];
    }

    /**
     * @param array $digest
     * @param array $seen tag names already counted for this event
     * @param array $relation an EventTag or AttributeTag row with its Tag
     * @return void
     */
    private static function countTag(array &$digest, array &$seen, array $relation)
    {
        $tag = $relation['Tag'];
        // Only one instance of a tag per event
        if (isset($seen[$tag['name']])) {
            return;
        }
        $seen[$tag['name']] = true;
        if (!isset($digest['all_tag_amount'][$tag['name']])) {
            $digest['all_tag_amount'][$tag['name']] = 1;
            $digest['tag_color_mapping'][$tag['name']] = $tag['colour'];
            $digest['tag_rows'][$tag['name']] = $tag;
        } else {
            $digest['all_tag_amount'][$tag['name']]++;
        }
        $prefix = self::MITRE_TAG_PREFIX;
        if ($tag['is_galaxy'] && substr($tag['name'], 0, strlen($prefix)) === $prefix) {
            $technique = substr($tag['name'], strlen($prefix), strlen($tag['name']) - strlen($prefix) - 1);
            $digest['mitre_attack_techniques'][$technique] = $relation;
        }
    }

    /**
     * @param array $digest
     * @param array $seen
     * @param array $lightAttributes id => timestamp and type, for the correlations
     * @param array $attribute
     * @return void
     */
    private static function countAttribute(array &$digest, array &$seen, array &$lightAttributes, array $attribute)
    {
        $lightAttributes[$attribute['id']] = [
            'timestamp' => $attribute['timestamp'],
            'type' => $attribute['type'],
        ];
        if (empty($digest['attribute_types'][$attribute['type']])) {
            $digest['attribute_types'][$attribute['type']] = 0;
        }
        $digest['attribute_types'][$attribute['type']]++;
        foreach ($attribute['AttributeTag'] as $attributeTag) {
            self::countTag($digest, $seen, $attributeTag);
        }
    }
}
