<?php
App::uses('EventContextTool', 'Tools/EventOverview');
App::uses('EventCardTool', 'Tools/EventOverview');
App::uses('ValueLabelPriority', 'Tools/ValueIntelligence');
App::uses('ValueTrustTool', 'Tools/ValueIntelligence');

/**
 * The part of the index cards a page of events draws from the events alone:
 * their context lanes, markings, the reader's grade of their creator org,
 * their publish state and distribution. A fixed number of queries for the
 * page, then EventCardTool for each event.
 *
 * Shared by the events index and the feed preview, whose remote events carry
 * the same fields but nothing this instance holds about them.
 */
class EventCardBatch
{
    /**
     * @param array $events rows with Event, Orgc, EventTag (each with its Tag),
     *  GalaxyCluster and SharingGroup
     * @param array $user
     * @param array|null $profile the reader's analyst profile
     * @param array $plan ValueLabelPriority::planFor($profile)
     * @return array keyed as $events: rows, markings, grade, state, distribution
     */
    public static function cards(array $events, array $user, $profile, array $plan)
    {
        $grades = ValueTrustTool::planFor($profile)['grades'];
        $cards = [];
        foreach (self::lanes($events, $user, $profile, $plan) as $k => $lanes) {
            $event = $events[$k];
            $e = $event['Event'];
            $cards[$k] = $lanes + [
                'grade' => EventCardTool::grade($event['Orgc'] ?? [], $grades),
                'state' => EventCardTool::state($e),
                'distribution' => EventCardTool::distribution($e['distribution'] ?? null, $event['SharingGroup'] ?? null),
            ];
        }
        return $cards;
    }

    /**
     * The context lanes and markings of anything carrying tags the way an
     * event does: the events index, and the tag collections index.
     *
     * @param array $items rows with EventTag (each with its Tag) and GalaxyCluster
     * @param array $user
     * @param array|null $profile the reader's analyst profile
     * @param array $plan ValueLabelPriority::planFor($profile)
     * @param array $options `permitted`: pivotLabels()' answer, when the
     *  caller holds it; `withMarkings`: no markings column, the markings lead
     *  the classification row (EventCardTool::rows())
     * @return array keyed as $items: rows, markings
     */
    public static function lanes(array $items, array $user, $profile, array $plan, array $options = [])
    {
        if (empty($items)) {
            return [];
        }
        $withMarkings = !empty($options['withMarkings']);
        $permitted = $options['permitted']
            ?? ClassRegistry::init('AnalystProfile')->pivotLabels($user, $plan)['permitted'];
        $markingNamespaces = ValueLabelPriority::markings($profile);
        $pinned = EventCardTool::pinned($profile);
        $pinnedExtras = array_diff($pinned, $markingNamespaces);

        $contexts = [];
        $pinnedTagNames = [];
        foreach ($items as $k => $item) {
            $contexts[$k] = EventContextTool::rows(
                $item['EventTag'] ?? [],
                $item['GalaxyCluster'] ?? [],
                null,
                [],
                [],
                $profile,
                $permitted
            );
            foreach ($withMarkings ? [] : $contexts[$k]['classification'] as $label) {
                if ($label['kind'] === 'tag' && in_array($label['key'], $pinnedExtras, true)) {
                    $pinnedTagNames[$label['name']] = true;
                }
            }
        }
        // Redis-cached, and bounded by the distinct pinned tags on the page.
        $descriptions = [];
        if ($pinnedTagNames) {
            $Taxonomy = ClassRegistry::init('Taxonomy');
            foreach (array_keys($pinnedTagNames) as $tagName) {
                $descriptions[$tagName] = EventCardTool::tagDescription($Taxonomy->getTaxonomyForTag($tagName));
            }
        }

        $lanes = [];
        foreach ($items as $k => $item) {
            $lanes[$k] = [
                'rows' => EventCardTool::rows($contexts[$k], $profile, $withMarkings),
                'markings' => $withMarkings
                    ? ['slots' => []]
                    : EventCardTool::markings($contexts[$k], $markingNamespaces, $pinned, $descriptions),
            ];
        }
        return $lanes;
    }
}
