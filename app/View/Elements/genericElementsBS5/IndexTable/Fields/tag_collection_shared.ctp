<?php
/*
 * Who may use a tag collection, as the events index draws a distribution:
 * every organisation on this instance, or its own organisation only.
 */
App::uses('EventCardTool', 'Tools/EventOverview');
$collection = $row['TagCollection'] ?? [];
if (!array_key_exists('all_orgs', $collection)) {
    return;
}
$all = !empty($collection['all_orgs']);
$dist = EventCardTool::distribution($all ? 1 : 0);
$org = $row['Organisation']['name'] ?? null;
$dist['label'] = $all
    ? __('Shared with every organisation on this instance')
    : ($org !== null ? __('Only %s can see and use it', $org) : __('Only its organisation can see and use it'));
$dist['icon'] = $all ? 'fas fa-globe' : 'fas fa-building';
echo $this->EventIndex->distribution($dist);
