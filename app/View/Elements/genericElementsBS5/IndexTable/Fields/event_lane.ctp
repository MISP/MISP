<?php
/*
 * Overmind events index: one context lane — attribution, behaviour or
 * classification (`lane`). The attribution lane also carries the row's
 * popover template, headed by EventCard.subject (id, info) where the row
 * names one (a tag collection, an attribute), else by the event.
 *
 * `add`: fn($row) → items for EventIndexHelper::laneAdd(), a + menu at the
 * lane's end (the attribute tables' classification lane).
 */
$card = $row['EventCard'] ?? null;
if ($card === null) {
    return;
}
$ei = $this->EventIndex;
$lane = $field['lane'];
$chips = $card['rows'][$lane];
if (empty($chips)) {
    $html = '<div class="te-ctx"><span class="dk-none">—</span></div>';
} else {
    $html = '<div class="te-ctx" data-dk-lane="' . h($lane) . '">' . $ei->chips($lane, $chips) . '</div>';
}
$add = isset($field['add']) && is_callable($field['add']) ? $ei->laneAdd((array)$field['add']($row)) : '';
echo $add === '' ? $html : '<div class="te-lane-in">' . $html . $add . '</div>';
$subject = $card['subject'] ?? $row['Event'] ?? null;
if ($lane === 'attribution' && $subject !== null) {
    echo $ei->contextTemplate($subject, $card['rows']);
}
