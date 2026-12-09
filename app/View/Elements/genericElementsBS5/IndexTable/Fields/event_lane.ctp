<?php
/*
 * Overmind events index: one context lane — attribution, behaviour or
 * classification (`lane`). The attribution lane also carries the row's
 * popover template, headed by the event, or by EventCard.subject (id, info)
 * for a row that is not one (a tag collection).
 */
$card = $row['EventCard'] ?? null;
if ($card === null) {
    return;
}
$ei = $this->EventIndex;
$lane = $field['lane'];
$chips = $card['rows'][$lane];
if (empty($chips)) {
    echo '<div class="te-ctx"><span class="dk-none">—</span></div>';
} else {
    echo '<div class="te-ctx" data-dk-lane="' . h($lane) . '">' . $ei->chips($lane, $chips) . '</div>';
}
$subject = $row['Event'] ?? $card['subject'] ?? null;
if ($lane === 'attribution' && $subject !== null) {
    echo $ei->contextTemplate($subject, $card['rows']);
}
