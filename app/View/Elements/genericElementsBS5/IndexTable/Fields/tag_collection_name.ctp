<?php
/*
 * A tag collection's name, its description after it on the same line, as
 * the events index's title column reads (events-index-table.css).
 */
$collection = $row['TagCollection'] ?? [];
if (!isset($collection['name'])) {
    return;
}
$description = trim((string)($collection['description'] ?? ''));
printf(
    '<span class="te-titlewrap tck-namewrap"><span class="te-title" title="%s">%s</span>%s</span>',
    h($collection['name']),
    h($collection['name']),
    $description === '' ? '' : sprintf('<span class="tck-desc-inline" title="%s">%s</span>', h($description), h($description))
);
