<?php
/*
 * A taxonomy tag's state on this instance as one glyph, as the events index
 * draws its publish state: created, hidden or not created. Reads `state`
 * (Taxonomy::describeEntries()); styles in taxonomy-tags.css.
 */
$states = [
    'created' => ['fa-circle-check', __('Created on this instance')],
    'hidden' => ['fa-eye-slash', __('Created, but hidden: it cannot be attached')],
    'missing' => ['fa-plus', __('Not created on this instance yet')],
];
$state = $row['state'] ?? null;
if (!isset($states[$state])) {
    return;
}
[$icon, $title] = $states[$state];
printf(
    '<span class="te-st ttk-st is-%s" role="img" title="%s" aria-label="%s"><i class="fas %s" aria-hidden="true"></i></span>',
    h($state),
    h($title),
    h($title),
    $icon
);
