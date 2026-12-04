<?php
// Overmind galaxy clusters index: the publish state as one glyph, as the events index draws it.
$cluster = $row['GalaxyCluster'] ?? [];
if (!empty($cluster['default'])) {
    printf(
        '<span class="te-st te-faint" role="img" title="%s" aria-label="%s">—</span>',
        h(__('Shipped with the galaxy library: nothing to publish')),
        h(__('Shipped with the galaxy library: nothing to publish'))
    );
    return;
}
[$class, $icon, $title] = !empty($cluster['published'])
    ? ['is-pub', 'fa-circle-check', __('Published')]
    : ['is-unpub', 'fa-floppy-disk', __('Unpublished')];
printf(
    '<span class="te-st %s" role="img" title="%s" aria-label="%s"><i class="fas %s" aria-hidden="true"></i></span>',
    $class,
    h($title),
    h($title),
    $icon
);
