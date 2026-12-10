<?php
/*
 * One tag in the card view of the tags index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on the
 * events index's card like a taxonomy's tags (Taxonomies/tag_card, .ttk-*);
 * its own parts are .tgk-* in tags-index.css.
 *
 * $tagFacts (taxonomy entry, galaxy cluster, latest event) comes from
 * Tag::indexCardFacts(); $renameUrl, when the reader may rename tags, makes
 * the chip renamable on a double-click (js/tag-rename.js).
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$tag = $row['Tag'] ?? [];
if (empty($tag['id'])) {
    return;
}
$ei = $this->EventIndex;
$id = (int)$tag['id'];
$name = (string)$tag['name'];
$facts = ($tagFacts ?? [])[$id] ?? ['taxonomy' => null, 'cluster' => null, 'last_event' => null];
$taxonomy = $facts['taxonomy'];
$cluster = $facts['cluster'];
$colon = strpos($name, ':');

if (!empty($tag['is_galaxy'])) {
    $kind = 'galaxy';
} elseif ($taxonomy !== null) {
    $kind = 'taxonomy';
} elseif ($colon > 0) {
    $kind = 'namespace';
} else {
    $kind = 'free';
}
$namespace = $colon > 0 ? substr($name, 0, $colon) : '';
// What follows the namespace, the value of a predicate="value" tag
$leaf = $colon > 0 ? substr($name, $colon + 1) : $name;
if (preg_match('/="(.*)"$/s', $leaf, $m)) {
    $leaf = $m[1];
}
$leaf = trim($leaf) === '' ? $name : $leaf;

$meaning = $leaf;
$description = '';
$missing = '';
switch ($kind) {
    case 'taxonomy':
        $meaning = ($taxonomy['expanded'] ?? '') !== '' ? $taxonomy['expanded'] : $leaf;
        $description = (string)($taxonomy['description'] ?? '');
        $missing = $taxonomy['entry']
            ? __('No description')
            : __('Not in the vocabulary of %s', $taxonomy['namespace']);
        break;
    case 'galaxy':
        $meaning = $cluster['value'] ?? $leaf;
        $description = (string)($cluster['description'] ?? '');
        $missing = $cluster === null ? __('No galaxy cluster of yours carries this tag') : __('No description');
        break;
    default:
        $missing = __('No description');
}
$description = trim($description);

$icons = [
    'taxonomy' => ['misp-icon misp-icon-taxonomy misp-simple', __('A taxonomy\'s tag')],
    'galaxy' => ['misp-icon misp-icon-galaxy misp-simple', __('A galaxy cluster\'s tag')],
    'namespace' => ['fas fa-tags', __('A tag with a namespace no taxonomy defines')],
    'free' => ['fas fa-tag', __('A free-text tag')],
];
[$kindIcon, $kindTitle] = $icons[$kind];

$hex = preg_match('/^#[0-9a-f]{3}(?:[0-9a-f]{3})?$/i', (string)($tag['colour'] ?? '')) ? strtolower($tag['colour']) : null;
$score = isset($tag['numerical_value']) && is_numeric($tag['numerical_value']) ? $tag['numerical_value'] + 0 : null;

// Where the tag comes from
switch ($kind) {
    case 'taxonomy':
        $source = $this->element('Taxonomies/tile', ['namespace' => $taxonomy['namespace'], 'size' => '16px'])
            . sprintf(
                '<a href="%s" title="%s">%s</a>',
                h($baseurl . '/taxonomies/view/' . $taxonomy['id']),
                h(__('Open the taxonomy %s', $taxonomy['namespace'])),
                h($taxonomy['namespace'])
            )
            . ($taxonomy['enabled'] ? '' : '<span class="tgk-off" title="' . h(__('Its tags cannot be attached while the taxonomy is disabled')) . '">' . h(__('disabled')) . '</span>');
        break;
    case 'galaxy':
        if ($cluster === null) {
            $source = '<i class="misp-icon misp-icon-galaxy misp-simple" aria-hidden="true"></i><span class="dk-none">' . h(__('No cluster you can see')) . '</span>';
            break;
        }
        $galaxy = $cluster['galaxy'];
        $glyph = !empty($galaxy['icon']) ? $this->FontAwesome->getClass($galaxy['icon']) : 'fas fa-shapes';
        $source = sprintf('<i class="%s tgk-gx" aria-hidden="true"></i>', h($glyph))
            . (!empty($galaxy['id'])
                ? sprintf('<a href="%s" title="%s">%s</a>', h($baseurl . '/galaxies/view/' . (int)$galaxy['id']), h(__('Open the galaxy %s', $galaxy['name'])), h($galaxy['name']))
                : '')
            . '<i class="fas fa-chevron-right tgk-sep" aria-hidden="true"></i>'
            . sprintf('<a href="%s" title="%s">%s</a>', h($baseurl . '/galaxy_clusters/view/' . $cluster['id']), h(__('Open the cluster %s', $cluster['value'])), h($cluster['value']));
        break;
    case 'namespace':
        $source = '<i class="fas fa-tags" aria-hidden="true"></i><code>' . h($namespace) . '</code><span class="dk-none">' . h(__('no taxonomy')) . '</span>';
        break;
    default:
        $source = '<span class="dk-none">' . h(__('Free text')) . '</span>';
}

// Who may attach it
$restriction = $this->element('genericElementsBS5/IndexTable/Fields/tag_restriction', [
    'row' => $row,
    'field' => ['anyone' => true],
    'viewMode' => 'card',
]);
$line = function ($icon, $label, $content) {
    return '<dt class="dk-rl"><i class="' . $icon . '" aria-hidden="true"></i>' . h($label) . '</dt>'
        . '<dd class="dk-ctx">' . $content . '</dd>';
};

// A count above zero opens the list behind it, as on a taxonomy tag's card
$count = function ($n, $url, $icon, $title) {
    $inner = '<i class="' . $icon . '" aria-hidden="true"></i><b>' . h(EventCardTool::compactCount((int)$n)) . '</b>';
    return $n
        ? sprintf('<a class="dk-n" href="%s" title="%s">%s</a>', h($url), h($title), $inner)
        : sprintf('<span class="dk-n is-zero" title="%s">%s</span>', h($title), $inner);
};
$events = isset($tag['count']) ? (int)$tag['count'] : null;
$attributes = isset($tag['attribute_count']) ? (int)$tag['attribute_count'] : null;
?>
<article class="dk-card ttk-card tgk-card is-<?= h($kind) ?><?= empty($tag['hide_tag']) ? '' : ' is-hidden' ?>" data-tag-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead" title="<?= h($kindTitle) ?>">
            <i class="<?= h($kindIcon) ?>" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <span class="tgk-flags">
            <?php if (!empty($tag['hide_tag'])): ?>
                <span class="ttk-state is-hidden" title="<?= h(__('Hidden: the pickers do not offer it')) ?>"><i class="fas fa-eye-slash" aria-hidden="true"></i><?= h(__('Hidden')) ?></span>
            <?php endif; ?>
            <?php if (!empty($tag['local_only'])): ?>
                <span class="ttk-state tgk-local" title="<?= h(__('Only attached locally: it never leaves this instance')) ?>"><i class="fas fa-user-lock" aria-hidden="true"></i><?= h(__('Local only')) ?></span>
            <?php endif; ?>
            <?php if (empty($tag['exportable'])): ?>
                <span class="ttk-state tgk-kept" title="<?= h(__('Stripped from exports and synchronisation')) ?>"><i class="fas fa-ban" aria-hidden="true"></i><?= h(__('Not exported')) ?></span>
            <?php endif; ?>
        </span>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="ttk-chip">
        <?= $this->element('genericElementsBS5/IndexTable/Fields/tag_name', [
            'row' => $row,
            'field' => ['data_path' => 'Tag', 'source' => false, 'rename' => $renameUrl ?? null],
            'viewMode' => 'card',
        ]) ?>
    </div>
    <h3 class="dk-title ttk-meaning"><span title="<?= h($meaning) ?>"><?= h($meaning) ?></span></h3>
    <p class="ttk-desc" title="<?= h($description) ?>">
        <?= $description === '' ? '<span class="dk-none">' . h($missing) . '</span>' : h($description) ?>
    </p>

    <dl class="dk-rows tgk-rows">
        <?= $line('fas fa-sitemap', __('Source'), '<span class="tgk-src">' . $source . '</span>') ?>
        <?= $line('fas fa-user-shield', __('Taggable by'), $restriction) ?>
    </dl>

    <div class="dk-meta ttk-meta">
        <?php if ($score !== null): ?>
            <span title="<?= h(__('The numerical value it carries')) ?>"><i class="fas fa-gauge" aria-hidden="true"></i><?= h(__('Score %s', $score)) ?></span>
        <?php endif; ?>
        <?php if (!empty($facts['last_event'])): ?>
            <span class="dk-when" title="<?= h(__('Its latest event is dated %s', date('Y-m-d', $facts['last_event']))) ?>"><i class="fa-regular fa-calendar" aria-hidden="true"></i><?= h(__('Last event %s', EventCardTool::ago($facts['last_event'], time()))) ?></span>
        <?php elseif ($events === 0 && $attributes === 0): ?>
            <span class="dk-none" title="<?= h(__('No event or attribute you can see carries it')) ?>"><i class="fa-regular fa-calendar" aria-hidden="true"></i><?= h(__('Never used')) ?></span>
        <?php endif; ?>
    </div>

    <div class="dk-foot">
        <?php if ($events !== null): ?>
            <?= $count($events, $baseurl . '/events/index/searchtag:' . $id, 'misp-icon misp-icon-event misp-simple text-event', $ei->plural($events, '%s event carries it', '%s events carry it')) ?>
        <?php endif; ?>
        <?php if ($attributes !== null): ?>
            <?= $count($attributes, $baseurl . '/attributes/index?tags=' . $id, 'misp-icon misp-icon-attribute misp-simple text-attribute', $ei->plural($attributes, '%s attribute carries it', '%s attributes carry it')) ?>
        <?php endif; ?>
        <?php if ($hex !== null): ?>
            <span class="ttk-hex" title="<?= h(__('Its colour')) ?>"><i style="background: <?= h($hex) ?>;" aria-hidden="true"></i><?= h($hex) ?></span>
        <?php endif; ?>
    </div>
</article>
