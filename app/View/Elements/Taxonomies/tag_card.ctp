<?php
/*
 * One tag in the card view of a taxonomy's Tags tab, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on the
 * events index's card (events-index-cards.css) like a galaxy's clusters; its
 * own parts are .ttk-* in taxonomy-tags.css. The tag is drawn as the table
 * draws it (tag_name), its meaning under it.
 *
 * $row is an entry of Taxonomy::describeEntries(), with its events,
 * attributes, usage and last_event (TaxonomiesController::taxonomy_tags()).
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$ei = $this->EventIndex;
$state = $row['state'] ?? 'missing';
$tag = $row['existing_tag']['Tag'] ?? null;
$tagId = (int)($tag['id'] ?? 0);
$twoLevel = $row['value'] !== null;
$hex = function ($colour) {
    return preg_match('/^#[0-9a-f]{3}(?:[0-9a-f]{3})?$/i', (string)$colour) ? strtolower($colour) : null;
};
$colour = $hex($tag['colour'] ?? null) ?? $hex($row['colour'] ?? null);
// What the table's Meaning column reads: the value, or a one-level tag's expanded form
$meaning = $twoLevel ? $row['value_label'] : $row['expanded'];
$description = trim((string)($row['description'] ?? ''));
$score = isset($row['numerical_value']) && is_numeric($row['numerical_value']) ? $row['numerical_value'] + 0 : null;
$states = [
    'created' => ['fas fa-circle-check', __('Created'), __('Created on this instance')],
    'hidden' => ['fas fa-eye-slash', __('Hidden'), __('Created, but hidden: it cannot be attached')],
    'missing' => ['fas fa-plus', __('Not created'), __('Not created on this instance yet')],
];
[$stateIcon, $stateLabel, $stateTitle] = $states[$state];

// A count above zero opens the list behind it, as on a cluster's card
$count = function ($n, $url, $icon, $title) {
    $inner = '<i class="' . $icon . '" aria-hidden="true"></i><b>' . h(EventCardTool::compactCount((int)$n)) . '</b>';
    return $n && $url
        ? sprintf('<a class="dk-n" href="%s" title="%s">%s</a>', h($url), h($title), $inner)
        : sprintf('<span class="dk-n%s" title="%s">%s</span>', $n ? '' : ' is-zero', h($title), $inner);
};
$events = (int)($row['events'] ?? 0);
$attributes = (int)($row['attributes'] ?? 0);
?>
<article class="dk-card ttk-card is-<?= h($state) ?>" data-tag-name="<?= h($row['tag']) ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="misp-icon misp-icon-taxonomy misp-simple" aria-hidden="true"></i>
        </span>
        <?php if ($tagId): ?>
            <span class="dk-id">#<?= $tagId ?></span>
        <?php endif; ?>
        <span class="ttk-state is-<?= h($state) ?>" title="<?= h($stateTitle) ?>"><i class="<?= $stateIcon ?>" aria-hidden="true"></i><?= h($stateLabel) ?></span>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="ttk-chip">
        <?= $this->element('genericElementsBS5/IndexTable/Fields/tag_name', [
            'row' => $row,
            'field' => ['data_path' => 'existing_tag.Tag', 'uncreated' => true],
            'viewMode' => 'card',
        ]) ?>
    </div>
    <h3 class="dk-title ttk-meaning">
        <?php if ($tagId && $this->Acl->canAccess('tags', 'index')): ?>
            <a href="<?= h($this->TagChip->indexUrl($tag['name'] ?? $row['tag'])) ?>" title="<?= h($meaning) ?>"><?= h($meaning) ?></a>
        <?php else: ?>
            <span title="<?= h($meaning) ?>"><?= h($meaning) ?></span>
        <?php endif; ?>
    </h3>
    <p class="ttk-desc" title="<?= h($description) ?>">
        <?= $description === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($description) ?>
    </p>

    <div class="dk-meta ttk-meta">
        <?php if ($twoLevel): ?>
            <span title="<?= h(__('Predicate %s', $row['predicate'])) ?>"><i class="fas fa-list-ul" aria-hidden="true"></i><?= h($row['predicate_label']) ?></span>
        <?php endif; ?>
        <?php if (!empty($row['exclusive'])): ?>
            <span title="<?= h(__('Only one value at a time under this predicate')) ?>"><i class="fas fa-code-fork" aria-hidden="true"></i><?= __('One at a time') ?></span>
        <?php endif; ?>
        <?php if ($score !== null): ?>
            <span title="<?= h(__('The numerical value its tag carries')) ?>"><i class="fas fa-gauge" aria-hidden="true"></i><?= h(__('Score %s', $score)) ?></span>
        <?php endif; ?>
        <?php if (!empty($row['last_event'])): ?>
            <span class="dk-when" title="<?= h(__('Its latest event is dated %s', date('Y-m-d', $row['last_event']))) ?>"><i class="fa-regular fa-calendar" aria-hidden="true"></i><?= h(EventCardTool::ago($row['last_event'], time())) ?></span>
        <?php endif; ?>
    </div>

    <div class="dk-foot">
        <?= $count($events, $tagId ? $baseurl . '/events/index/searchtag:' . $tagId : '', 'misp-icon misp-icon-event misp-simple text-event', $ei->plural($events, '%s event carries it', '%s events carry it')) ?>
        <?= $count($attributes, $tagId ? $baseurl . '/attributes/index?tags=' . $tagId : '', 'misp-icon misp-icon-attribute misp-simple text-attribute', $ei->plural($attributes, '%s attribute carries it', '%s attributes carry it')) ?>
        <?php if ($colour !== null): ?>
            <span class="ttk-hex" title="<?= h(__('Its colour')) ?>"><i style="background: <?= h($colour) ?>;" aria-hidden="true"></i><?= h($colour) ?></span>
        <?php endif; ?>
    </div>
</article>
