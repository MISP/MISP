<?php
/*
 * One taxonomy in the card view of the taxonomies index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on the
 * events index's card (events-index-cards.css); the settings, the version and
 * the active tags meter use the table's own elements.
 *
 * $taxonomyFacts (predicates, a sample of tags, scores, exclusivity, shipped
 * version, declared colours) comes from TaxonomiesController::index().
 */
$t = $row['Taxonomy'] ?? [];
if (empty($t['id'])) {
    return;
}
$ei = $this->EventIndex;
$id = (int)$t['id'];
$namespace = (string)($t['namespace'] ?? '');
$viewUrl = $baseurl . '/taxonomies/view/' . $id;
$facts = ($taxonomyFacts ?? [])[$id] ?? ['predicates' => [], 'sample' => [], 'scores' => null, 'exclusive' => 0, 'shipped' => null];
$total = (int)($row['total_count'] ?? 0);
$field = function ($element, $path) use ($row) {
    return $this->element('genericElementsBS5/IndexTable/Fields/' . $element, [
        'row' => $row,
        'field' => ['data_path' => $path],
        'viewMode' => 'card',
    ]);
};
$line = function ($icon, $label, $content, $empty) {
    return '<dt class="dk-rl"><i class="' . $icon . '" aria-hidden="true"></i>' . h($label) . '</dt>'
        . '<dd class="dk-ctx">'
        . ($content === '' ? '<span class="dk-none">' . h($empty) . '</span>' : $content) . '</dd>';
};
$hex = function ($colour) {
    return preg_match('/^#[0-9a-f]{3}(?:[0-9a-f]{3})?$/i', (string)$colour) ? strtolower($colour) : null;
};

// How its tags read
$twoLevel = !empty($facts['predicates']);
$form = h($namespace) . ':' . ($twoLevel
    ? '<span>' . h(__('predicate')) . '</span>="<span>' . h(__('value')) . '</span>"'
    : '<span>' . h(__('predicate')) . '</span>');

// Its first tags, as the events cards draw them; dashed when not created here
$states = [
    'created' => __('Exists on this instance'),
    'hidden' => __('Hidden on this instance'),
    'missing' => __('Not created on this instance'),
];
$sample = '';
foreach ($facts['sample'] as $tag) {
    $colour = $hex($tag['colour']);
    $label = ($tag['predicate'] !== null ? '<small>' . h($tag['predicate']) . '</small> ' : '') . h($tag['value']);
    $title = $tag['name'] . ($tag['expanded'] !== '' && $tag['expanded'] !== $tag['value'] ? "\n" . $tag['expanded'] : '') . "\n" . $states[$tag['state']];
    $class = 'dk-chip is-tag txk-tag is-' . $tag['state'];
    $style = $colour !== null && $tag['state'] !== 'missing' ? ' style="--tc:' . h($colour) . '"' : '';
    $icon = $tag['state'] === 'hidden' ? '<i class="fas fa-eye-slash" aria-hidden="true"></i>' : '';
    $sample .= $tag['id'] !== null
        ? sprintf(
            '<a class="%s"%s href="%s" title="%s">%s<span>%s</span></a>',
            $class,
            $style,
            h($baseurl . '/events/index/searchtag:' . (int)$tag['id']),
            h($title . "\n" . __('Click for the events it is on')),
            $icon,
            $label
        )
        : sprintf('<span class="%s" title="%s"><span>%s</span></span>', $class, h($title), $label);
}
if ($sample !== '') {
    $sample = '<span class="txk-lane">' . $sample . '</span>';
}

// Its predicates, each with the values under it
$predicates = '';
foreach ($facts['predicates'] as $predicate) {
    $predicates .= sprintf(
        '<span class="dk-chip txk-pred%s" title="%s">%s<span>%s</span><b>%s</b></span>',
        $predicate['exclusive'] ? ' is-excl' : '',
        h(sprintf(
            '%s%s: %s',
            $predicate['label'],
            $predicate['exclusive'] ? ' (' . __('one value at a time') . ')' : '',
            $ei->plural($predicate['count'], '%s value', '%s values')
        )),
        $predicate['exclusive'] ? '<i class="fas fa-code-fork" aria-hidden="true"></i>' : '',
        h($predicate['value']),
        h(number_format($predicate['count']))
    );
}
if ($predicates !== '') {
    $predicates = '<span class="txk-lane">' . $predicates . '</span>';
}

// The rules its vocabulary carries
$rules = [];
if ($facts['exclusive'] === 'taxonomy') {
    $rules[] = ['fas fa-lock', __('One tag at a time'), __('Only one of its tags per element')];
} elseif ($facts['exclusive'] > 0) {
    $rules[] = [
        'fas fa-code-fork',
        $ei->plural($facts['exclusive'], 'Exclusive in %s predicate', 'Exclusive in %s predicates'),
        __('One value at a time under these predicates'),
    ];
}
if ($facts['scores'] !== null) {
    [$low, $high] = $facts['scores'];
    $rules[] = [
        'fas fa-gauge',
        $low == $high ? __('Scored %s', $low) : __('Scored %s to %s', $low, $high),
        __('Its tags carry a numerical value'),
    ];
}

// Where it comes from, and whether the library ships a newer version
$shipped = $facts['shipped'];
$installed = (int)($t['version'] ?? 0);
$behind = $shipped !== null && $shipped > $installed;
?>
<article class="dk-card txk-card<?= empty($t['enabled']) ? ' is-off' : '' ?>" data-taxonomy-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="misp-icon misp-icon-taxonomy misp-simple" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <span class="txk-state">
            <?= $field('enabled', 'Taxonomy.enabled') ?>
            <?= empty($t['required']) ? '' : $field('required', 'Taxonomy.required') ?>
            <?= empty($t['highlighted']) ? '' : $field('highlighted', 'Taxonomy.highlighted') ?>
        </span>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="txk-head">
        <?= $this->element('Taxonomies/tile', ['namespace' => $namespace, 'palette' => $facts['palette'] ?? []]) ?>
        <div class="txk-name">
            <h3 class="dk-title">
                <a href="<?= h($viewUrl) ?>" title="<?= h($namespace) ?>"><?= h($namespace) ?></a>
            </h3>
            <span class="txk-form" title="<?= h(__('Its tags read like this')) ?>"><i class="fas fa-tag" aria-hidden="true"></i><span class="txk-form-t"><?= $form ?></span></span>
        </div>
    </div>
    <p class="txk-desc" title="<?= h($t['description'] ?? '') ?>">
        <?= ($t['description'] ?? '') === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($t['description']) ?>
    </p>

    <div class="dk-org">
        <?php if ($shipped !== null): ?>
            <span class="org-id txk-src" title="<?= h(__('Shipped with MISP, updated from the taxonomy library')) ?>">
                <span class="org-id-mark"><span class="txk-src-mark"><i class="fas fa-box" aria-hidden="true"></i></span></span>
                <span class="org-id-text"><span class="org-id-name"><?= h(__('MISP taxonomy library')) ?></span></span>
            </span>
        <?php else: ?>
            <span class="org-id txk-src is-local" title="<?= h(__('Not one of the taxonomies shipped with MISP')) ?>">
                <span class="org-id-mark"><span class="txk-src-mark"><i class="fas fa-file-import" aria-hidden="true"></i></span></span>
                <span class="org-id-text"><span class="org-id-name"><?= h(__('Imported on this instance')) ?></span></span>
            </span>
        <?php endif; ?>
        <span class="dk-marks">
            <?= $field('version', 'Taxonomy.version') ?>
            <?php if ($behind): ?>
                <span class="dk-mk txk-behind" title="<?= h(__('Version %s is shipped; this instance has version %s. Update Taxonomies loads it.', $shipped, $installed)) ?>"><i class="fas fa-arrow-up" aria-hidden="true"></i><?= h(__('v%s shipped', $shipped)) ?></span>
            <?php endif; ?>
        </span>
    </div>

    <div class="dk-meta txk-rules">
        <?php if (empty($rules)): ?>
            <span class="dk-none" title="<?= h(__('Several of its tags can be combined')) ?>"><i class="fas fa-layer-group"></i><?= h(__('Tags combine freely')) ?></span>
        <?php endif; ?>
        <?php foreach ($rules as [$icon, $text, $title]): ?>
            <span title="<?= h($title) ?>"><i class="<?= h($icon) ?>"></i><?= h($text) ?></span>
        <?php endforeach; ?>
    </div>

    <dl class="dk-rows txk-rows">
        <?= $line('fas fa-tag', __('Tags'), $sample, __('No tag')) ?>
        <?= $line('fas fa-list-ul', __('Predicates'), $predicates, __('One level: each predicate is a tag')) ?>
    </dl>

    <div class="dk-foot">
        <?php
        $tagsInner = '<i class="fas fa-tags txk-ic-tag" aria-hidden="true"></i><b>' . h(number_format($total)) . '</b>';
        $tagsTitle = $ei->plural($total, '%s tag defined', '%s tags defined');
        ?>
        <?php if ($total): ?>
            <a class="dk-n" href="<?= h($viewUrl) ?>#tab-tags" title="<?= h($tagsTitle) ?>"><?= $tagsInner ?></a>
        <?php else: ?>
            <span class="dk-n is-zero" title="<?= h($tagsTitle) ?>"><?= $tagsInner ?></span>
        <?php endif; ?>
        <?php if ($twoLevel): ?>
            <span class="dk-n" title="<?= h($ei->plural(count($facts['predicates']), '%s predicate', '%s predicates')) ?>"><i class="fas fa-list-ul" aria-hidden="true"></i><b><?= h(number_format(count($facts['predicates']))) ?></b></span>
        <?php endif; ?>
        <span class="txk-meter"><?= $this->element('genericElementsBS5/IndexTable/Fields/taxonomy_active_tags', [
            'row' => $row,
            'field' => [],
            'viewMode' => 'card',
        ]) ?></span>
    </div>
</article>
