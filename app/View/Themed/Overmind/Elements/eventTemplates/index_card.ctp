<?php
/*
 * One event template in the card view of the event templates index, wired in
 * through `card_element` (see genericElementsBS5/IndexTable/index_card).
 * Built on the events index's card (events-index-cards.css). The state, the
 * source and the version use the table's own elements.
 *
 * $templateTagColours (tag name => colour) comes from
 * EventTemplatesController::index().
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$tpl = $row['EventTemplate'] ?? [];
if (empty($tpl['id'])) {
    return;
}
$ei = $this->EventIndex;
$id = (int)$tpl['id'];
$viewUrl = $baseurl . '/event_templates/view/' . $id;
$definition = is_array($tpl['definition'] ?? null) ? $tpl['definition'] : [];
$structure = is_array($definition['structure'] ?? null) ? $definition['structure'] : [];
$defaults = is_array($definition['event_defaults'] ?? null) ? $definition['event_defaults'] : [];
$library = is_array($definition['library_metadata'] ?? null) ? $definition['library_metadata'] : [];
$tagColours = $templateTagColours ?? [];

// What the reporter fills in, by kind. Sections and text blocks only lay the
// form out, as on the view's Structure tab.
$kinds = [
    'attribute_field' => ['misp-icon misp-icon-attribute misp-simple text-attribute', '%s attribute field', '%s attribute fields'],
    'object_field' => ['misp-icon misp-icon-object misp-simple text-object', '%s object field', '%s object fields'],
    'tag_field' => ['fas fa-tag text-tag', '%s tag field', '%s tag fields'],
    'galaxy_field' => ['misp-icon misp-icon-galaxy misp-simple text-galaxy', '%s galaxy field', '%s galaxy fields'],
    'file_field' => ['fas fa-file-arrow-up', '%s file field', '%s file fields'],
    'event_report' => ['misp-icon misp-icon-report misp-simple text-report', '%s event report', '%s event reports'],
    'object_reference' => ['fas fa-link', '%s object reference', '%s object references'],
];
$byKind = [];
$labels = [];
$sectionCount = 0;
$fields = 0;
$mandatory = 0;
$objects = [];
foreach ($structure as $el) {
    $type = is_array($el) ? ($el['type'] ?? '') : '';
    if (!empty($el['id']) && !empty($el['label'])) {
        $labels[$el['id']] = $el['label'];
    }
    if ($type === 'section') {
        $sectionCount++;
        continue;
    }
    if ($type === '' || $type === 'text_block') {
        continue;
    }
    $fields++;
    $byKind[$type] = ($byKind[$type] ?? 0) + 1;
    if (!empty($el['mandatory'])) {
        $mandatory++;
    }
    if ($type === 'object_field' && !empty($el['object_template']['name'])) {
        $objects[$el['object_template']['name']] = true;
    }
}
$objects = array_keys($objects);

$asks = '';
foreach ($kinds as $type => list($icon, $one, $many)) {
    if (empty($byKind[$type])) {
        continue;
    }
    $n = $byKind[$type];
    $asks .= sprintf(
        '<span class="dk-chip etk-kind" title="%s"><i class="%s" aria-hidden="true"></i><b>%d</b></span>',
        h($ei->plural($n, $one, $many)),
        $icon,
        $n
    );
}

// The event info pattern, its {{…}} placeholders named after the fields
// that fill them.
$info = (string)($defaults['info_template'] ?? '');
$creates = '';
if ($info !== '') {
    $parts = preg_split('/(\{\{.*?\}\})/', $info, -1, PREG_SPLIT_DELIM_CAPTURE | PREG_SPLIT_NO_EMPTY);
    foreach ($parts as $part) {
        if (!preg_match('/^\{\{(.*?)\}\}$/', $part, $m)) {
            $creates .= h($part);
            continue;
        }
        $key = trim($m[1]);
        if (strpos($key, 'field:') === 0) {
            $fieldId = substr($key, 6);
            $name = $labels[$fieldId] ?? $fieldId;
            $title = __('Filled from the field "%s"', $name);
        } else {
            $name = $key === 'date' ? __('date') : $key;
            $title = $key === 'date' ? __('Filled with the event date') : $key;
        }
        $creates .= '<span class="etk-ph" title="' . h($title) . '">' . h($name) . '</span>';
    }
}

// The labels the event starts with.
$tagged = '';
foreach ((array)($defaults['tags'] ?? []) as $tag) {
    $name = is_array($tag) ? (string)($tag['name'] ?? '') : (string)$tag;
    if ($name === '') {
        continue;
    }
    $colon = strpos($name, ':');
    $namespace = $colon === false ? '' : substr($name, 0, $colon);
    $label = $colon === false ? $name : trim(substr($name, $colon + 1), '"');
    $colour = $tagColours[$name] ?? null;
    $tagged .= sprintf(
        '<span class="dk-chip is-tag"%s title="%s"><span>%s%s</span></span>',
        $colour ? ' style="--tc:' . h($colour) . '"' : '',
        h($name),
        $namespace === '' ? '' : '<small>' . h($namespace) . '</small> ',
        h($label)
    );
}
foreach ((array)($defaults['galaxy_clusters'] ?? []) as $cluster) {
    if (empty($cluster['value'])) {
        continue;
    }
    $tagged .= sprintf(
        '<span class="dk-chip is-gx" title="%s"><i class="misp-icon misp-icon-galaxy misp-simple"></i><span>%s</span></span>',
        h(($cluster['galaxy_type'] ?? '') . ' › ' . $cluster['value']),
        h($cluster['value'])
    );
}

$row_ = function ($icon, $label, $content, $empty, $wrap = false) {
    return '<dt class="dk-rl"><i class="' . $icon . '" aria-hidden="true"></i>' . h($label) . '</dt>'
        . '<dd class="dk-ctx' . ($wrap ? ' is-wrap' : '') . '">'
        . ($content === '' ? '<span class="dk-none">' . h($empty) . '</span>' : $content) . '</dd>';
};

// Who made it: the library's authors, or the user who wrote it here.
$authors = [];
foreach ((array)($library['authors'] ?? []) as $author) {
    if (!empty($author['name'])) {
        $authors[] = $author['name'];
    }
}
$creator = $row['CreatorUser']['email'] ?? '';

$created = strtotime((string)($tpl['created'] ?? '')) ?: 0;
$modified = strtotime((string)($tpl['modified'] ?? '')) ?: $created;

// A count above zero opens the view on the tab that lists it.
$count = function ($n, $tab, $icon, $title) use ($viewUrl) {
    $inner = '<i class="' . $icon . '" aria-hidden="true"></i><b>' . (int)$n . '</b>';
    return $n
        ? sprintf('<a class="dk-n" href="%s#tab-%s" title="%s">%s</a>', h($viewUrl), $tab, h($title), $inner)
        : sprintf('<span class="dk-n is-zero" title="%s">%s</span>', h($title), $inner);
};
$objectsTitle = $ei->plural(count($objects), '%s object template', '%s object templates')
    . ($objects ? ': ' . implode(', ', $objects) : '');
?>
<article class="dk-card etk-card<?= empty($tpl['active']) ? ' is-off' : '' ?>" data-template-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-clipboard-list" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <span class="etk-state"><?= $this->element('genericElementsBS5/IndexTable/Fields/enabled', [
            'row' => $row,
            'field' => ['data_path' => 'EventTemplate.active'],
            'viewMode' => 'card',
        ]) ?></span>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <h3 class="dk-title">
        <a href="<?= h($viewUrl) ?>" title="<?= h($tpl['name'] ?? '') ?>"><?= h($tpl['name'] ?? '') ?></a>
    </h3>
    <p class="etk-desc" title="<?= h($tpl['description'] ?? '') ?>">
        <?= ($tpl['description'] ?? '') === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($tpl['description']) ?>
    </p>
    <?php if (!empty($library['tags'])): ?>
        <div class="etk-kw">
            <?php foreach ($library['tags'] as $keyword): ?>
                <span>#<?= h($keyword) ?></span>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <div class="dk-org">
        <?= $this->element('genericElementsBS5/Badges/organisation', [
            'org' => $row['Organisation'] ?? [],
            'orgTitle' => __('Owned by %s', $row['Organisation']['name'] ?? ''),
        ]) ?>
        <span class="dk-marks">
            <?php if (!empty($tpl['exposed'])): ?>
                <span class="dk-mk etk-exposed" title="<?= h(__('Offered to anonymous community reporters through Draugnet')) ?>"><i class="fas fa-globe"></i>Draugnet</span>
            <?php endif; ?>
            <?= $this->element('genericElementsBS5/IndexTable/Fields/library_managed', [
                'row' => $row,
                'field' => ['data_path' => 'EventTemplate.misp_default'],
            ]) ?>
            <?= $this->element('genericElementsBS5/Badges/version', ['version' => (int)($tpl['version'] ?? 0)]) ?>
        </span>
    </div>

    <div class="dk-meta">
        <?php if ($created): ?>
            <span title="<?= h(__('Created %s', $ei->utc($created))) ?>"><i class="fa-regular fa-calendar"></i><?= h(date('j M Y', $created)) ?></span>
        <?php endif; ?>
        <?php if ($modified): ?>
            <span class="dk-when" title="<?= h(__('Last change %s', $ei->utc($modified))) ?>"><i class="fas fa-pen"></i><?= h(EventCardTool::ago($modified, time())) ?></span>
        <?php endif; ?>
        <span class="dk-ext">
            <?php if ($authors): ?>
                <span title="<?= h(__('Authors: %s', implode(', ', $authors))) ?>"><i class="fas fa-user-pen"></i><?= h(implode(', ', $authors)) ?></span>
            <?php elseif ($creator !== ''): ?>
                <span title="<?= h(__('Created by %s', $creator)) ?>"><i class="fas fa-user"></i><?= h($creator) ?></span>
            <?php endif; ?>
        </span>
    </div>

    <dl class="dk-rows etk-rows">
        <?= $row_('fas fa-list-check', __('Asks for'), $asks, __('Nothing to fill in')) ?>
        <?= $row_('misp-icon misp-icon-event misp-simple', __('Creates'), $creates === '' ? '' : '<span class="etk-info" title="' . h($info) . '">' . $creates . '</span>', __('Instance default event info'), true) ?>
        <?= $row_('fas fa-tags', __('Labels'), $tagged, __('None')) ?>
    </dl>

    <div class="dk-foot">
        <?= $count($fields, 'structure', 'fas fa-list-check', $ei->plural($fields, '%s field', '%s fields')) ?>
        <?= $count($sectionCount, 'structure', 'fas fa-layer-group', $ei->plural($sectionCount, '%s section', '%s sections')) ?>
        <?= $count(count($objects), 'dependencies', 'misp-icon misp-icon-object misp-simple text-object', $objectsTitle) ?>
        <?php if ($mandatory): ?>
            <span class="dk-xtra"><span title="<?= h($ei->plural($mandatory, '%s mandatory field', '%s mandatory fields')) ?>"><i class="fas fa-asterisk"></i> <?= h(__('%s mandatory', $mandatory)) ?></span></span>
        <?php endif; ?>
        <?= $ei->distribution(EventCardTool::distribution((int)($tpl['distribution'] ?? 0))) ?>
    </div>
</article>
