<?php
/*
 * One blueprint in the card view of the sharing group blueprints index, wired
 * in through `card_element` (see genericElementsBS5/IndexTable/index_card).
 * Built on the events index's card (events-index-cards.css); its rules, the
 * organisations they select, the group it keeps and the next run use the
 * table's own elements. $blueprintFacts comes from
 * SharingGroupBlueprintsController::index().
 */
App::uses('EventCardTool', 'Tools/EventOverview');

$b = $row['SharingGroupBlueprint'] ?? [];
if (empty($b['id'])) {
    return;
}
$ei = $this->EventIndex;
$id = (int)$b['id'];
$viewUrl = $baseurl . '/sharing_group_blueprints/view/' . $id;
$facts = ($blueprintFacts ?? [])[$id] ?? null;
$changed = (int)($b['timestamp'] ?? 0);
$field = function ($element) use ($row) {
    return $this->element('genericElementsBS5/IndexTable/Fields/' . $element, [
        'row' => $row,
        'field' => ['data_path' => 'SharingGroupBlueprint'],
        'viewMode' => 'card',
    ]);
};
$line = function ($icon, $label, $content) {
    return '<dt class="dk-rl"><i class="' . $icon . '" aria-hidden="true"></i>' . h($label) . '</dt>'
        . '<dd class="dk-ctx">' . $content . '</dd>';
};
$selected = $facts['selects']['count'] ?? null;
$members = $facts['members'] ?? null;
$conditions = (int)($facts['conditions'] ?? 0);
?>
<article class="dk-card sgbi-card" data-blueprint-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas fa-sitemap" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <span class="sgbi-card-run"><?= $field('blueprint_next_run') ?></span>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <h3 class="dk-title">
        <a href="<?= h($viewUrl) ?>" title="<?= h($b['name'] ?? '') ?>"><?= h($b['name'] ?? '') ?></a>
    </h3>
    <?= $field('blueprint_name') ?>

    <div class="dk-org">
        <?= $this->element('genericElementsBS5/Badges/organisation', [
            'org' => $row['Organisation'] ?? [],
            'orgTitle' => __('Owned by %s', $row['Organisation']['name'] ?? ''),
        ]) ?>
        <?php if ($changed): ?>
            <span class="dk-marks sgbi-card-when" title="<?= h(__('Last change %s', $ei->utc($changed))) ?>">
                <i class="fas fa-pen" aria-hidden="true"></i><?= h(EventCardTool::ago($changed, time())) ?>
            </span>
        <?php endif; ?>
    </div>

    <dl class="dk-rows sgbi-rows">
        <?= $line('misp-icon misp-icon-organisation misp-simple', __('Selects'), $field('blueprint_selects')) ?>
        <?= $line('misp-icon misp-icon-sharing-group misp-simple', __('Keeps'), $field('blueprint_sharing_group')) ?>
    </dl>

    <div class="dk-foot">
        <span class="dk-n<?= $conditions ? '' : ' is-zero' ?>" title="<?= h($ei->plural($conditions, '%s condition', '%s conditions')) ?>"><i class="fas fa-sitemap" aria-hidden="true"></i><b><?= $conditions ?></b></span>
        <span class="dk-n<?= $selected ? '' : ' is-zero' ?>" title="<?= h($selected === null ? __('The rules cannot be evaluated') : $ei->plural($selected, '%s organisation selected', '%s organisations selected')) ?>"><i class="misp-icon misp-icon-organisation misp-simple" aria-hidden="true"></i><b><?= $selected === null ? '—' : (int)$selected ?></b></span>
        <?php if ($members !== null): ?>
            <span class="dk-n<?= $members ? '' : ' is-zero' ?>" title="<?= h($ei->plural($members, '%s member in its sharing group', '%s members in its sharing group')) ?>"><i class="fas fa-users" aria-hidden="true"></i><b><?= (int)$members ?></b></span>
        <?php endif; ?>
    </div>
</article>
