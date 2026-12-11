<?php
/*
 * One object template in the card view of the object templates index, wired
 * in through `card_element` (see genericElementsBS5/IndexTable/index_card).
 * Built on the events index's card (events-index-cards.css); its own parts
 * are .otk-* in object-templates-index.css and come from the
 * ObjectTemplateProfile helper, which the table shares.
 *
 * $templateFacts (attribute and type counts, a sample of the optional
 * attributes, shipped version) comes from ObjectTemplatesController::index().
 */
$t = $row['ObjectTemplate'] ?? [];
if (empty($t['id'])) {
    return;
}
$op = $this->ObjectTemplateProfile;
$id = (int)$t['id'];
$viewUrl = $baseurl . '/objectTemplates/view/' . $id;
$fact = ($templateFacts ?? [])[$id] ?? ['count' => 0, 'types' => 0, 'optional' => 0, 'sample' => [], 'shipped' => null];
$description = trim((string)($t['description'] ?? ''));
$requirement = function ($icon, $group) use ($op, $t) {
    $lane = $op->requirementLane($t, $group, 'dk-ctx', 'dd');
    return '<dt class="dk-rl"><i class="' . $icon . '" aria-hidden="true"></i>' . h($group === 'required' ? __('Required') : __('One of')) . '</dt>'
        . ($lane === '' ? '<dd class="dk-ctx"><span class="dk-none">' . h(__('None')) . '</span></dd>' : $lane);
};

$sample = '';
foreach ($fact['sample'] as $element) {
    $sample .= sprintf(
        '<span class="dk-chip is-mit" title="%s"><span>%s</span></span>',
        h(__('%s (%s)', $element['relation'], $element['type'])),
        h($element['relation'])
    );
}
if ($sample !== '') {
    $sample = '<span class="otk-lane is-faded">' . $sample . '</span>';
}

$line = function ($icon, $label, $content, $empty, $count = null) {
    return '<dt class="dk-rl"><i class="' . $icon . '" aria-hidden="true"></i>' . h($label)
        . ($count ? ' <small>' . h(number_format($count)) . '</small>' : '') . '</dt>'
        . '<dd class="dk-ctx">'
        . ($content === '' ? '<span class="dk-none">' . h($empty) . '</span>' : $content) . '</dd>';
};
?>
<article class="dk-card otk-card<?= empty($t['active']) ? ' is-off' : '' ?>" data-template-id="<?= $id ?>"
         data-dk-root="1" data-dk-label="<?= h(__('Requirements of %s', $t['name'] ?? '')) ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="misp-icon misp-icon-object misp-simple" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?= $op->state($t) ?>
        <?= $op->custom($t) ?>
        <?php if (!empty($sections['extra'])): ?>
            <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
        <?php endif; ?>
    </div>

    <div class="otk-head">
        <?= $op->tile($t) ?>
        <div class="otk-name">
            <h3 class="dk-title">
                <a href="<?= h($viewUrl) ?>" title="<?= h($t['name'] ?? '') ?>"><?= h($t['name'] ?? '') ?></a>
            </h3>
            <span class="otk-meta"><?= $op->family($t['meta-category'] ?? '') ?></span>
        </div>
    </div>
    <p class="otk-desc" title="<?= h($description) ?>">
        <?= $description === '' ? '<span class="dk-none">' . h(__('No description')) . '</span>' : h($description) ?>
    </p>

    <div class="dk-org">
        <?= $op->source($row) ?>
        <span class="dk-marks"><?= $op->version($t, $fact['shipped']) ?></span>
    </div>

    <dl class="dk-rows otk-rows">
        <?= $requirement('fas fa-asterisk', 'required') ?>
        <?= $requirement('fas fa-list-check', 'requiredOneOf') ?>
        <?= $line('fas fa-cube', __('Optional'), $sample, __('None'), $fact['optional']) ?>
    </dl>

    <div class="dk-foot">
        <?= $op->attributes($fact, $viewUrl . '#tab-elements') ?>
        <span class="dk-xtra">
            <?php if ($fact['types']): ?>
                <span class="otk-types" title="<?= h(__('The attribute types its attributes take')) ?>"><?= h(__n('%s type', '%s types', $fact['types'], $fact['types'])) ?></span>
            <?php endif; ?>
            <?php if (!empty($t['uuid'])): ?>
                <button type="button" class="otk-uuid" title="<?= h(__('Copy the UUID %s', $t['uuid'])) ?>"
                        data-copy-value="<?= h($t['uuid']) ?>" data-copy-msg="<?= h(__('UUID copied to clipboard')) ?>"
                        onclick="copyValueToClipboard(this.dataset.copyValue, this.dataset.copyMsg)"><i class="far fa-copy" aria-hidden="true"></i><?= h(__('UUID')) ?></button>
            <?php endif; ?>
        </span>
    </div>
    <?= $op->requirementsPopover($t) ?>
</article>
