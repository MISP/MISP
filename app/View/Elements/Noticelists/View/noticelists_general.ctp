<?php
/*
 * A noticelist's General card: what it is, where and how MISP shows its
 * notices, where it applies and whether it is on. $noticelistRules is
 * NoticelistRules::read() of its entries (NoticelistsController::view()).
 */
$noticelist = $data['Noticelist'] ?? [];
$np = $this->NoticelistProfile;
$rules = $noticelistRules['rules'] ?? [];
$enabled = !empty($noticelist['enabled']);
$refs = $np->refList($noticelist);
$firstUrl = null;
foreach ($refs as $ref) {
    if (preg_match('/^https?:\/\//i', $ref)) {
        $firstUrl = $ref;
        break;
    }
}
$otherRefs = array_values(array_diff($refs, [$firstUrl]));

// The fields its rules name: those the form checks, and those it does not
$checked = $unchecked = $languages = [];
foreach ($rules as $rule) {
    foreach ($rule['fields'] as $field => $isChecked) {
        if ($isChecked) {
            $checked[$field] = ($checked[$field] ?? 0) + 1;
        } else {
            $unchecked[$field] = ($unchecked[$field] ?? 0) + 1;
        }
    }
    foreach (array_keys($rule['messages']) as $lang) {
        $languages[$lang === '' ? '—' : strtoupper($lang)] = true;
    }
}
$fieldLabels = [
    'category' => [__('Category'), 'fas fa-layer-group'],
    'type' => [__('Type'), 'fas fa-shapes'],
];

$labelClass = 'text-body-secondary text-uppercase fw-bold';
$labelStyle = 'font-size:.7rem;';
?>
<div class="card mb-3 shadow-sm nlv-general">
    <div class="card-body py-2 d-flex flex-column gap-3">

        <div>
            <?= $this->element('genericElementsBS5/Cards/description', [
                'text' => $noticelist['expanded_name'] ?? '',
                'label' => __('Noticelist'),
                'icon' => 'fas fa-bullhorn',
                'iconStyle' => 'color:var(--nl-ink);',
                'tint' => 'var(--nl-ink)',
                'end' => $this->element('genericElementsBS5/Badges/version', ['version' => (int)($noticelist['version'] ?? 0)]),
                'source' => $firstUrl === null ? null : ['url' => $firstUrl],
            ]) ?>
        </div>

        <div>
            <div class="<?= $labelClass ?> mb-1" style="<?= $labelStyle ?>"><?= __('Where it speaks up') ?></div>
            <div class="nlv-where">
                <div class="nlv-where-main">
                    <span class="nlv-tile" aria-hidden="true"><i class="fas fa-message"></i></span>
                    <div class="min-w-0">
                        <div class="fw-semibold lh-sm"><?= __('On the attribute form') ?></div>
                        <div class="small text-body-secondary"><?= __('Picking a category or a type one of its rules names shows that rule\'s notice under the field') ?></div>
                    </div>
                </div>
                <div class="min-w-0">
                    <div class="small text-body-secondary mb-1"><?= __('Its rules check') ?></div>
                    <div class="d-flex flex-wrap gap-1">
                        <?php if (empty($checked)): ?>
                            <span class="small text-body-secondary fst-italic"><?= __('Nothing the form checks') ?></span>
                        <?php endif; ?>
                        <?php foreach ($checked as $field => $count): ?>
                            <?php [$label, $icon] = $fieldLabels[$field] ?? [Inflector::humanize($field), 'fas fa-filter']; ?>
                            <span class="nlv-field" title="<?= h(__n('Named by %s rule', 'Named by %s rules', $count, $count)) ?>"><i class="<?= h($icon) ?>" aria-hidden="true"></i><?= h($label) ?><b><?= h($count) ?></b></span>
                        <?php endforeach; ?>
                        <?php foreach ($unchecked as $field => $count): ?>
                            <span class="nlv-field is-unchecked" title="<?= h(__('Named by its rules, but MISP does not check it')) ?>"><i class="fas fa-eye-slash" aria-hidden="true"></i><?= h($field) ?></span>
                        <?php endforeach; ?>
                    </div>
                </div>
            </div>
        </div>

        <div class="d-flex flex-wrap row-gap-3 column-gap-4">
            <div class="min-w-0" style="flex:1 1 11rem;">
                <div class="<?= $labelClass ?> mb-1" style="<?= $labelStyle ?>"><?= __('Applies in') ?></div>
                <?= $np->areas($noticelist) ?>
            </div>
            <div class="min-w-0" style="flex:1 1 11rem;">
                <div class="<?= $labelClass ?> mb-1" style="<?= $labelStyle ?>"><?= __('Language') ?></div>
                <?php if (empty($languages)): ?>
                    <span class="small text-body-secondary fst-italic"><?= __('No notice text') ?></span>
                <?php else: ?>
                    <span class="d-inline-flex flex-wrap gap-1">
                        <?php foreach (array_keys($languages) as $lang): ?>
                            <span class="nlv-lang"><?= h($lang) ?></span>
                        <?php endforeach; ?>
                    </span>
                <?php endif; ?>
            </div>
            <?php if (!empty($otherRefs)): ?>
                <div class="min-w-0" style="flex:2 1 16rem;">
                    <div class="<?= $labelClass ?> mb-1" style="<?= $labelStyle ?>"><?= __('References') ?></div>
                    <div class="d-flex flex-wrap gap-1">
                        <?php foreach ($otherRefs as $ref): ?>
                            <?= $np->reference($ref, 'nlv-ref') ?>
                        <?php endforeach; ?>
                    </div>
                </div>
            <?php endif; ?>
        </div>

        <div>
            <div class="<?= $labelClass ?> mb-1" style="<?= $labelStyle ?>"><?= __('Settings') ?></div>
            <div class="d-flex align-items-center gap-2 min-w-0<?= $enabled ? '' : ' opacity-75' ?>">
                <span class="nlv-flag <?= $enabled ? 'is-on' : 'is-off' ?>" aria-hidden="true"><i class="fas fa-power-off"></i></span>
                <div class="min-w-0">
                    <div class="fw-semibold lh-sm<?= $enabled ? '' : ' text-body-secondary' ?>"><?= $enabled ? __('Enabled') : __('Disabled') ?></div>
                    <div class="small text-body-secondary"><?= $enabled ? __('The attribute form shows its notices') : __('The attribute form shows none of its notices') ?></div>
                </div>
            </div>
        </div>

    </div>
</div>
