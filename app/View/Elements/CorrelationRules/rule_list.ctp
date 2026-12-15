<?php
/*
 * The correlation rules a modal acts on, one row each, drawn as their index
 * draws them (CorrelationRuleProfile helper). Rendered as the $bodyHtml of
 * Modals/confirmation_form, laid out as Events/publish_targets lays out its
 * servers.
 *
 *   $rules   CorrelationRule rows
 *   $accent  the section label's accent
 *   $limit   rows shown before the list scrolls (default 5)
 */
$cp = $this->CorrelationRuleProfile;
$rules = array_values($rules ?? []);
$limit = $limit ?? 5;
?>
<div class="dk-index">
    <?= $this->element('genericElementsBS5/Forms/section_label', [
        'accent' => $accent ?? 'primary',
        'label' => __n('Rule', 'Rules', count($rules)),
        'badge' => (string)count($rules),
        'class' => 'mb-2',
    ]) ?>
    <div class="border rounded-2 overflow-hidden">
        <div<?= count($rules) > $limit ? ' style="max-height:15rem; overflow-y:auto;"' : '' ?>>
            <?php foreach ($rules as $i => $row): $rule = $row['CorrelationRule']; ?>
                <div class="crk-mrow px-3 py-2<?= $i ? ' border-top' : '' ?>">
                    <div class="crk-mrow-head">
                        <span class="crk-mrow-id">#<?= (int)$rule['id'] ?></span>
                        <?= $cp->typeIcon($rule) ?>
                        <span class="crk-mrow-name" title="<?= h($rule['name'] ?? '') ?>"><?= h($rule['name'] ?? '') ?></span>
                        <span class="crk-mrow-count"><?= h($cp->count($rule)) ?></span>
                    </div>
                    <?= $cp->comment($rule, null, 'crk-mrow-comment') ?>
                </div>
            <?php endforeach; ?>
        </div>
    </div>
</div>
