<?php
/*
 * The over-correlating values a modal acts on, one row each, the values it
 * leaves out muted with the reason. Rendered as the $bodyHtml of
 * Modals/confirmation_form, laid out as CorrelationRules/rule_list.
 *
 *   $values  OverCorrelatingValue rows, each with `skip` (null when acted on)
 *   $accent  the section label's accent
 *   $limit   rows shown before the list scrolls (default 6)
 */
$op = $this->OverCorrelationProfile;
$values = array_values($values ?? []);
$limit = $limit ?? 6;
$reasons = [
    'excluded' => ['fas fa-ban', __('Already excluded')],
    'pattern' => ['fas fa-percent', __('Would read as a pattern')],
    'empty' => ['fas fa-minus', __('No value')],
];
?>
<div class="dk-index">
    <?= $this->element('genericElementsBS5/Forms/section_label', [
        'accent' => $accent ?? 'primary',
        'label' => __n('Value', 'Values', count($values)),
        'badge' => (string)count($values),
        'class' => 'mb-2',
    ]) ?>
    <div class="border rounded-2 overflow-hidden">
        <div<?= count($values) > $limit ? ' style="max-height:16rem; overflow-y:auto;"' : '' ?>>
            <?php foreach ($values as $i => $row): $value = $row['OverCorrelatingValue']; $skip = $value['skip'] ?? null; ?>
                <div class="ocv-mrow px-3 py-2<?= $i ? ' border-top' : '' ?><?= $skip ? ' is-skipped' : '' ?>">
                    <span class="ocv-mrow-val" title="<?= h($value['value']) ?>"><?= $value['value'] === '' ? '<span class="dk-none">' . h(__('No value')) . '</span>' : h($value['value']) ?></span>
                    <?php if ($skip): [$icon, $label] = $reasons[$skip]; ?>
                        <span class="dk-status ocv-mrow-skip"><i class="<?= $icon ?>" aria-hidden="true"></i><?= h($label) ?></span>
                    <?php endif; ?>
                    <span class="ocv-mrow-count"><?= $op->occurrences($value) ?></span>
                </div>
            <?php endforeach; ?>
        </div>
    </div>
</div>
