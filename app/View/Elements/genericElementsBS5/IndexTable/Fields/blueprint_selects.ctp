<?php
/*
 * How many organisations a blueprint's rules select, evaluated as its owner,
 * and how many of them are local ($blueprintFacts, see blueprint_name).
 */
$id = (int)($row['SharingGroupBlueprint']['id'] ?? 0);
$facts = ($blueprintFacts ?? [])[$id] ?? null;
if ($facts === null) {
    return;
}
$selects = $facts['selects'];
?>
<?php if ($selects === null): ?>
    <span class="sgbi-two is-error" title="<?= h(__('A NOT branch holds another branch: the rules cannot be evaluated')) ?>">
        <span class="sgbi-strong"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i><?= __('Cannot be evaluated') ?></span>
        <span class="sgbi-sub"><?= __('A run fails') ?></span>
    </span>
<?php elseif ($selects['count'] === 0): ?>
    <span class="sgbi-two is-none">
        <span class="sgbi-strong"><i class="misp-icon misp-icon-organisation misp-simple" aria-hidden="true"></i><?= __('No organisation') ?></span>
        <span class="sgbi-sub"><?= __('Its rules match nothing') ?></span>
    </span>
<?php else: ?>
    <span class="sgbi-two">
        <span class="sgbi-strong"><i class="misp-icon misp-icon-organisation misp-simple" aria-hidden="true"></i><?= h(__n('%s organisation', '%s organisations', $selects['count'], $selects['count'])) ?></span>
        <span class="sgbi-sub"><?= h(__('%s local · %s remote', $selects['local'], $selects['count'] - $selects['local'])) ?></span>
    </span>
<?php endif; ?>
