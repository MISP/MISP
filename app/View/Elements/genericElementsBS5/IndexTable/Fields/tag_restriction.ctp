<?php
/*
 * Who may attach a tag: the organisation and the user it is restricted to,
 * the organisation drawn as every index draws one (Badges/organisation).
 * `anyone` prints "Anyone" for an unrestricted tag instead of nothing.
 */
$organisation = Hash::get($row, 'Organisation', []);
$user = Hash::get($row, 'User', []);
$userId = (int)Hash::get($row, 'Tag.user_id', 0);

if (empty($organisation['name']) && empty($user['email']) && !$userId) {
    if (!empty($field['anyone'])) {
        echo '<span class="dk-none">' . h(__('Anyone')) . '</span>';
    }
    return;
}
?>
<div class="d-flex flex-wrap align-items-center gap-2 tag-restriction">
    <?php if (!empty($organisation['name'])): ?>
        <?= $this->element('genericElementsBS5/Badges/organisation', [
            'org' => $organisation,
            'orgSize' => 20,
            'orgTitle' => __('Only members of %s can attach it', $organisation['name']),
        ]) ?>
    <?php endif; ?>
    <?php if (!empty($user['email']) || $userId): ?>
        <span class="d-inline-flex align-items-center gap-1 fw-semibold text-nowrap" title="<?= h(__('Only this user can attach it')) ?>">
            <i class="fas fa-user text-body-secondary" aria-hidden="true"></i>
            <span><?= h(($user['email'] ?? '') ?: __('One user')) ?></span>
        </span>
    <?php endif; ?>
</div>
