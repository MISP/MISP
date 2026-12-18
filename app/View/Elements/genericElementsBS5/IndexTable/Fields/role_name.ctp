<?php
/*
 * A role's chip (the role field), followed by the states the roles card shows
 * in its kicker: Default, its admin power, Restricted.
 *
 * Expected:
 *   $field['data_path'] => path to the Role array (e.g. 'Role')
 *   $field['permFlags'] => Role::permFlags, for the states' titles
 */
$role = Hash::get($row, $field['data_path']);
if (empty($role['name'])) {
    return;
}
$states = $this->RoleProfile->states($role, $field['permFlags'] ?? []);
?>
<span class="rlk-name-cell">
    <?= $this->element('genericElementsBS5/IndexTable/Fields/role', ['row' => $row, 'field' => $field]) ?>
    <?php if ($states !== ''): ?>
        <span class="rlk-flags"><?= $states ?></span>
    <?php endif; ?>
</span>
