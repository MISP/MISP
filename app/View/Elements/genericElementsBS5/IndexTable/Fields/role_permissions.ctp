<?php
/*
 * A role's permission flags in one cell: a dot per flag, grouped by family
 * and in the same place on every row, so that roles compare down the column,
 * then the count of those granted, which opens the full list (the shared
 * .role-perm-counter popover in mispOvermind.js). Drawn as the roles card
 * draws them (RoleProfile helper, roles-index.css).
 *
 * Expected:
 *   $field['data_path'] => path to the Role array (e.g. 'Role')
 *   $field['permFlags'] => Role::permFlags
 */
$role = Hash::get($row, $field['data_path']);
if (empty($role)) {
    return;
}
$permFlags = $field['permFlags'] ?? [];
$rp = $this->RoleProfile;
$perms = $rp->permissions($role, $permFlags);
?>
<span class="rlk-perm-cell">
    <span class="rlk-map<?= $perms['full'] ? ' is-full' : '' ?>">
        <?php foreach ($perms['families'] as $family): ?>
            <span class="rlk-fam" aria-label="<?= h(__('%s: %s of %s granted', $family['label'], $family['on'], $family['total'])) ?>"><?= $family['dots'] ?></span>
        <?php endforeach; ?>
    </span>
    <span class="rlk-count role-perm-counter<?= $perms['granted'] ? '' : ' is-zero' ?>"<?= $rp->permissionsPopover($role, $permFlags) ?>>
        <i class="fas fa-key" aria-hidden="true"></i><b><?= h($perms['granted']) ?></b><small>/<?= h($perms['total']) ?></small>
    </span>
</span>
