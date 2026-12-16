<?php
/*
 * A role's access to events, as a meter over the access levels.
 *
 * Expected:
 *   $field['data_path'] => path to the Role array (e.g. 'Role')
 *   $field['levels']    => Role::$permissionLevelName
 */
$role = Hash::get($row, $field['data_path']);
if (empty($role)) {
    return;
}
echo $this->RoleProfile->accessLevel($role, $field['levels'] ?? []);
