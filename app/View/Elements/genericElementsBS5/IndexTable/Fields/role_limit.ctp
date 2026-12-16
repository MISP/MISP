<?php
/*
 * One of a role's limits; the server's, where the role sets none, quieter.
 *
 * Expected:
 *   $field['data_path'] => path to the Role array (e.g. 'Role')
 *   $field['limit']     => memory, time, rate or restsearch
 *   $field['defaults']  => [server memory_limit, server max_execution_time]
 */
$role = Hash::get($row, $field['data_path']);
if (empty($role)) {
    return;
}
[$memory, $time] = ($field['defaults'] ?? []) + ['', ''];
$limits = $this->RoleProfile->limits($role, $memory, $time);
if (isset($limits[$field['limit']])) {
    echo $this->RoleProfile->limit($limits[$field['limit']], false);
}
