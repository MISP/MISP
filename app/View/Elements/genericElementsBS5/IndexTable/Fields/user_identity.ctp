<?php
/*
 * A user as the users index's card heads it: avatar, email linked to the
 * user's page, and the states worth flagging (UserProfile helper).
 *
 *   $field['data_path'] path to the user (default 'User')
 *   $field['url']       link template with %id% (default the admin view)
 *   $field['states']    options for UserProfile::states(), or false for none;
 *                       the bound server comes from the row's Server
 */
$user = Hash::get($row, $field['data_path'] ?? 'User');
if (empty($user['email'])) {
    return;
}
$up = $this->UserProfile;
$href = str_replace('%id%', rawurlencode((string)($user['id'] ?? '')), $field['url'] ?? ($baseurl . '/admin/users/view/%id%'));
$states = '';
if (($field['states'] ?? []) !== false) {
    $server = empty($user['server_id']) ? null : Hash::get($row, 'Server.name');
    $states = $up->states($user, ($field['states'] ?? []) + ['server' => $server]);
}

printf(
    '<div class="usk-id-cell%s">%s<div class="usk-id-t"><a class="usk-id-mail" href="%s" title="%s">%s</a>%s</div></div>',
    empty($user['disabled']) ? '' : ' is-off',
    $up->avatar($user),
    h($href),
    h($user['email']),
    h($user['email']),
    $states === '' ? '' : '<span class="usk-flags">' . $states . '</span>'
);
