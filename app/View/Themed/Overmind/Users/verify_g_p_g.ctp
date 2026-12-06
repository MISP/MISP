<?php
$title = __('GnuPG key validation');
$this->set('headerTitle', $title);
$this->set('headerDescription', h(__('Every user\'s GnuPG key, checked for a subkey that can encrypt email to them. Users without a key are not checked.')));
$this->set('headerBreadcrumb', array(
    array('label' => __('Server Settings'), 'url' => '/servers/serverSettings'),
    array('label' => __('Maintenance'), 'url' => '/servers/serverSettings/maintenance'),
    array('label' => __('On-demand actions'), 'url' => '/servers/ondemandAction'),
    $title,
));
$this->set('headerActions', array(
    array(
        'type' => 'navigate',
        'url' => $baseurl . '/servers/ondemandAction',
        'icon' => 'arrow-left',
        'label' => __('Back to on-demand actions'),
    ),
));

// User::verifySingleGPG() reports an expired key only inside its translated reason.
$expiredPatterns = array();
foreach (array(1, 2, 5) as $n) {
    $expiredPatterns[] = str_replace('%s', '\d+', preg_quote(__n('Found %s subkey that have expired.', 'Found %s subkeys that have expired.', $n), '/'));
}
$expiredPattern = '/' . implode('|', array_unique($expiredPatterns)) . '/';

$states = array(
    'invalid' => array(
        'badge' => 'text-bg-danger',
        'icon' => 'fa-circle-xmark',
        'label' => __('Invalid'),
        'count' => __('invalid'),
        'title' => __('This key cannot be used to encrypt email.'),
    ),
    'expired' => array(
        'badge' => 'text-bg-warning',
        'icon' => 'fa-hourglass-end',
        'label' => __('Expired'),
        'count' => __('expired'),
        'title' => __('The subkeys of this key that could encrypt email have expired.'),
    ),
    'valid' => array(
        'badge' => 'text-bg-success',
        'icon' => 'fa-circle-check',
        'label' => __('Valid'),
        'count' => __('valid'),
        'title' => __('This key holds a subkey that can encrypt email.'),
    ),
);
$counts = array_fill_keys(array_keys($states), 0);

// Each result is [ok, email, reason, 4 => fingerprint, 5 => fingerprint]; a failure may carry no fingerprint.
$rows = array();
foreach ($users as $id => $result) {
    $reason = isset($result[2]) ? rtrim((string)$result[2], ': ') : '';
    if (!empty($result[0])) {
        $state = 'valid';
    } elseif (preg_match($expiredPattern, $reason)) {
        $state = 'expired';
    } else {
        $state = 'invalid';
    }
    $counts[$state]++;
    $rows[] = array(
        'User' => array('id' => $id, 'email' => $result[1]),
        'state' => $state,
        'reason' => $reason,
        'fingerprint' => isset($result[5]) ? (string)$result[5] : '',
    );
}
$order = array_flip(array_keys($states));
usort($rows, function ($a, $b) use ($order) {
    return $order[$a['state']] <=> $order[$b['state']];
});

$fields = array(
    array(
        'name' => __('ID'),
        'data_path' => 'User.id',
        'element' => 'id',
        'url' => $baseurl . '/admin/users/view/%id%',
    ),
    array(
        'name' => __('Email'),
        'data_path' => 'User.email',
        'id_path' => 'User.id',
        'element' => 'user_email',
        'class' => 'text-nowrap',
    ),
    array(
        'name' => __('Status'),
        'element' => 'custom',
        'class' => 'vg-status',
        'function' => function ($row) use ($states) {
            $state = $states[$row['state']];
            return sprintf(
                '<span class="badge rounded-pill %s d-inline-flex align-items-center gap-1" title="%s"><i class="fas %s" aria-hidden="true"></i>%s</span>',
                $state['badge'],
                h($state['title']),
                $state['icon'],
                h($state['label'])
            );
        },
    ),
    array(
        'name' => __('Fingerprint'),
        'element' => 'custom',
        'class' => 'vg-fingerprint',
        'function' => function ($row) {
            if ($row['fingerprint'] === '') {
                return '<span class="text-body-secondary">&mdash;</span>';
            }
            return '<code class="text-body">' . h(trim(chunk_split($row['fingerprint'], 4, ' '))) . '</code>';
        },
    ),
    array(
        'name' => __('Reason'),
        'element' => 'custom',
        'class' => 'vg-reason',
        'function' => function ($row) {
            if ($row['reason'] === '') {
                return '';
            }
            return '<span class="text-break">' . h($row['reason']) . '</span>';
        },
    ),
);

$pills = '';
foreach (array('valid' => 2, 'expired' => 1, 'invalid' => 0) as $state => $level) {
    $pills .= sprintf(
        '<span class="ss-count ss-count-%d"><b>%s</b> %s</span>',
        $level,
        h(number_format($counts[$state])),
        h($states[$state]['count'])
    );
}
$summary = sprintf(
    '<div class="d-flex flex-wrap align-items-center gap-2 mb-3"><span class="small text-body-secondary me-1">%s</span>%s</div>',
    h(__n('%s key checked', '%s keys checked', count($rows), number_format(count($rows)))),
    $pills
);
?>
<style>
    #verify_gpg_container_content .table-scroll { height: auto; max-height: 90vh; }
    #verify_gpg_container_content td.vg-status { width: 1%; white-space: nowrap; }
    #verify_gpg_container_content td.vg-fingerprint { width: 1%; white-space: nowrap; }
    #verify_gpg_container_content td.vg-fingerprint code { font-size: .75rem; }
    #verify_gpg_container_content td.vg-reason { min-width: 20rem; }
</style>
<div class="ss-scope dg-scope">
<?php if (empty($rows)): ?>
    <div class="container-fluid">
        <div class="card shadow-sm mb-4">
            <div class="card-body d-flex flex-column align-items-center text-center py-5">
                <i class="fas fa-key fa-2x text-body-secondary opacity-50 mb-2" aria-hidden="true"></i>
                <div class="fw-semibold"><?= h(__('No GnuPG key was checked')) ?></div>
                <div class="small text-body-secondary"><?= h(__('No user has a GnuPG key set, or GnuPG is not configured on this instance.')) ?></div>
            </div>
        </div>
    </div>
<?php else: ?>
    <?php
    echo $this->element('genericElementsBS5/IndexTable/scaffold', array(
        'scaffold_data' => array(
            'data' => array(
                'data' => $rows,
                'fields' => $fields,
                'card_view' => false,
                'skip_pagination' => true,
                'before_results' => $summary,
            ),
            'containerId' => 'verify_gpg_container',
        ),
        'item_url' => '/users/verifyGPG',
    ));
    ?>
<?php endif; ?>
</div>
