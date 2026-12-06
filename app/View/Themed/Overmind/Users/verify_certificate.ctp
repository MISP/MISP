<?php
$title = __('S/MIME certificate validation');
$this->set('headerTitle', $title);
$this->set('headerDescription', h(__('Users whose S/MIME certificate cannot be used to encrypt email to them. Users without a certificate are not checked.')));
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

// User::verifyCertificate() only returns the users whose certificate failed, as id => [true, email, reason].
$rows = array();
$invalid = 0;
foreach ($users as $id => $result) {
    $isInvalid = isset($result[0]);
    $invalid += $isInvalid ? 1 : 0;
    $rows[] = array(
        'User' => array('id' => $id, 'email' => $result[1]),
        'invalid' => $isInvalid,
        'reason' => isset($result[2]) ? (string)$result[2] : '',
    );
}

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
    ),
    array(
        'name' => __('Status'),
        'element' => 'custom',
        'class' => 'vc-status',
        'function' => function ($row) {
            if ($row['invalid']) {
                return sprintf(
                    '<span class="badge rounded-pill text-bg-danger d-inline-flex align-items-center gap-1" title="%s"><i class="fas fa-circle-xmark" aria-hidden="true"></i>%s</span>',
                    h(__('This S/MIME certificate cannot be used to encrypt email.')),
                    h(__('Invalid'))
                );
            }
            return '<span class="badge rounded-pill text-bg-success d-inline-flex align-items-center gap-1"><i class="fas fa-circle-check" aria-hidden="true"></i>' . h(__('Valid')) . '</span>';
        },
    ),
    array(
        'name' => __('Reason'),
        'element' => 'custom',
        'function' => function ($row) {
            return $row['reason'] === '' ? '' : '<span class="small text-break">' . h($row['reason']) . '</span>';
        },
    ),
);

$summary = '';
if ($invalid > 0) {
    $summary = sprintf(
        '<div class="dg-finding dg-lvl-0 small align-items-start gap-2 mb-3"><i class="fas fa-circle-xmark mt-1" aria-hidden="true"></i><span>%s</span></div>',
        sprintf(
            h(__n('%s user has an S/MIME certificate that cannot be used to encrypt email to them.', '%s users have an S/MIME certificate that cannot be used to encrypt email to them.', $invalid)),
            '<b>' . h(number_format($invalid)) . '</b>'
        )
    );
}
?>
<style>
    #verify_certificate_container_content .table-scroll { height: auto; max-height: 90vh; }
    #verify_certificate_container_content td.idx-col-id,
    #verify_certificate_container_content td.vc-status { width: 1%; white-space: nowrap; }
</style>
<div class="dg-scope">
<?php if (empty($rows)): ?>
    <div class="container-fluid">
        <div class="card shadow-sm mb-4">
            <div class="card-body d-flex flex-column align-items-center text-center py-5">
                <i class="fas fa-circle-check fa-2x text-success mb-2" aria-hidden="true"></i>
                <div class="fw-semibold"><?= h(__('No problems found')) ?></div>
                <div class="small text-body-secondary"><?= h(__('No user has an S/MIME certificate that cannot be used to encrypt email. Users without a certificate are not checked.')) ?></div>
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
            'containerId' => 'verify_certificate_container',
        ),
        'item_url' => '/users/verifyCertificate',
    ));
    ?>
<?php endif; ?>
</div>
