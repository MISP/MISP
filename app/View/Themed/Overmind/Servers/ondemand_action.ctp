<?php
if (!$isSiteAdmin) exit();

$title = __('On-demand actions');
$this->set('headerTitle', $title);
$this->set('headerDescription', h(__('One-off administrative routines. An action that has completed cannot be run again.')));
$this->set('headerBreadcrumb', array(
    array('label' => __('Server Settings'), 'url' => '/servers/serverSettings'),
    array('label' => __('Maintenance'), 'url' => '/servers/serverSettings/maintenance'),
    $title,
));
$this->set('headerActions', array(
    array(
        'type' => 'navigate',
        'url' => $baseurl . '/servers/updateProgress/',
        'icon' => 'list-check',
        'label' => __('Show Update Progress Page'),
    ),
));

$backupWarning = __('Running this script may take a very long time depending of the size of your database. It is advised that you <b>back your database up</b> before running it.');
$liveOffWarning = __('Running this script will make this instance unusable for all users (not site-admin) during the time of upgrade.');
$lockedTitle = __('An action is already in progress...');
$confirmations = array();
?>
<div class="container-fluid ss-scope dg-scope od-scope">
    <?php if ($updateLocked): ?>
        <div class="alert alert-danger d-flex align-items-center gap-2" role="alert">
            <i class="fas fa-lock" aria-hidden="true"></i>
            <?= __('An action is already in progress. Starting new actions is not possible until completion of the current action process.') ?>
        </div>
    <?php endif; ?>

    <?php $i = 0; ?>
    <?php foreach ($actions as $id => $action): ?>
        <?php
        $i++;
        $formId = 'odAction' . $i;
        $disabled = $updateLocked && empty($action['ignore_disabled']);
        $urlParam = ($action['liveOff'] ? '1' : '') . ($action['exitOnError'] ? '/1' : '');
        $findings = array();
        if (!$action['done']) {
            if ($action['requirements'] !== '') {
                $findings[] = array(1, 'fa-triangle-exclamation', h($action['requirements']));
            }
            if ($action['recommendBackup']) {
                $findings[] = array(1, 'fa-database', $backupWarning);
            }
            if ($action['liveOff']) {
                $findings[] = array(3, 'fa-circle-info', h($liveOffWarning));
            }
        }
        $findingsHtml = '';
        foreach ($findings as $finding) {
            $findingsHtml .= sprintf(
                '<div class="dg-finding dg-lvl-%d small align-items-start gap-2"><i class="fas %s mt-1" aria-hidden="true"></i><span>%s</span></div>',
                $finding[0], $finding[1], $finding[2]
            );
        }
        if (!$action['done']) {
            $confirmations[$formId] = array(
                'title' => __('Run "%s"?', $action['title']),
                'body' => '<p class="text-muted small">' . h($action['description']) . '</p>' . $findingsHtml,
                'label' => __('Run'),
            );
        }
        ?>
        <div class="card shadow-sm mb-3 ss-section dg-card" style="--ss-accent: <?= $action['done'] ? 'var(--bs-success)' : '#495057' ?>;">
            <div class="card-header ss-section-header" style="cursor: default;">
                <span class="ss-section-icon fw-bold"><?= $i ?></span>
                <div class="flex-grow-1 min-w-0">
                    <div class="fw-semibold"><?= h($action['title']) ?></div>
                    <div class="text-muted" style="font-size:.78rem;"><?= h($action['description']) ?></div>
                </div>
                <?php if ($action['done']): ?>
                    <span class="badge rounded-pill text-bg-success" title="<?= h(__('This action has been done and cannot be run again.')) ?>">
                        <i class="fas fa-check me-1" aria-hidden="true"></i><?= __('Done') ?>
                    </span>
                <?php else: ?>
                    <button type="button" class="btn btn-sm btn-outline-primary text-nowrap" data-od-run="<?= h($formId) ?>"
                            title="<?= h($disabled ? $lockedTitle : __('Action')) ?>"
                            aria-label="<?= h(__('Action: ') . $action['title']) ?>"<?= $disabled ? ' disabled' : '' ?>>
                        <i class="fas fa-play me-1" aria-hidden="true"></i><?= __('Run') ?>
                    </button>
                <?php endif; ?>
            </div>
            <?php if ($action['done']): ?>
                <div class="card-body py-2 small text-muted">
                    <i class="fas fa-circle-check text-success me-1" aria-hidden="true"></i><?= __('This action has been done and cannot be run again.') ?>
                </div>
            <?php elseif ($findingsHtml !== ''): ?>
                <div class="card-body pb-2"><?= $findingsHtml ?></div>
            <?php endif; ?>
            <?php if (!$action['done']): ?>
                <?= $this->Form->create(false, array(
                    'url' => $baseurl . $action['url'] . $urlParam,
                    'id' => $formId,
                    'class' => 'd-none',
                )) ?>
                <?= $this->Form->end() ?>
            <?php endif; ?>
        </div>
    <?php endforeach; ?>
</div>

<script type="application/json" id="odConfirmations"><?= json_encode($confirmations, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?></script>
<script>
    (function () {
        var confirmations = JSON.parse(document.getElementById('odConfirmations').textContent);
        document.querySelectorAll('.od-scope [data-od-run]').forEach(function (button) {
            button.addEventListener('click', function () {
                var form = document.getElementById(button.dataset.odRun);
                var confirmation = confirmations[button.dataset.odRun];
                if (!form || !confirmation) {
                    return;
                }
                showConfirmModal({
                    title: confirmation.title,
                    body: confirmation.body,
                    confirmLabel: confirmation.label,
                    confirmClass: 'btn-warning',
                    cancelLabel: <?= json_encode(__('Cancel'), JSON_HEX_TAG | JSON_HEX_AMP) ?>,
                    onConfirm: function () { form.submit(); },
                });
            });
        });
    })();
</script>
