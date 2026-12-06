<?php
// The page polls this action for JSON and reloads #upRoot from its ajaxHtml
// fragment (this template without the page around it) when the update changes.
if (empty($isSiteAdmin)) {
    return;
}
$fragment = $ajaxHtml && $this->request->is('ajax');

$progress = $updateProgress;
$commands = isset($progress['commands']) && is_array($progress['commands']) ? array_values($progress['commands']) : array();
$results = isset($progress['results']) && is_array($progress['results']) ? $progress['results'] : array();
$started = isset($progress['time']['started']) ? $progress['time']['started'] : array();
$elapsed = isset($progress['time']['elapsed']) ? $progress['time']['elapsed'] : array();
$failed = isset($progress['failed_num']) && is_array($progress['failed_num']) ? array_map('intval', $progress['failed_num']) : array();
$current = is_numeric($progress['current'] ?? '') ? (int)$progress['current'] : -1;
$total = is_numeric($progress['total'] ?? '') ? (int)$progress['total'] : 0;
$toward = (string)($progress['toward_db_version'] ?? '');
$remaining = (int)$progress['complete_update_remaining'];
$locked = !empty($progress['update_locked']);
$failLimit = !empty($progress['update_fail_number_reached']);
$lockRemaining = (int)$progress['lock_remaining_time'];
$preTest = isset($progress['preTestSuccess']) ? (bool)$progress['preTestSuccess'] : null;

if ($total > 0) {
    $percentage = (int)floor($current / $total * 100);
    $percentageFail = (int)floor(count($failed) / $total * 100);
} else {
    $percentage = 100;
    $percentageFail = 0;
}
if ($preTest === false) {
    $percentage = 0;
    $percentageFail = 100;
}
$finished = $current >= $total || in_array($current, $failed, true) || $preTest === false;
if ($preTest === false || !empty($failed)) {
    $overall = array('class' => 'ss-lvl-0', 'icon' => 'circle-xmark', 'label' => __('Failed'), 'accent' => 'var(--bs-danger)');
} elseif ($finished) {
    $overall = array('class' => 'ss-lvl-2', 'icon' => 'circle-check', 'label' => __('Completed'), 'accent' => 'var(--bs-success)');
} else {
    $overall = array('class' => 'up-lvl-run', 'icon' => 'gear', 'label' => __('Running'), 'accent' => 'var(--bs-primary)');
}

// Statements are indented with runs of 4+ spaces, results with runs of 2+.
$terminalLines = function ($text, $minRun) {
    $text = preg_replace('/^\n*\s+/', '', (string)$text);
    $out = '';
    foreach (preg_split('/\s{' . (int)$minRun . ',}/m', $text) as $j => $line) {
        if ($line !== '') {
            $out .= '<span class="up-line' . ($j > 0 ? ' up-line-indent' : '') . '">' . h($line) . '</span>';
        }
    }
    return $out;
};

$rowStates = array(
    'done' => array('icon' => 'fas fa-circle-check', 'label' => __('Done')),
    'running' => array('icon' => 'fas fa-gear fa-spin', 'label' => __('Running')),
    'failed' => array('icon' => 'fas fa-circle-xmark', 'label' => __('Failed')),
    'pending' => array('icon' => 'far fa-circle', 'label' => __('Pending')),
);

if (!$fragment) {
    $title = __('Update progress');
    $this->set('headerTitle', $title);
    $this->set('headerDescription', h(__('The database updates this instance runs, one statement at a time. The page follows a running update on its own.')));
    $this->set('headerBreadcrumb', array(
        array('label' => __('Server Settings'), 'url' => '/servers/serverSettings'),
        array('label' => __('Version & updates'), 'url' => '/servers/serverSettings/version'),
        $title,
    ));
    $this->set('headerActions', array(
        array(
            'type' => 'html',
            'html' => '<div class="form-check form-switch m-0 d-flex align-items-center gap-2">'
                . '<input class="form-check-input m-0" type="checkbox" role="switch" id="upFollow" checked>'
                . '<label class="form-check-label small fw-semibold" for="upFollow">' . h(__('Follow updates')) . '</label>'
                . '</div>',
        ),
        array(
            'type' => 'navigate',
            'url' => $baseurl . '/servers/serverSettings/version',
            'icon' => 'code-branch',
            'label' => __('Version & updates'),
        ),
    ));
}
?>
<?php if (!$fragment): ?>
<div class="container-fluid ss-scope dg-scope up-scope">
    <div id="upRoot" aria-live="polite">
<?php endif; ?>

<div class="d-none" data-up-state
     data-toward="<?= h($toward) ?>"
     data-rows="<?= count($commands) ?>"
     data-locked="<?= $locked ? '1' : '0' ?>"
     data-fail-limit="<?= $failLimit ? '1' : '0' ?>"
     data-lock-remaining="<?= (int)$lockRemaining ?>"></div>

<?php if ($locked): ?>
    <div class="alert alert-danger d-flex flex-wrap align-items-center gap-3" role="alert" data-up-lock>
        <i class="fas fa-lock" aria-hidden="true"></i>
        <div class="flex-grow-1">
            <?php if ($failLimit): ?>
                <div class="fw-semibold"><?= __('Updates are locked after too many failed update attempts.') ?></div>
            <?php else: ?>
                <div class="fw-semibold"><?= __('Updates are locked due to an ongoing update process. Release the update lock only if you know what you are doing.') ?></div>
                <div class="small mt-1">
                    <?= __('Before unlocking, make sure %s is healthy', sprintf('<a href="%s" class="alert-link">%s</a>', h($baseurl . '/servers/serverSettings/jobs'), __('the update worker'))) ?>
                    <span class="text-body-secondary ms-1">(<?= __('automatically unlock in %smin %ssec', '<span data-up-lock-min>-</span>', '<span data-up-lock-sec>-</span>') ?>)</span>
                </div>
            <?php endif; ?>
        </div>
        <?= $this->Form->create(false, array('url' => $baseurl . '/servers/releaseUpdateLock', 'id' => false, 'class' => 'm-0', 'data-up-release' => '1')) ?>
            <button type="submit" class="btn btn-sm btn-danger">
                <i class="fas fa-lock-open me-1" aria-hidden="true"></i><?= __('Release update lock') ?>
            </button>
        <?= $this->Form->end() ?>
    </div>
<?php endif; ?>

<div class="alert alert-info d-flex align-items-center gap-2 py-2<?= $remaining === 0 ? ' d-none' : '' ?>" role="status" data-up-remaining-box>
    <i class="fas fa-layer-group" aria-hidden="true"></i>
    <span class="fw-semibold flex-grow-1"><?= __('Complete update progression') ?></span>
    <span class="badge rounded-pill text-bg-info" data-up-remaining><?= h(__('%s remaining', $remaining)) ?></span>
</div>

<?php if (!empty($commands)): ?>
    <div class="card shadow-sm mb-4 ss-section dg-card" style="--ss-accent: <?= $overall['accent'] ?>;" data-up-card>
        <div class="card-header ss-section-header flex-wrap" style="cursor:default;">
            <span class="ss-section-icon"><i class="fas fa-database" aria-hidden="true"></i></span>
            <div class="flex-grow-1 min-w-0">
                <div class="fw-semibold"><?= __('Database update progress') ?></div>
                <div class="ss-setting-name text-muted"><?= h($toward) ?></div>
            </div>
            <span class="ss-prio <?= $overall['class'] ?>" data-up-overall>
                <i class="fas fa-<?= $overall['icon'] ?>" aria-hidden="true"></i><span><?= h($overall['label']) ?></span>
            </span>
        </div>
        <div class="card-body">
            <div class="row g-3 align-items-center mb-3">
                <div class="col-md-3">
                    <div class="dg-stat-label"><?= __('Pre-update test') ?></div>
                    <?php if ($preTest === false): ?>
                        <span class="ss-prio ss-lvl-0 mt-1"><i class="fas fa-circle-xmark" aria-hidden="true"></i><?= __('Failed') ?></span>
                    <?php else: ?>
                        <span class="ss-prio ss-lvl-2 mt-1"><i class="fas fa-circle-check" aria-hidden="true"></i><?= __('Passed') ?></span>
                    <?php endif; ?>
                </div>
                <div class="col-md-9">
                    <div class="d-flex justify-content-between">
                        <span class="dg-stat-label"><?= __('Progress') ?></span>
                        <span class="dg-figures text-muted" data-up-counts>
                            <?= h(__('%s of %s statements', min(max($current, 0), $total), $total)) ?><?= empty($failed) ? '' : ' · ' . h(__n('%s failed', '%s failed', count($failed), count($failed))) ?>
                        </span>
                    </div>
                    <div class="progress-stacked up-progress mt-1">
                        <div class="progress" role="progressbar" aria-label="<?= h(__('Done')) ?>" aria-valuenow="<?= $percentage ?>" aria-valuemin="0" aria-valuemax="100" style="width: <?= $percentage ?>%;" data-up-pb>
                            <div class="progress-bar bg-success<?= $finished ? '' : ' progress-bar-striped progress-bar-animated' ?>"><?= $percentage ?>%</div>
                        </div>
                        <div class="progress" role="progressbar" aria-label="<?= h(__('Failed')) ?>" aria-valuenow="<?= $percentageFail ?>" aria-valuemin="0" aria-valuemax="100" style="width: <?= $percentageFail ?>%;" data-up-pb-fail>
                            <div class="progress-bar bg-danger"></div>
                        </div>
                    </div>
                </div>
            </div>

            <div class="dg-block-title"><?= __('Update statements') ?></div>
            <div class="list-group up-list">
                <?php foreach ($commands as $i => $cmd): ?>
                    <?php
                    if (in_array($i, $failed, true)) {
                        $state = 'failed';
                    } elseif ($i < $current) {
                        $state = 'done';
                    } elseif ($i === $current && $preTest !== false) {
                        $state = 'running';
                    } else {
                        $state = 'pending';
                    }
                    $startedAt = isset($started[$i]) ? $started[$i] : '';
                    if ($startedAt === '') {
                        $duration = '';
                    } elseif (isset($elapsed[$i])) {
                        $duration = $elapsed[$i];
                    } else {
                        $now = new DateTime();
                        $duration = $now->diff(new DateTime($startedAt))->format('%H:%I:%S');
                    }
                    $result = isset($results[$i]) ? $results[$i] : '';
                    $open = ($state === 'failed' && $i === $current) || ($state === 'done' && $i === $current - 1 && !$finished);
                    $preview = mb_substr((string)$cmd, 0, 60) . (mb_strlen((string)$cmd) > 60 ? '…' : '');
                    ?>
                    <div class="list-group-item up-row up-row-<?= $state ?>" data-up-row="<?= $i ?>">
                        <button type="button" class="up-row-head" data-up-toggle aria-expanded="<?= $open ? 'true' : 'false' ?>" aria-controls="upTerm<?= $i ?>">
                            <span class="up-row-icon" title="<?= h($rowStates[$state]['label']) ?>" data-up-icon>
                                <i class="<?= $rowStates[$state]['icon'] ?>" aria-hidden="true"></i>
                            </span>
                            <span class="fw-semibold text-nowrap"><?= h(__('Update %s', $i + 1)) ?></span>
                            <code class="up-row-cmd"><?= h($preview) ?></code>
                            <span class="ms-auto d-flex flex-wrap gap-1 justify-content-end">
                                <span class="badge rounded-pill bg-body-tertiary text-body-secondary fw-normal" title="<?= h(__('Started')) ?>">
                                    <i class="far fa-clock me-1" aria-hidden="true"></i><span data-up-started><?= h($startedAt === '' ? '—' : $startedAt) ?></span>
                                </span>
                                <span class="badge rounded-pill bg-body-tertiary text-body-secondary fw-normal" title="<?= h(__('Elapsed time')) ?>">
                                    <i class="fas fa-hourglass-half me-1" aria-hidden="true"></i><span data-up-elapsed><?= h($duration === '' ? '—' : $duration) ?></span>
                                </span>
                            </span>
                            <i class="fas fa-chevron-down up-chevron" aria-hidden="true"></i>
                        </button>
                        <div class="up-step d-none" data-up-step>
                            <div class="progress up-step-bar" role="progressbar" aria-label="<?= h(__('Statement progress')) ?>">
                                <div class="progress-bar" data-up-step-bar style="width: 0%;"></div>
                            </div>
                            <span class="badge text-bg-secondary fw-normal" data-up-step-state></span>
                        </div>
                        <div class="up-term-wrap<?= $open ? '' : ' d-none' ?>" id="upTerm<?= $i ?>" data-up-term>
                            <div class="up-term" data-up-cmd><?= $terminalLines($cmd, 4) ?></div>
                            <div class="up-term up-term-res<?= $result === '' ? ' d-none' : '' ?>" data-up-res><?= $terminalLines($result, 2) ?></div>
                        </div>
                    </div>
                <?php endforeach; ?>
            </div>
        </div>
    </div>
<?php else: ?>
    <div class="card shadow-sm" data-up-card>
        <div class="card-body d-flex flex-column align-items-center text-center text-muted py-5">
            <i class="fas fa-circle-check fa-2x mb-3 opacity-50" aria-hidden="true"></i>
            <div class="fw-semibold text-body"><?= __('No update in progress') ?></div>
            <div class="small mt-1"><?= __('A database update shows here as soon as it starts.') ?></div>
        </div>
    </div>
<?php endif; ?>

<?php if ($fragment) {
    return;
} ?>
    </div>
</div>

<style>
    .up-scope .ss-prio.up-lvl-run { color: var(--bs-primary); }
    .up-scope .up-progress { height: 1.1rem; }
    .up-scope .up-progress .progress-bar { font-size: .7rem; font-weight: 700; }
    .up-scope .up-list .up-row { padding: 0; }
    .up-scope .up-row-head {
        display: flex; align-items: center; gap: .6rem; width: 100%;
        padding: .5rem .75rem; border: 0; background: transparent;
        color: inherit; text-align: start; font-size: .82rem;
    }
    .up-scope .up-row-head:hover { background: var(--bs-tertiary-bg); }
    .up-scope .up-row-head[aria-expanded="true"] .up-chevron { transform: rotate(180deg); }
    .up-scope .up-chevron { color: var(--bs-secondary-color); font-size: .7rem; transition: transform .2s ease-in-out; }
    .up-scope .up-row-icon { width: 1.25rem; text-align: center; }
    .up-scope .up-row-cmd {
        min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
        color: var(--bs-secondary-color); font-size: .74rem;
    }
    .up-scope .up-row-done { background: color-mix(in srgb, var(--bs-success) 6%, transparent); }
    .up-scope .up-row-done .up-row-icon { color: var(--bs-success); }
    .up-scope .up-row-running { background: color-mix(in srgb, var(--bs-primary) 7%, transparent); }
    .up-scope .up-row-running .up-row-icon { color: var(--bs-primary); }
    .up-scope .up-row-failed { background: color-mix(in srgb, var(--bs-danger) 8%, transparent); }
    .up-scope .up-row-failed .up-row-icon { color: var(--bs-danger); }
    .up-scope .up-row-pending .up-row-icon { color: var(--bs-secondary-color); }
    .up-scope .up-step { display: flex; align-items: center; gap: .5rem; padding: 0 .75rem .5rem 2.6rem; }
    .up-scope .up-step-bar { flex: 1 1 auto; height: 4px; overflow: hidden; }
    .up-scope .up-step-bar .progress-bar { transition: width .6s ease; }
    .up-scope .up-step-bar.up-indeterminate .progress-bar {
        width: 20% !important; position: relative; animation: up-sweep 2s ease-in-out infinite;
    }
    @keyframes up-sweep { 0%, 100% { left: 0; } 50% { left: 80%; } }
    .up-scope .up-term-wrap { padding: 0 .75rem .75rem 2.6rem; }
    .up-scope .up-term {
        background: #1e1e1e; color: #e9ecef; border-radius: .4rem; padding: .6rem .75rem;
        font-family: var(--bs-font-monospace); font-size: .76rem; overflow-x: auto;
    }
    .up-scope .up-term-res {
        margin-top: .4rem; margin-left: 1.5rem; max-height: 30rem; overflow-y: auto;
        border-left: 3px solid var(--bs-secondary);
    }
    .up-scope .up-line { display: block; white-space: pre-wrap; overflow-wrap: anywhere; }
    .up-scope .up-line-indent { margin-left: 1.75rem; }
</style>

<?php
$labels = array(
    'states' => $rowStates,
    'overall' => array(
        'running' => __('Running'),
        'done' => __('Completed'),
        'failed' => __('Failed'),
    ),
    'counts' => __('%s of %s statements'),
    'failedCount' => __('%s failed'),
    'remaining' => __('%s remaining'),
    'unknownState' => __('Unknown or no state'),
    'pollFailed' => __('The update progress could not be refreshed.'),
    'lockReleased' => __('Update lock released.'),
    'lockKept' => __('The update lock is still in place.'),
);
?>
<script>
document.addEventListener('DOMContentLoaded', function () {
    var root = document.getElementById('upRoot');
    var follow = document.getElementById('upFollow');
    if (!root) {
        return;
    }
    var url = <?= json_encode($baseurl . '/servers/updateProgress', JSON_UNESCAPED_SLASHES | JSON_HEX_TAG) ?>;
    var L = <?= json_encode($labels, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
    var FAST = 1000, SLOW = 3000;
    var timer = null, busy = false, pollFailing = false, lockLeft = 0;
    var RELEASE_KEY = 'upLockReleaseRequested';

    var fmt = function (s) {
        var args = Array.prototype.slice.call(arguments, 1);
        return s.replace(/%s/g, function () { return args.length ? args.shift() : ''; });
    };
    // The JSON answer is HTML-escaped by the controller.
    var decoder = document.createElement('textarea');
    var decode = function (s) {
        decoder.innerHTML = s === undefined || s === null ? '' : String(s);
        return decoder.value;
    };
    var pad = function (n) { return ('0' + n).slice(-2); };
    var stateEl = function () { return root.querySelector('[data-up-state]'); };

    function fillTerminal(el, text, minRun) {
        if (!el || el.dataset.raw === text) {
            return;
        }
        el.dataset.raw = text;
        el.textContent = '';
        text.replace(/^\n*\s+/, '').split(new RegExp('\\s{' + minRun + ',}', 'm')).forEach(function (line, j) {
            if (line === '') {
                return;
            }
            var span = document.createElement('span');
            span.className = 'up-line' + (j > 0 ? ' up-line-indent' : '');
            span.textContent = line;
            el.appendChild(span);
        });
        el.classList.toggle('d-none', el.hasAttribute('data-up-res') && text === '');
    }

    function setTerminal(row, show) {
        var head = row.querySelector('[data-up-toggle]');
        if (head.dataset.manual === '1') {
            return;
        }
        head.setAttribute('aria-expanded', show ? 'true' : 'false');
        row.querySelector('[data-up-term]').classList.toggle('d-none', !show);
    }

    function setRowState(row, state) {
        ['done', 'running', 'failed', 'pending'].forEach(function (s) {
            row.classList.toggle('up-row-' + s, s === state);
        });
        var icon = row.querySelector('[data-up-icon]');
        icon.title = L.states[state].label;
        icon.firstElementChild.className = L.states[state].icon;
    }

    function setStep(row, data) {
        var step = row.querySelector('[data-up-step]');
        var track = step.querySelector('.up-step-bar');
        var bar = step.querySelector('[data-up-step-bar]');
        var label = step.querySelector('[data-up-step-state]');
        var proc = data.process_list || {};
        var perc;
        if (parseInt(proc.MAX_STAGE, 10) > 0) {
            perc = Math.max(parseInt(proc.PROGRESS, 10) || 0, 1);
            track.classList.remove('up-indeterminate');
            label.textContent = decode(proc.STATE);
        } else {
            perc = 5;
            track.classList.add('up-indeterminate');
            label.textContent = L.unknownState;
        }
        bar.style.width = perc + '%';
        step.classList.remove('d-none');
    }

    function setOverall(key) {
        var pill = root.querySelector('[data-up-overall]');
        var card = root.querySelector('[data-up-card]');
        if (!pill) {
            return;
        }
        var map = {
            done: ['ss-lvl-2', 'fas fa-circle-check', 'var(--bs-success)'],
            failed: ['ss-lvl-0', 'fas fa-circle-xmark', 'var(--bs-danger)'],
            running: ['up-lvl-run', 'fas fa-gear', 'var(--bs-primary)']
        }[key];
        pill.className = 'ss-prio ' + map[0];
        pill.firstElementChild.className = map[1];
        pill.lastElementChild.textContent = L.overall[key];
        card.style.setProperty('--ss-accent', map[2]);
    }

    function apply(data) {
        var st = stateEl();
        if (!st || data.toward_db_version === undefined) {
            return SLOW;
        }
        var commands = Array.isArray(data.commands) ? data.commands : [];
        var locked = data.update_locked === true || data.update_locked === '1';
        var failLimit = data.update_fail_number_reached === true || data.update_fail_number_reached === '1';
        if (decode(data.toward_db_version) !== st.dataset.toward
            || commands.length !== parseInt(st.dataset.rows, 10)
            || locked !== (st.dataset.locked === '1')
            || failLimit !== (st.dataset.failLimit === '1')) {
            return null;
        }
        lockLeft = parseInt(data.lock_remaining_time, 10) || 0;

        var remaining = parseInt(data.complete_update_remaining, 10) || 0;
        var remainingBox = root.querySelector('[data-up-remaining-box]');
        remainingBox.querySelector('[data-up-remaining]').textContent = fmt(L.remaining, remaining);

        var total = parseInt(data.total, 10) || 0;
        var current = parseInt(data.current, 10);
        var failed = (Array.isArray(data.failed_num) ? data.failed_num : []).map(function (n) { return parseInt(n, 10); });
        var started = (data.time && data.time.started) || [];
        var elapsed = (data.time && data.time.elapsed) || [];
        var results = Array.isArray(data.results) ? data.results : [];
        var preTestFailed = data.preTestSuccess === false;
        var finished = isNaN(current) || current >= total || failed.indexOf(current) !== -1 || preTestFailed;

        root.querySelectorAll('[data-up-row]').forEach(function (row) {
            var i = parseInt(row.dataset.upRow, 10);
            var isFailed = failed.indexOf(i) !== -1;
            setTerminal(row, false);
            row.querySelector('[data-up-step]').classList.add('d-none');
            if (isFailed) {
                setRowState(row, 'failed');
            } else if (i < current) {
                setRowState(row, 'done');
            } else if (i === current && !preTestFailed) {
                setRowState(row, 'running');
            } else {
                setRowState(row, 'pending');
            }
            if (i === current && !preTestFailed) {
                if (isFailed) {
                    setTerminal(row, true);
                } else {
                    var previous = root.querySelector('[data-up-row="' + (i - 1) + '"]');
                    if (previous) {
                        setTerminal(previous, true);
                    }
                    setStep(row, data);
                }
            }
            fillTerminal(row.querySelector('[data-up-cmd]'), decode(commands[i]), 4);
            fillTerminal(row.querySelector('[data-up-res]'), decode(results[i]), 2);
            var startedText = decode(started[i]);
            var elapsedText = decode(elapsed[i]);
            if (startedText !== '' && elapsedText === '') {
                var diff = Math.max(0, Date.now() - new Date(startedText.replace(' ', 'T')).getTime());
                if (!isNaN(diff)) {
                    var secs = Math.floor(diff / 1000);
                    elapsedText = pad(Math.floor(secs / 3600)) + ':' + pad(Math.floor(secs / 60) % 60) + ':' + pad(secs % 60);
                }
            }
            row.querySelector('[data-up-started]').textContent = startedText || '—';
            row.querySelector('[data-up-elapsed]').textContent = elapsedText || '—';
        });

        if (total > 0) {
            var perc = Math.round(current / total * 100);
            var percFail = Math.round(failed.length / total * 100);
            if (data.preTestSuccess === false) {
                perc = 0;
                percFail = 100;
            }
            var pb = root.querySelector('[data-up-pb]');
            var pbFail = root.querySelector('[data-up-pb-fail]');
            if (pb) {
                pb.style.width = perc + '%';
                pb.setAttribute('aria-valuenow', perc);
                pb.firstElementChild.textContent = perc + '%';
                pb.firstElementChild.classList.toggle('progress-bar-striped', !finished);
                pb.firstElementChild.classList.toggle('progress-bar-animated', !finished);
                pbFail.style.width = percFail + '%';
                pbFail.setAttribute('aria-valuenow', percFail);
            }
            var counts = root.querySelector('[data-up-counts]');
            if (counts) {
                counts.textContent = fmt(L.counts, Math.min(Math.max(current, 0), total), total)
                    + (failed.length ? ' · ' + fmt(L.failedCount, failed.length) : '');
            }
        }
        if (commands.length) {
            setOverall(failed.length || data.preTestSuccess === false ? 'failed' : (finished ? 'done' : 'running'));
        }
        remainingBox.classList.toggle('d-none', remaining === 0);
        return finished ? SLOW : FAST;
    }

    function reloadBody() {
        return fetch(url + '/1', {
            credentials: 'same-origin',
            cache: 'no-store',
            headers: {'Accept': 'text/html', 'X-Requested-With': 'XMLHttpRequest'}
        }).then(function (r) {
            if (!r.ok) {
                throw new Error(r.status);
            }
            return r.text();
        }).then(function (html) {
            root.innerHTML = html;
            var st = stateEl();
            lockLeft = st ? parseInt(st.dataset.lockRemaining, 10) || 0 : 0;
            tickLock();
        });
    }

    function getProgress() {
        return fetch(url, {
            credentials: 'same-origin',
            cache: 'no-store',
            headers: {'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'}
        }).then(function (r) {
            if (!r.ok) {
                throw new Error(r.status);
            }
            return r.json();
        });
    }

    function schedule(delay) {
        clearTimeout(timer);
        timer = null;
        if (follow && follow.checked) {
            timer = setTimeout(poll, delay);
        }
    }

    function poll() {
        if (busy) {
            return;
        }
        busy = true;
        getProgress().then(function (data) {
            var next = apply(data);
            if (next !== null) {
                return next;
            }
            return reloadBody().then(function () {
                return apply(data) || FAST;
            });
        }).then(function (next) {
            pollFailing = false;
            return next;
        }, function () {
            if (!pollFailing && typeof showToast === 'function') {
                showToast(L.pollFailed, 'danger');
            }
            pollFailing = true;
            return SLOW;
        }).then(function (next) {
            busy = false;
            schedule(next);
        });
    }

    function tickLock() {
        var min = root.querySelector('[data-up-lock-min]');
        var sec = root.querySelector('[data-up-lock-sec]');
        if (min && sec) {
            min.textContent = Math.floor(lockLeft / 60);
            sec.textContent = lockLeft % 60;
        }
    }

    root.addEventListener('click', function (e) {
        var head = e.target.closest('[data-up-toggle]');
        if (!head) {
            return;
        }
        var show = head.getAttribute('aria-expanded') !== 'true';
        head.dataset.manual = '1';
        head.setAttribute('aria-expanded', show ? 'true' : 'false');
        head.closest('[data-up-row]').querySelector('[data-up-term]').classList.toggle('d-none', !show);
    });

    // The release POST redirects back here; the toast says whether it took.
    root.addEventListener('submit', function (e) {
        if (e.target.matches('[data-up-release]')) {
            try { sessionStorage.setItem(RELEASE_KEY, '1'); } catch (err) { /* no toast then */ }
        }
    });
    try {
        if (sessionStorage.getItem(RELEASE_KEY)) {
            sessionStorage.removeItem(RELEASE_KEY);
            var stillLocked = root.querySelector('[data-up-lock]') !== null;
            showToast(stillLocked ? L.lockKept : L.lockReleased, stillLocked ? 'warning' : 'success');
        }
    } catch (err) { /* storage off */ }

    if (follow) {
        follow.addEventListener('change', function () {
            if (follow.checked) {
                schedule(0);
            } else {
                clearTimeout(timer);
                timer = null;
            }
        });
    }

    var st = stateEl();
    lockLeft = st ? parseInt(st.dataset.lockRemaining, 10) || 0 : 0;
    tickLock();
    setInterval(function () {
        if (lockLeft > 0) {
            lockLeft--;
        }
        tickLock();
    }, 1000);
    schedule(0);
});
</script>
