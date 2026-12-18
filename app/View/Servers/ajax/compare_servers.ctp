<?php
/*
 * The server overlap analysis. It opens at once on the list of servers;
 * server-overlap.js then fetches their event indexes a few at a time and,
 * once they are in, draws their comparison (ajax/compare_servers_matrix).
 */
$config = [
    'url' => $baseurl . '/servers/compareServers',
    'text' => [
        'waiting' => __('Waiting'),
        'fetching' => __('Fetching…'),
        'event' => __('{count} event'),
        'events' => __('{count} events'),
        'failed' => __('Failed'),
        'unreadable' => __('The answer could not be read. Your session may have expired.'),
        'progress' => __('{done} of {total}'),
        'failedTitle' => __('Not compared'),
        'noneFetched' => __('No event index could be fetched: there is nothing to compare.'),
        'comparisonFailed' => __('The comparison could not be drawn.'),
    ],
];
?>
<?= $this->element('genericElementsBS5/Forms/modal_header', [
    'eyebrow' => __('Servers'),
    'title' => __('Server overlap analysis'),
    'titleIcon' => 'fas fa-table-cells',
    'description' => __('How many published events the servers and this instance have in common, matched by event UUID.'),
    'close' => true,
]) ?>

<div class="px-4 py-4" data-server-overlap="<?= h(json_encode($config)) ?>">
    <?php if (empty($servers)): ?>
        <div class="text-center text-body-secondary py-4">
            <i class="fas fa-server fs-3 d-block mx-auto mb-2 opacity-50" aria-hidden="true"></i>
            <?= __('No server is configured: there is nothing to compare.') ?>
        </div>
    <?php else: ?>
        <section data-overlap-fetch>
            <div class="d-flex align-items-baseline justify-content-between gap-3 mb-2">
                <h5 class="h6 fw-semibold mb-0" data-overlap-fetch-title>
                    <?= __('Fetching the event indexes') ?>
                </h5>
                <span class="small text-body-secondary" data-overlap-progress aria-live="polite">
                    <?= __('%s of %s', 0, count($servers)) ?>
                </span>
            </div>
            <ul class="list-group">
                <?php foreach ($servers as $server): ?>
                    <li class="list-group-item d-flex align-items-start gap-3"
                        data-overlap-server="<?= h($server['Server']['id']) ?>">
                        <span class="text-body-secondary pt-1" data-overlap-state aria-hidden="true">
                            <i class="fas fa-clock fa-fw"></i>
                        </span>
                        <div class="flex-grow-1" style="min-width:0;">
                            <div class="fw-semibold text-truncate" data-overlap-name>
                                <?= h($server['Server']['name']) ?>
                                <span class="text-body-secondary small fw-normal">(S<?= h($server['Server']['id']) ?>)</span>
                            </div>
                            <div class="small text-body-secondary text-truncate"><?= h($server['Server']['url']) ?></div>
                            <div class="small text-danger-emphasis text-break mt-1" data-overlap-error hidden></div>
                        </div>
                        <span class="small text-body-secondary text-nowrap pt-1" data-overlap-status>
                            <?= __('Waiting') ?>
                        </span>
                    </li>
                <?php endforeach; ?>
            </ul>
            <p class="small text-body-secondary mt-2 mb-0" data-overlap-fetch-note hidden></p>
        </section>
        <div data-overlap-result hidden>
            <?= $this->element('genericElementsBS5/loader', ['label' => __('Comparing the event indexes…')]) ?>
        </div>
    <?php endif; ?>
</div>

<?= $this->element('genericElementsBS5/Forms/modal_footer', [
    'hint' => __('Published events only. The servers’ pull rules are not applied.'),
    'cancel' => ['label' => __('Close'), 'icon' => ''],
    'submit' => false,
    'bleed' => true,
]) ?>
<?= $this->element('genericElements/assetLoader', ['js' => ['server-overlap']]) ?>
