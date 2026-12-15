<?php
/*
 * One background job in the card view of its index, wired in through
 * `card_element` (see genericElementsBS5/IndexTable/index_card). Built on
 * the index card (index-cards.css); its own parts are .jbk-* in
 * jobs-index.css, drawn by the JobProfile helper. A job has no page of its
 * own: the title is not a link.
 */
$job = $row['Job'] ?? [];
if (empty($job['id'])) {
    return;
}
$jp = $this->JobProfile;
$id = (int)$job['id'];
$state = $jp->state($job);
$type = (string)($job['job_type'] ?? '');
$message = trim((string)($job['message'] ?? ''));
?>
<article class="dk-card is-entry jbk-card is-<?= h($state) ?>" data-job-id="<?= $id ?>">
    <div class="dk-kick">
        <span class="dk-lead">
            <i class="fas <?= h($jp->queueIcon($job['worker'] ?? '')) ?>" aria-hidden="true"></i>
            <?php if (!empty($sections['selector'])): ?>
                <span class="dk-sel"><?= implode('', $sections['selector']) ?></span>
            <?php endif; ?>
        </span>
        <span class="dk-id">#<?= $id ?></span>
        <?= $jp->queue($job['worker'] ?? '') ?>
        <div class="jbk-kick-end">
            <?= $jp->statePill($state) ?>
            <?php if (!empty($sections['extra'])): ?>
                <div class="dk-menu"><?= implode('', $sections['extra']) ?></div>
            <?php endif; ?>
        </div>
    </div>
    <h3 class="dk-title is-line">
        <span title="<?= h($type) ?>"><?= h($jp->title($job)) ?></span>
    </h3>
    <p class="dk-desc" title="<?= h($message) ?>">
        <?= $message === '' ? '<span class="dk-none">' . h(__('No message')) . '</span>' : h($message) ?>
    </p>
    <div class="dk-rows">
        <div class="dk-rl"><i class="fas fa-crosshairs"></i><?= h(__('Input')) ?></div>
        <div class="dk-ctx"><?= $jp->input($job['job_input'] ?? '', $baseurl) ?></div>
        <div class="dk-rl jbk-by"><i class="fas fa-building"></i><?= h(__('Requested by')) ?></div>
        <div class="dk-ctx jbk-by"><?= $jp->requester($row) ?></div>
        <div class="dk-rl"><i class="fas fa-fingerprint"></i><?= h(__('Process')) ?></div>
        <div class="dk-ctx"><?= $jp->process($job['process_id'] ?? '') ?></div>
    </div>
    <?= $jp->meter($job, $state, $baseurl) ?>
    <div class="dk-foot">
        <?= $jp->created($job) ?>
        <?= $jp->duration($job, $state) ?>
    </div>
</article>
