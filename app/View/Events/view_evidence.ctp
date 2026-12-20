<?php
$this->set('headerTitle', __('Evidence review'));
$preview = $previewUserId !== null;
$context = $preview ? '/viewAs:' . (int)$previewUserId : '';
$reviewUrl = $baseurl . '/events/viewEvidence/' . (int)$eventId . $context;
$claimUrl = function ($id) use ($reviewUrl) {
    return $reviewUrl . '/judgment:' . rawurlencode($id);
};
$display = function (array $values) {
    return $values ? h(implode(' · ', $values)) : h(__('Unknown'));
};
?>
<div class="container-fluid py-3 text-break">
    <a href="<?= h($baseurl . '/events/view/' . (int)$eventId . $context) ?>">
        <?= h(__('Back to event %s', (int)$eventId)) ?>
    </a>
    <h1 class="h3 mt-2"><?= __('Evidence review') ?></h1>
    <p class="text-body-secondary">
        <?= __('Only visible records in this event are shown. Missing links do not establish absence. Check source text and permissions before sharing.') ?>
    </p>
    <?php if (!$review['claims']): ?>
        <p><?= __('No judgment available for this selection.') ?></p>
    <?php else:
        $selected = $review['selected'];
        $fields = $review['fields'];
    ?>
    <?php if ($review['cycle']): ?>
        <div class="alert alert-warning"><?= __('The revision history contains a cycle. Check the supersedes links before relying on a version.') ?></div>
    <?php endif; ?>
    <div class="row g-3">
        <nav class="col-lg-4" aria-label="<?= __('Judgments') ?>">
            <h2 class="h5"><?= __('Judgments') ?></h2>
            <div class="list-group">
                <?php foreach ($review['claims'] as $id => $text): ?>
                    <a class="list-group-item list-group-item-action<?= $id === $selected ? ' active' : '' ?>"
                       <?= $id === $selected ? 'aria-current="page"' : '' ?>
                       href="<?= h($claimUrl($id)) ?>"><?= h($text) ?></a>
                <?php endforeach; ?>
            </div>
        </nav>
        <section class="col-lg-8">
            <h2 class="h5"><?= h($review['claims'][$selected]) ?></h2>
            <?php if (isset($review['updated'][$selected])): ?>
                <p><?= h(__('Object updated %s UTC', $review['updated'][$selected])) ?></p>
            <?php endif; ?>
            <dl class="row">
                <?php foreach ([
                    'title' => __('Title'),
                    'confidence' => __('Confidence'),
                    'confidence-rationale' => __('Rationale'),
                    'alternative' => __('Alternatives'),
                ] as $key => $label): ?>
                    <?php if (isset($fields[$key])): ?>
                        <dt class="col-sm-3"><?= h($label) ?></dt>
                        <dd class="col-sm-9"><?= $display($fields[$key]) ?></dd>
                    <?php endif; ?>
                <?php endforeach; ?>
            </dl>
            <h3 class="h5"><?= __('Evidence') ?></h3>
            <dl class="row">
                <?php foreach ([
                    'supported-by' => __('Supported by'),
                    'contradicted-by' => __('Contradicted by'),
                    'cites' => __('Context'),
                    'based-on' => __('Based on'),
                ] as $type => $label): ?>
                    <dt class="col-sm-3"><?= h($label) ?></dt>
                    <dd class="col-sm-9">
                        <?php if (!$review['evidence'][$type]): ?>
                            <?= __('None visible') ?>
                        <?php endif; ?>
                        <?php foreach ($review['evidence'][$type] as $target => $text): ?>
                            <div>
                                <?php if (!$preview && isset($review['objects'][$target])): ?>
                                    <a href="<?= h($baseurl . '/objects/view/' . $review['objects'][$target]) ?>"><?= h($text) ?></a>
                                <?php else: ?>
                                    <?= h($text) ?>
                                <?php endif; ?>
                            </div>
                        <?php endforeach; ?>
                    </dd>
                <?php endforeach; ?>
            </dl>
            <?php if ($review['uses']): ?>
                <h3 class="h5"><?= __('Source dependence') ?></h3>
                <p><?= h(__('Visible contributions: %s. Distinct linked origins: %s.',
                    count($review['uses']), count($review['origins']))) ?>
                    <?= __('Distinct records alone do not prove independence.') ?></p>
                <div class="table-responsive">
                    <table class="table table-sm">
                        <thead><tr>
                            <th><?= __('Source') ?></th>
                            <th><?= __('Origin') ?></th>
                            <th><?= __('Contribution and dependence') ?></th>
                        </tr></thead>
                        <tbody>
                        <?php foreach ($review['uses'] as $use):
                            $row = $use['fields'];
                        ?>
                            <tr>
                                <td><?= $display($use['sources']) ?>
                                    <div><?= $display($row['locator'] ?? []) ?></div>
                                    <?php if (isset($row['access'])): ?>
                                        <small><?= __('Access') ?> · <?= $display($row['access']) ?></small>
                                    <?php endif; ?>
                                </td>
                                <td><?= $display($use['origins']) ?></td>
                                <td><?= $display($row['contribution'] ?? []) ?> ·
                                    <?= $display($row['dependence'] ?? []) ?>
                                    <div><?= $display($row['rationale'] ?? []) ?></div>
                                    <?php if (isset($row['assessor']) || isset($row['assessed-at'])): ?>
                                        <small><?= __('Assessed by') ?> <?= $display($row['assessor'] ?? []) ?>
                                            · <?= $display($row['assessed-at'] ?? []) ?></small>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
            <?php if ($review['coverage']): ?>
                <h3 class="h5"><?= __('Collection scope') ?></h3>
                <?php foreach ($review['coverage'] as $scope): ?>
                    <details class="mb-2">
                        <summary><?= $display($scope['channel'] ?? []) ?> ·
                            <?= $display($scope['coverage'] ?? []) ?></summary>
                        <dl class="row mt-2">
                            <?php foreach ([
                                'question' => __('Question'), 'language' => __('Language'),
                                'window-start' => __('Start'), 'window-end' => __('End'),
                                'collected-at' => __('Collected'), 'method' => __('Method'),
                                'limitations' => __('Limits'),
                            ] as $key => $label): ?>
                                <?php if (isset($scope[$key])): ?>
                                    <dt class="col-sm-3"><?= h($label) ?></dt>
                                    <dd class="col-sm-9"><?= $display($scope[$key]) ?></dd>
                                <?php endif; ?>
                            <?php endforeach; ?>
                        </dl>
                    </details>
                <?php endforeach; ?>
            <?php endif; ?>
            <h3 class="h5 mt-3"><?= __('Revisions and reports') ?></h3>
            <?php foreach (['prior' => __('Supersedes'), 'later' => __('Superseded by')] as $key => $label): ?>
                <?php foreach ($review[$key] as $id => $reason): ?>
                    <p><strong><?= h($label) ?></strong>
                        <a href="<?= h($claimUrl($id)) ?>"><?= h($review['claims'][$id]) ?></a>
                        <?php if (isset($review['updated'][$id])): ?>
                            <small><?= h(__('Object updated %s UTC', $review['updated'][$id])) ?></small>
                        <?php endif; ?>
                        <br><?= h($reason ?: __('No reason recorded on the link.')) ?></p>
                <?php endforeach; ?>
            <?php endforeach; ?>
            <ul>
                <?php foreach ($review['reports'] as $report): ?>
                    <li>
                        <?php if ($report['check']): ?>
                            <strong class="text-warning-emphasis"><?= __('Check earlier citation') ?></strong>
                        <?php endif; ?>
                        <?php if ($preview): ?>
                            <?= h($report['name']) ?>
                        <?php else: ?>
                            <a href="<?= h($baseurl . '/event_reports/view/' . $report['id']) ?>"><?= h($report['name']) ?></a>
                        <?php endif; ?>
                    </li>
                <?php endforeach; ?>
            </ul>
            <?php if ($review['prior'] || $review['later']): ?>
                <p><?= __('Review cited reports and notify prior recipients through approved channels. Track delivery and acknowledgments privately.') ?></p>
            <?php endif; ?>
            <?php if (!$preview): ?>
                <a class="btn btn-sm btn-outline-primary" href="<?= h($baseurl . '/objects/view/' . rawurlencode($selected)) ?>"><?= __('Open judgment') ?></a>
                <?php if ($canNote): ?>
                    <button class="btn btn-sm btn-outline-secondary" type="button"
                        data-url="<?= h($baseurl . '/analystData/add/Note/' . rawurlencode($selected) . '/Object') ?>"
                        onclick="openModal(this.dataset.url)"><?= __('Add review note') ?></button>
                <?php endif; ?>
            <?php endif; ?>
        </section>
    </div>
    <?php endif; ?>
</div>
