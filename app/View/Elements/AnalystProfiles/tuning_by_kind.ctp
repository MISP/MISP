<?php
/**
 * A signal's tuning as a table, one row per kind of answer: what makes
 * it a verdict, and how long it counts, drawn on a log scale like the
 * lifetime ruler. Module exceptions sit under it. Each setting is still
 * changed where it is read (inline_value.ctp); an exception is added or
 * removed by posting the whole map (analyst-profile-settings.js).
 *
 * @var array $item A signal row carrying `by_kind`
 * @var array $fields The config fields the table draws
 * @var bool $editable
 * @var callable $reading A field's value as a reader says it
 */
App::uses('AnalystProfileFormTool', 'Tools/AnalystProfile');

$byKind = $item['by_kind'];
$byKey = array();
foreach ($fields as $field) {
    $byKey[$field['key']] = $field;
}

// The scale starts at twelve hours and runs past a year, so a week and a month sit apart.
$top = 17520;
foreach ($byKind['rows'] as $row) {
    $top = max($top, (int)ceil((int)$row['hours'] * 1.3));
}
$at = function ($hours) use ($top) {
    if ($hours <= 0) {
        return 100;
    }
    return round(max(2, log(max(1, $hours / 12)) / log($top / 12) * 100), 2);
};
$ticks = array(
    24 => __('1 d'),
    168 => __('1 wk'),
    720 => __('1 mo'),
    8760 => __('1 yr'),
);
$hoursWord = function ($hours) {
    return sprintf(__n('%s hour', '%s hours', $hours), number_format($hours));
};

$cell = function (array $field, $compactFollow = false) use ($editable, $reading) {
    $unit = $field['unit'] ?? null;
    ob_start();
    ?>
    <div class="ap-rule-set ap-kinds-set" data-ap-set="<?= h(implode('.', $field['path'])) ?>">
        <label class="ap-rule-k visually-hidden" for="<?= h(AnalystProfileFormTool::fieldId($field['path'])) ?>"><?=
            h($field['label']) ?></label>
        <?php if ($editable): ?>
            <?= $this->element('AnalystProfiles/inline_value', array(
                'field' => $field,
                'unit' => $unit,
                'compactFollow' => $compactFollow,
            )) ?>
        <?php else: ?>
            <?php $following = $field['value'] === null && isset($field['follows'], $field['resolved']); ?>
            <b class="ap-rule-v"><?= h($following && $compactFollow
                ? number_format((float)$field['resolved'])
                : $reading($field)) ?><?php if (!empty($unit) && (!$following || $compactFollow)): ?>
                <span class="wb-unit"><?= h($unit) ?></span><?php endif; ?></b>
        <?php endif; ?>
    </div>
    <?php
    return ob_get_clean();
};
$exceptions = $byKind['exceptions'];
?>
<div class="ap-kinds" data-ap-kinds>
    <div class="ap-kinds-tbl" role="table" aria-label="<?= h(__('Tuning by kind of answer')) ?>">
        <div class="ap-kinds-row ap-kinds-head" role="row">
            <span role="columnheader"><?= h(__('Kind of answer')) ?></span>
            <span role="columnheader"><?= h(__('Reads as a verdict when')) ?></span>
            <span role="columnheader" class="ap-kinds-winh">
                <span><?= h(__('Stops counting after')) ?></span>
                <span class="ap-kinds-scale" aria-hidden="true">
                    <?php foreach ($ticks as $hours => $word): ?>
                        <span style="--at: <?= h($at($hours)) ?>%"><?= h($word) ?></span>
                    <?php endforeach; ?>
                </span>
            </span>
        </div>
        <?php foreach ($byKind['rows'] as $row): ?>
            <?php
            $window = $byKey[$row['window']] ?? null;
            if ($window === null) {
                continue;
            }
            $hours = $row['hours'];
            ?>
            <div class="ap-kinds-row<?= $row['follows'] ? ' is-following' : '' ?>" role="row"
                 data-ap-kind="<?= h($row['id']) ?>">
                <div class="ap-kinds-name" role="rowheader">
                    <b><?= h($row['label']) ?></b>
                    <?php if ($row['vendors'] !== ''): ?>
                        <span><?= h($row['vendors']) ?></span>
                    <?php endif; ?>
                </div>
                <div class="ap-kinds-reads" role="cell">
                    <?php if (empty($row['reads'])): ?>
                        <span class="ap-kinds-quiet"><?= h($row['reads_note'] ?? '—') ?></span>
                    <?php else: ?>
                        <?php foreach ($row['reads'] as $part): ?>
                            <?php if (isset($part['key']) && isset($byKey[$part['key']])): ?>
                                <?= $cell($byKey[$part['key']]) ?>
                            <?php elseif (isset($part['text'])): ?>
                                <span><?= h(trim($part['text'])) ?></span>
                            <?php endif; ?>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </div>
                <div class="ap-kinds-win" role="cell">
                    <div class="ap-kinds-val">
                        <?= $cell($window, true) ?>
                        <?php if ($row['follows']): ?>
                            <span class="ap-kinds-note"><?= h(__('as any other answer')) ?></span>
                        <?php elseif ($hours === 0): ?>
                            <span class="ap-kinds-note"><?= h(__('never stops counting')) ?></span>
                        <?php endif; ?>
                    </div>
                    <?php if ($hours !== null): ?>
                        <span class="ap-life-track ap-kinds-track<?= $hours === 0 ? ' is-never' : '' ?>" role="img"
                              aria-label="<?= h($hours === 0
                                  ? __('Never stops counting')
                                  : sprintf(__('Stops counting after %s'), $hoursWord($hours))) ?>">
                            <?php foreach (array_keys($ticks) as $tick): ?>
                                <i class="ap-life-grid" style="left: <?= h($at($tick)) ?>%"></i>
                            <?php endforeach; ?>
                            <span class="ap-life-cur" style="width: <?= h($at($hours)) ?>%"></span>
                        </span>
                    <?php endif; ?>
                </div>
            </div>
        <?php endforeach; ?>
    </div>
    <?php if ($exceptions !== null): ?>
        <div class="ap-kinds-exc" data-ap-kinds-exc
             data-ap-exc-name="<?= h(AnalystProfileFormTool::fieldName($exceptions['path'])) ?>"
             data-ap-exc-after="<?= h(__('stops counting after %s hours')) ?>"
             data-ap-exc-never="<?= h(__('never stops counting')) ?>">
            <span class="ap-kinds-exc-k"><?= h(__('Module exceptions')) ?></span>
            <?php if (empty($exceptions['entries'])): ?>
                <span class="ap-kinds-quiet"><?= h(__('none, every module follows its kind')) ?></span>
            <?php endif; ?>
            <?php foreach ($exceptions['entries'] as $entry): ?>
                <span class="ap-kinds-chip">
                    <b class="wb-id"><?= h($entry['module']) ?></b>
                    <span><?= h($entry['hours'] === 0
                        ? __('never stops counting')
                        : sprintf(__('stops counting after %s'), $hoursWord($entry['hours']))) ?></span>
                    <?php if ($editable): ?>
                        <button type="button" class="ap-kinds-chip-x" data-ap-exc-remove="<?= h($entry['module']) ?>"
                                aria-label="<?= h(sprintf(__('Remove the exception for %s'), $entry['module'])) ?>"
                                title="<?= h(__('Remove')) ?>">
                            <i class="fas fa-xmark" aria-hidden="true"></i>
                        </button>
                    <?php endif; ?>
                </span>
            <?php endforeach; ?>
            <?php if ($editable): ?>
                <?php $pickId = AnalystProfileFormTool::fieldId($exceptions['path'], array('add')); ?>
                <button type="button" class="btn btn-sm btn-outline-primary ap-kinds-add" data-ap-exc-add>
                    <i class="fas fa-plus me-1" aria-hidden="true"></i><?= h(__('Add a module')) ?>
                </button>
                <span class="ap-kinds-exc-form" data-ap-exc-form hidden>
                    <label class="visually-hidden" for="<?= h($pickId) ?>"><?= h(__('Module')) ?></label>
                    <?php if (!empty($exceptions['offer'])): ?>
                        <select class="form-select form-select-sm" id="<?= h($pickId) ?>" data-ap-exc-module required>
                            <option value=""><?= h(__('Pick a module…')) ?></option>
                            <?php foreach ($exceptions['offer'] as $name => $description): ?>
                                <option value="<?= h($name) ?>" title="<?= h($description) ?>"><?= h($name) ?></option>
                            <?php endforeach; ?>
                        </select>
                    <?php else: ?>
                        <input type="text" class="form-control form-control-sm" id="<?= h($pickId) ?>"
                               data-ap-exc-module required pattern="[A-Za-z0-9_.\-]+"
                               placeholder="<?= h(__('module name')) ?>">
                    <?php endif; ?>
                    <span><?= h(__('stops counting after')) ?></span>
                    <label class="visually-hidden" for="<?= h($pickId) ?>-hours"><?= h(__('Hours')) ?></label>
                    <input type="number" min="0" step="1" required class="form-control form-control-sm"
                           id="<?= h($pickId) ?>-hours" data-ap-exc-hours>
                    <span class="wb-unit"><?= h(__('hours')) ?></span>
                    <button type="button" class="btn btn-sm btn-success" data-ap-exc-save
                            aria-label="<?= h(__('Save')) ?>" title="<?= h(__('Save')) ?>">
                        <i class="fas fa-check" aria-hidden="true"></i>
                    </button>
                    <button type="button" class="btn btn-sm btn-outline-secondary" data-ap-exc-cancel
                            aria-label="<?= h(__('Cancel')) ?>" title="<?= h(__('Cancel')) ?>">
                        <i class="fas fa-xmark" aria-hidden="true"></i>
                    </button>
                </span>
                <span data-ap-exc-inputs hidden>
                    <input type="hidden" name="<?= h(AnalystProfileFormTool::fieldName($exceptions['path'],
                        array('__present'))) ?>" value="1">
                    <?php foreach ($exceptions['entries'] as $entry): ?>
                        <input type="hidden" data-ap-exc-entry="<?= h($entry['module']) ?>"
                               name="<?= h(AnalystProfileFormTool::fieldName($exceptions['path'],
                                   array($entry['module']))) ?>" value="<?= h($entry['hours']) ?>">
                    <?php endforeach; ?>
                </span>
            <?php endif; ?>
        </div>
    <?php endif; ?>
    <?php if (!empty($byKind['sorting'])): ?>
        <details class="ap-kinds-how">
            <summary>
                <i class="fas fa-circle-info" aria-hidden="true"></i><?= h(__('How an answer finds its kind')) ?>
            </summary>
            <p><?= h(__('By the MISP object its module returns, not by the module itself: one module can land'
                . ' in two kinds, and a module returning none of these objects is never counted. A module'
                . ' exception sets the window for every answer that module gives.')) ?></p>
            <ul class="ap-kinds-sort">
                <?php foreach ($byKind['sorting'] as $route): ?>
                    <li>
                        <span class="ap-kinds-objs">
                            <?php foreach ($route['objects'] as $object): ?>
                                <code><?= h($object) ?></code>
                            <?php endforeach; ?>
                            <?php if (!empty($route['about'])): ?>
                                <span class="ap-kinds-about"><?= h($route['about']) ?></span>
                            <?php endif; ?>
                        </span>
                        <i class="fas fa-arrow-right" aria-hidden="true"></i>
                        <?php if ($route['lands'] !== null): ?>
                            <b><?= h($route['lands']) ?></b>
                        <?php else: ?>
                            <span class="ap-kinds-quiet"><?= h(__('shown on the Enrichment tab, never counted')) ?></span>
                        <?php endif; ?>
                    </li>
                <?php endforeach; ?>
            </ul>
        </details>
    <?php endif; ?>
</div>
