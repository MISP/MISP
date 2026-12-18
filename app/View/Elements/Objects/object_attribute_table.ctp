<?php
/**
 * An object's attributes as an index table: the row under an object that its
 * expand button opens, in the event's Objects tab and in the objects index.
 *
 * Parameters:
 *   attrs              array  the object's attributes, as the Objects tab loads them
 *   canEdit            bool   may modify the object's event
 *   canTag             bool   may tag the object's attributes
 *   mayGraph           bool   may add to a workspace
 *   enrichmentEnabled  bool   Plugin.Enrichment_services_enable
 *   cortexEnabled      bool   Plugin.Cortex_services_enable
 *   readonly           bool   for a page that has not loaded the attribute's
 *                             event: no selection box and no action menu, the
 *                             IDS and correlation states without their toggles
 *   remote             bool   a remote event's attributes (a feed or server
 *                             preview), whose ids name nothing here: no
 *                             sightings, enrichment hover or picture
 *   locked             bool   a deleted object's attributes: readonly, and
 *                             no tagging or analyst data either
 *   inlineEdit         bool   the values change in place, for whoever may
 *                             edit (the event's Objects tab); the category and
 *                             type come from the template and stay as they are
 *   distribution       bool   the distribution column (default true); the
 *                             objects index leaves it out
 *   unsaved            bool   attributes not saved yet (the object form's
 *                             review): readonly, and only the columns the
 *                             form fills, no tags, correlations, feed hits,
 *                             sightings or analyst data
 *
 * Read from the view: $baseurl, $me.
 */
$locked = !empty($locked);
$canEdit = !empty($canEdit) && !$locked;
$canTag = !empty($canTag) && !$locked;
$mayGraph = !empty($mayGraph) && !$locked;
$enrichmentEnabled = !empty($enrichmentEnabled);
$cortexEnabled = !empty($cortexEnabled);
$unsaved = !empty($unsaved);
$readonly = !empty($readonly) || $locked || $unsaved;
$remote = !empty($remote);
$inlineEdit = !empty($inlineEdit) && $canEdit && !$readonly && !$remote;
$showDistribution = $distribution ?? true;
App::uses('MispAttribute', 'Model');
$attachmentTypes = array_merge(MispAttribute::ZIPPED_DEFINITION, MispAttribute::UPLOAD_DEFINITIONS);

// An attribute's labels as the events index's lanes; adding one goes through
// the + ending the classification lane.
App::uses('AttributeLanes', 'Tools/EventOverview');
$attrs = AttributeLanes::attach($attrs ?? [], $me);
$ei = $this->EventIndex;
$lanes = [
    'attrib' => ['attribution', null],
    'behav' => ['behaviour', __('ATT&CK techniques, then mitigations')],
    'classif' => ['classification', __('Markings, other clusters and tags')],
];
$laneAdd = function ($attr) use ($canTag, $baseurl) {
    return $canTag ? AttributeLanes::addMenu($attr, $baseurl) : [];
};
?>
<?php if (!empty($attrs)): ?>
<div class="table-responsive">
    <table class="table table-hover align-middle mb-0 ix-table">
        <thead>
            <tr>
                <?php if (!$readonly): ?>
                <th></th>
                <?php endif; ?>
                <?php if ($showDistribution): ?>
                <th title="<?= h(__('Distribution')) ?>"><i class="fas fa-share-nodes"></i></th>
                <?php endif; ?>
                <th><?= __('Value') ?></th>
                <th><?= __('Category') ?></th>
                <th><?= __('Type') ?></th>
                <?php if (!$unsaved): ?>
                <?php foreach ($lanes as $key => [$lane, $title]): ?>
                <th class="te-lane te-c-<?= $key ?>"><span class="te-lanecap"<?= $title ? ' title="' . h($title) . '"' : '' ?>><?= $ei->laneIcon($lane) ?><span><?= h($ei->laneLabel($lane)) ?></span></span></th>
                <?php endforeach; ?>
                <?php endif; ?>
                <th class="text-center"><?= __('IDS') ?></th>
                <th class="text-center"><?= __('Correlate') ?></th>
                <?php if (!$unsaved): ?>
                <th><?= __('Related Events') ?></th>
                <th><?= __('Feed hits') ?></th>
                <th><?= __('Sightings') ?></th>
                <th><?= __('Analyst data') ?></th>
                <?php endif; ?>
                <?php if (!$readonly): ?>
                <th class="me-2"><?= __('Actions') ?></th>
                <?php endif; ?>
            </tr>
        </thead>
        <tbody>
        <?php foreach (
            $attrs as $attr
        ): ?>
        <?php // A feed's attributes (a remote preview) have no id. ?>
        <?php $attrId = (int)($attr['id'] ?? 0); ?>
            <tr data-primary-id="<?= $attrId ?>" data-dk-root="1"<?php if (
                !empty($attr['deleted'])
            ): ?> class="ov-attr-deleted"<?php
            endif; ?>>

                <?php if (!$readonly): ?>
                <!-- Checkbox -->
                <td>
                    <div class="d-inline-flex align-items-center
                                checkbox-actions-wrapper
                                checkbox-index">
                        <input
                            type="checkbox"
                            class="item-checkbox form-check-input
                                   mass-select mt-0"
                            data-item-id="<?= $attrId ?>"
                            data-can-delete="<?= $canEdit ? '1' : '0' ?>"
                            <?php if ($mayGraph && empty($attr['deleted'])): ?>
                            data-graph-item="<?= h(json_encode(['type' => 'Attribute', 'uuid' => $attr['uuid'], 'label' => $attr['value']])) ?>"
                            <?php endif; ?>
                        >
                    </div>
                </td>
                <?php endif; ?>

                <?php if ($showDistribution): ?>
                <!-- Distribution, in a column of its own as in the attribute index -->
                <td class="idx-col-distribution">
                    <?= $this->element('genericElementsBS5/IndexTable/Fields/distribution', [
                        'row' => $attr,
                        'field' => ['data_path' => 'distribution'],
                    ]) ?>
                </td>
                <?php endif; ?>

                <!-- Value + comment via attribute_value -->
                <td class="text-break">
                    <?php echo $this->element(
                        'genericElementsBS5/IndexTable/Fields/attribute_value',
                        [
                            'row'   => ['Attribute' => $attr],
                            'field' => [
                                'data_path' => 'Attribute',
                                'remote' => $remote,
                                'show_distribution' => false,
                                // An attachment keeps its value, as in the edit form.
                                'edit' => $inlineEdit && empty($attr['deleted'])
                                    && !in_array($attr['type'] ?? '', $attachmentTypes, true)
                                    ? $attrId : 0,
                            ],
                        ]
                    ); ?>
                </td>

                <!-- Category + Relation (merged) -->
                <td>
                    <div class="d-flex align-items-center gap-1">
                        <?php echo $this->element(
                            'genericElementsBS5/Badges/category',
                            ['category' => $attr['category'] ?? '']
                        ); ?>
                        <?= $this->element('genericElementsBS5/Badges/object_relation', [
                            'relation' => $attr['object_relation'] ?? '',
                        ]) ?>
                    </div>
                </td>

                <!-- Type -->
                <td>
                    <?php echo $this->element(
                        'genericElementsBS5/Badges/type',
                        ['type' => $attr['type'] ?? '']
                    ); ?>
                </td>

                <?php if (!$unsaved): ?>
                <?php foreach ($lanes as $key => [$lane, $title]): ?>
                <td class="te-lane te-c-<?= $key ?>">
                    <?= $this->element('genericElementsBS5/IndexTable/Fields/event_lane', [
                        'row' => $attr,
                        'field' => ['lane' => $lane, 'add' => $lane === 'classification' ? $laneAdd : null],
                    ]) ?>
                </td>
                <?php endforeach; ?>
                <?php endif; ?>

                <!-- IDS (interactive via ids.ctp) -->
                <td class="text-center">
                    <?php echo $this->element(
                        'genericElementsBS5/IndexTable/Fields/ids',
                        [
                            'row'   => $attr,
                            'field' => ['data_path' => 'to_ids', 'readonly' => $readonly],
                        ]
                    ); ?>
                </td>

                <!-- Correlate (interactive via correlate.ctp) -->
                <td class="text-center">
                    <?php echo $this->element(
                        'genericElementsBS5/IndexTable/Fields/correlate',
                        [
                            'row'   => $attr,
                            'field' => ['data_path' => 'disable_correlation', 'readonly' => $readonly],
                        ]
                    ); ?>
                </td>

                <?php if (!$unsaved): ?>
                <!-- Related Events -->
                <td>
                    <?php echo $this->element(
                        'genericElementsBS5/IndexTable/Fields/relatedEvents',
                        [
                            'row'   => $attr,
                            'field' => [],
                        ]
                    ); ?>
                </td>

                <!-- Feed Hits -->
                <td>
                    <?php echo $this->element(
                        'genericElementsBS5/IndexTable/Fields/feedHits',
                        [
                            'row'   => ['Attribute' => $attr],
                            'field' => [],
                        ]
                    ); ?>
                </td>

                <!-- Sightings -->
                <td>
                    <?php echo $this->element(
                        'genericElementsBS5/IndexTable/Fields/sightings',
                        [
                            'row'   => $attr,
                            'field' => [
                                'sightings' => [
                                    'data' => [],
                                    'csv'  => [],
                                ],
                                'readonly' => $remote,
                            ],
                        ]
                    ); ?>
                </td>

                <!-- Analyst data -->
                <td>
                    <?= $this->element(
                        'genericElementsBS5/IndexTable/Fields/analyst_data_badges',
                        [
                            'row'   => $attr,
                            'field' => [
                                'note_path'         => 'Note',
                                'opinion_path'      => 'Opinion',
                                'relationship_path' => 'Relationship',
                                'uuid_path'         => 'uuid',
                                'object_type'       => 'Attribute',
                                'readonly'          => $locked,
                            ],
                        ]
                    ) ?>
                </td>
                <?php endif; ?>

                <?php if (!$readonly): ?>
                <!-- Actions (3-dots dropdown) -->
                <td class="pe-3">
                    <div class="d-inline-flex align-items-center
                                checkbox-actions-wrapper
                                checkbox-index">
                        <?= $this->element('Objects/attribute_actions', [
                            'attr' => $attr,
                            'canEdit' => $canEdit,
                            'enrichmentEnabled' => $enrichmentEnabled,
                            'cortexEnabled' => $cortexEnabled,
                            'showView' => false,
                        ]) ?>
                    </div>
                </td>
                <?php endif; ?>
            </tr>
        <?php endforeach; ?>
        </tbody>
    </table>
</div>
<?php else: ?>
    <p class="text-muted small fst-italic px-3 py-2 mb-0">
        <i class="fas fa-info-circle me-1"></i>
        <?= __('No visible attributes.') ?>
    </p>
<?php endif; ?>
