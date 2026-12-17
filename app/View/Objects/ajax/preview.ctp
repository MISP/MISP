<?php
/*
 * The Review step of the object form: the object as a row of the event's
 * Objects table, open on its attributes, from values that are not saved yet.
 */
$fields = [
    [
        'name' => __('Object'),
        'class' => 'oi-col-object',
        'element' => 'custom',
        'function' => function ($row) {
            return $this->element('Objects/index_object_cell', [
                'object' => $row['Object'],
                'open' => true,
                'distribution' => false,
            ]);
        },
    ],
    [
        'name' => __('References'),
        'class' => 'oi-col-refs',
        'element' => 'custom',
        'function' => function ($row) use ($references, $inbound) {
            return $this->element('Objects/object_relationships', [
                'references' => $references,
                'objId' => $row['Object']['id'],
                'eventId' => $row['Object']['event_id'],
                'canEdit' => false,
                'menuPrefix' => 'objPreviewRels',
                'inbound' => $inbound,
            ]);
        },
    ],
    [
        'name' => __('Distribution'),
        'header_html' => '<i class="fas fa-share-nodes"></i>',
        'header_title' => __('Distribution'),
        'data_path' => 'Object.distribution',
        'element' => 'distribution',
    ],
    [
        'name' => __('Seen'),
        'class' => 'oi-col-seen',
        'element' => 'custom',
        'function' => function ($row) {
            return $this->element('Objects/index_seen', ['object' => $row['Object']]);
        },
    ],
];
$columns = count($fields);
?>
<div class="ov-obj-preview dk-lanes">
    <div class="card shadow-sm">
        <div class="card-body p-0">
            <?= $this->element('genericElementsBS5/IndexTable/index_table', [
                'scaffold_data' => ['data' => [
                    'data' => [$row],
                    'fields' => $fields,
                    'table_class' => 'oi-table',
                    'row_class_callable' => function () {
                        return 'oi-open';
                    },
                    'row_after_callable' => function ($row) use ($attributes, $columns) {
                        return '<tr class="oi-detail"><td colspan="' . $columns . '"><div class="oi-card">'
                            . $this->element('Objects/object_attribute_table', [
                                'attrs' => $attributes,
                                'remote' => true,
                                'unsaved' => true,
                            ])
                            . $this->element('Objects/object_foot', ['object' => $row['Object']])
                            . '</div></td></tr>';
                    },
                ]],
            ]) ?>
        </div>
    </div>
</div>
