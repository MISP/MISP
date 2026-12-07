<?php
/**
 * One finding's detail: every object merged into the row, each under the
 * module that returned it, drawn as the module panes draw it.
 *
 * Lazily loaded from ValuesController::viewEnrichmentFinding.
 *
 * @var array $valueIntelligence `row`, `sources`
 */
$sources = $valueIntelligence['sources'];
?>
<div class="vp-ef-detail" data-vp-ef-detail="<?= h($valueIntelligence['row']) ?>">
    <?php if (empty($sources)): ?>
        <div class="vp-e-cold-prose mb-0"><?= h(__(
            'This finding is no longer in the stored answers. A module may'
            . ' have been asked again since the page was loaded.'
        )) ?></div>
    <?php endif; ?>
    <?php foreach ($sources as $source): ?>
        <?php $item = $source['item']; ?>
        <div class="vp-ef-source" data-vp-ef-source="<?= h($source['module']) ?>">
            <div class="vp-ef-source-head">
                <span class="vp-ef-source-module"><?= h($source['module']) ?></span>
                <span class="vp-ef-source-asked"><?= h(__('asked as')) ?>
                    <span class="vp-e-type"><?= h($source['type']) ?></span></span>
            </div>
            <?php if ($source['kind'] === 'object'): ?>
                <div class="vp-ef-object">
                    <?= $this->element('Objects/object_header', array(
                        'object' => array(
                            'name' => $item['name'],
                            'meta-category' => $item['meta_category'] ?? '',
                            'template_version' => null,
                        ),
                        'ctx' => array(
                            'count' => count($item['attributes']),
                            'deleted' => false,
                            'distribution' => false,
                            'firstValue' => '',
                            'firstRelation' => '',
                        ),
                    )) ?>
                    <?= $this->element('genericElementsBS5/Badges/comment', array('comment' => $item['comment'] ?? '', 'class' => 'oi-comment')) ?>
                </div>
                <?php if (empty($item['attributes'])): ?>
                    <div class="vp-e-obj-empty"><?= h(__('The module returned this object with no attributes.')) ?></div>
                <?php else: ?>
                    <div class="table-responsive">
                        <?= $this->element('Values/View/value_enrichment_attributes', array(
                            'attributes' => $item['attributes'],
                        )) ?>
                    </div>
                <?php endif; ?>
            <?php else: ?>
                <?php
                $attribute = $source['kind'] === 'attribute' ? $item : array(
                    'type' => $item['types'][0] ?? '',
                    'value' => $item['value'],
                    'category' => null,
                    'to_ids' => false,
                    'known' => !empty($item['known']),
                );
                ?>
                <div class="table-responsive">
                    <?= $this->element('Values/View/value_enrichment_attributes', array(
                        'attributes' => array($attribute),
                    )) ?>
                </div>
            <?php endif; ?>
        </div>
    <?php endforeach; ?>
</div>
