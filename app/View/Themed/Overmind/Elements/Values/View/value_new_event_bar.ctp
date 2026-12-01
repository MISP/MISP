<?php
/**
 * The bar the picked enrichment findings collect in, and the strings
 * value-new-event.js speaks with.
 *
 * @var string $value
 * @var string $valueB64
 */
App::uses('ValueNewEventTool', 'Tools/ValueIntelligence');

$token = isset($this->request->params['_Token']['key'])
    ? $this->request->params['_Token']['key']
    : '';
?>
<div class="vp-ne-bar-room" aria-hidden="true"></div>
<div class="vp-ne-bar" data-vp-ne-bar role="region"
     aria-label="<?= h(__('Picked findings')) ?>"
     data-key="<?= h(hash('sha256', $value)) ?>"
     data-url="<?= h($baseurl . '/values/newEvent/' . $valueB64) ?>"
     data-token="<?= h($token) ?>"
     data-pick="<?= h(__('Pick')) ?>"
     data-picked="<?= h(__('Picked')) ?>"
     data-pick-all="<?= h(__('Pick all')) ?>"
     data-all-picked="<?= h(__('All picked')) ?>"
     data-pick-all-title="<?= h(__('Pick the %s findings shown here')) ?>"
     data-unpick-all-title="<?= h(__('Unpick the %s findings shown here')) ?>"
     data-pick-all-n="<?= h(__('Pick all %s')) ?>"
     data-pick-all-loading="<?= h(__('Loading answers…')) ?>"
     data-pick-every-title="<?= h(__('Pick every finding of every answer')) ?>"
     data-pick-every-title-n="<?= h(__('Pick the %s findings of every answer')) ?>"
     data-unpick-every-title="<?= h(__('Unpick the %s findings of every answer')) ?>"
     data-max="<?= h(ValueNewEventTool::MAX_PICKS) ?>"
     data-limit="<?= h(__('%s is the most one event takes')) ?>"
     data-findings-one="<?= h(__('%s finding picked')) ?>"
     data-findings-many="<?= h(__('%s findings picked')) ?>"
     data-modules-one="<?= h(__('from %s module')) ?>"
     data-modules-many="<?= h(__('from %s modules')) ?>"
     data-created="<?= h(__('Event #%s created with the value.')) ?>"
     data-created-one="<?= h(__('Event #%s created with the value and 1 finding.')) ?>"
     data-created-many="<?= h(__('Event #%s created with the value and %s findings.')) ?>"
     data-failed="<?= h(__('%s findings could not be added; the event holds the rest.')) ?>"
     data-open="<?= h(__('Open event')) ?>"
     data-close="<?= h(__('Close')) ?>"
     data-error="<?= h(__('The event could not be created.')) ?>">
    <div class="vp-ne-bar-inner">
        <span class="vp-ne-bar-count">
            <i class="fas fa-layer-group" aria-hidden="true"></i>
            <span data-vp-ne-count></span>
        </span>
        <span class="vp-ne-bar-acts">
            <button type="button" class="btn btn-sm btn-outline-secondary" data-vp-ne-clear>
                <i class="fas fa-xmark" aria-hidden="true"></i>
                <?= h(__('Clear')) ?>
            </button>
            <?php if ($this->Acl->canAccess('collectionElements', 'addItems')): ?>
                <?= $this->element('intel_graph_add', array(
                    'items' => array(),
                    'class' => 'd-none',
                    'title' => __('Add the picked findings to your workspace'),
                    'stateless' => true,
                    'id' => 'vp-ne-collect',
                )) ?>
            <?php endif; ?>
            <button type="button" class="btn btn-sm btn-primary fw-semibold" data-vp-ne-open>
                <i class="fas fa-calendar-plus" aria-hidden="true"></i>
                <?= h(__('New event…')) ?>
            </button>
        </span>
    </div>
</div>
<div class="vp-ne-toasts" aria-live="polite" aria-atomic="true"></div>
