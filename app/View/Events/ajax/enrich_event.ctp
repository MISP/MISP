<?php
/*
 * events/enrichEvent — pick the expansion modules to run over the whole event.
 *
 * Set by the controller:
 *   $modules  array  Module::getEnabledModules(…, 'expansion'), so
 *                    $modules['modules'] is a list of ['name' => …, …]
 */

App::uses('ModuleTopics', 'Tools');

$available = array_map(function ($module) {
    return [
        'name' => $module['name'],
        'description' => $module['meta']['description'] ?? '',
        'topics' => ModuleTopics::of($module),
    ];
}, $modules['modules'] ?? []);
/* enrichEvent() passes only the module list, so the id comes from the URL. */
$eventId = $this->request->params['pass'][0] ?? ($id ?? null);

$uid = 'evt-enrich-' . dechex(mt_rand());
$hasModules = !empty($available);

echo $this->Form->create('Event', [
    'id' => 'PromptForm',
    'url' => $this->request->here(false),
    'class' => 'm-0',
]);
?>
<div style="border-radius: var(--bs-modal-border-radius, var(--bs-border-radius-lg)); overflow: hidden;">
    <?= $this->element('genericElementsBS5/Forms/modal_header', [
        'accent' => 'enrichment',
        'eyebrow' => __('Event'),
        'title' => __('Enrich event'),
        'description' => __('Runs the selected expansion modules over the attributes of this event.'),
        'titleIcon' => 'fas fa-wand-magic-sparkles',
        'icon' => 'fas fa-wand-magic-sparkles',
    ]) ?>

    <div class="px-4 py-4 d-flex flex-column gap-3">
        <?php if (!$hasModules): ?>
            <p class="mb-0 lh-base text-body-secondary">
                <?= __('No expansion module is enabled on this instance, so there is nothing to run.') ?>
            </p>
        <?php else: ?>
            <div>
                <?= $this->element('genericElementsBS5/Forms/section_label', [
                    'accent' => 'enrichment',
                    'label' => __('Expansion modules'),
                    'badge' => (string)count($available),
                ]) ?>

                <?= $this->element('Modules/list_filter', ['listId' => $uid . '-list', 'modules' => $available]) ?>

                <div class="border rounded-2 px-3 py-2"
                     id="<?= h($uid) ?>-list"
                     style="max-height:15rem; overflow-y:auto;">
                    <?php foreach ($available as $module): ?>
                        <div class="form-check mb-1" data-module-row
                             title="<?= h($module['description']) ?>"
                             data-text="<?= h(mb_strtolower($module['name'] . ' ' . $module['description'])) ?>"
                             data-topics="<?= h(json_encode($module['topics'])) ?>">
                            <?= $this->Form->checkbox($module['name'], [
                                'class' => 'form-check-input',
                                'id' => $uid . '-mod-' . h($module['name']),
                            ]) ?>
                            <label class="form-check-label" style="font-size:.85rem;"
                                   for="<?= h($uid . '-mod-' . $module['name']) ?>">
                                <?= h($module['name']) ?>
                            </label>
                        </div>
                    <?php endforeach; ?>
                    <div class="text-body-secondary fst-italic d-none"
                         data-module-none style="font-size:.8rem;">
                        <?= __('No module matches.') ?>
                    </div>
                </div>

                <?= $this->element('genericElementsBS5/Forms/field_hint', [
                    'text' => __('Enrichment runs as a background job; its results appear on the event once it completes.'),
                ]) ?>
            </div>
        <?php endif; ?>
    </div>

    <?= $this->element('genericElementsBS5/Forms/modal_footer', [
        'accent' => 'enrichment',
        'bleed' => true,
        'meta' => $eventId === null ? [] : [['label' => __('Event'), 'id' => $eventId]],
        'cancel' => ['label' => $hasModules ? __('Cancel') : __('Close'), 'icon' => 'fas fa-xmark'],
        'submit' => $hasModules
            ? [
                'label' => __('Enrich'),
                'icon' => 'fas fa-wand-magic-sparkles',
                'type' => 'submit',
                'id' => $uid . '-submit',
                // enrichmentRouter throws "modules not set" on an empty list
                'disabled' => true,
            ]
            : false,
    ]) ?>
</div>
<?= $this->Form->end() ?>

<?php if ($hasModules): ?>
<script>
(function () {
    var list = document.getElementById('<?= $uid ?>-list');
    var submit = document.getElementById('<?= $uid ?>-submit');
    if (!list) {
        return;
    }

    // Nothing checked is not a request the endpoint accepts.
    function syncSubmit() {
        if (submit) {
            submit.disabled = !list.querySelector('input[type=checkbox]:checked');
        }
    }
    list.addEventListener('change', syncSubmit);
    syncSubmit();
})();
</script>
<?php endif; ?>
