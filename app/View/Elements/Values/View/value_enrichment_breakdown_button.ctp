<?php
/**
 * The verdict's way into how each enrichment answer counted. The
 * breakdown is fetched when first opened (value-enrichment-breakdown.js):
 * it reads the module catalogue, which the verdict itself never needs.
 *
 * @var string $value
 * @var int $counted Modules that moved the score, from the verdict
 * @var int|null $profileId Score under this profile rather than the reader's
 */
App::uses('ValueUrlTool', 'Tools/ValueIntelligence');

$counted = (int)($counted ?? 0);
$url = array(
    'controller' => 'values',
    'action' => 'viewEnrichmentBreakdown',
    ValueUrlTool::address($value),
);
if (!empty($profileId)) {
    $url['?'] = array('profile' => (int)$profileId);
}
?>
<span class="vp-ebd" data-vp-ebd data-vp-ebd-url="<?= $this->Html->url($url) ?>"
      data-vp-ebd-failed="<?= h(__('Could not load how enrichment counted.')) ?>">
    <button type="button" class="vp-ebd-btn" data-vp-ebd-open aria-haspopup="dialog" aria-expanded="false"
            title="<?= h(__('Which enrichment modules answered for this value, and what each one did to the score')) ?>">
        <i class="fas fa-wand-magic-sparkles" aria-hidden="true"></i>
        <?= h(__('Enrichment')) ?> ·
        <?= h($counted > 0
            ? sprintf(__n('%s module counted', '%s modules counted', $counted), $counted)
            : __('none counted')) ?>
        <i class="fas fa-caret-down" aria-hidden="true"></i>
    </button>
    <template data-vp-ebd-loader><?= $this->element('genericElementsBS5/loader', array('size' => 'sm')) ?></template>
</span>
