<?php
/**
 * The full comparison as the content of #mainModal: what the view, the
 * editor and the index open instead of leaving for the simulate page.
 * An open edit is posted here, so this side is what is being typed
 * rather than what was last saved.
 *
 * @var array $base
 * @var array|null $against
 * @var string|null $focus
 */
echo $this->element('genericElementsBS5/Forms/modal_header', array(
    'eyebrow' => __('Analyst Profiles'),
    'title' => __('Full comparison'),
    'description' => $this->element('AnalystProfiles/compare_heading'),
    'titleIcon' => 'fas fa-flask',
    'icon' => 'fas fa-flask',
    'accent' => 'primary',
));
?>
<div class="px-4 py-3">
    <?= $this->element('AnalystProfiles/compare_board', array('modal' => true)) ?>
</div>
<?= $this->element('genericElementsBS5/Forms/modal_footer', array(
    'accent' => 'primary',
    'bleed' => true,
    'align' => 'between',
    'cancel' => array('label' => __('Close'), 'icon' => 'fas fa-xmark'),
    'submit' => false,
)) ?>
