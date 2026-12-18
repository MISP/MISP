<?php
$this->set('headerTitle', __('Feed overlap analysis'));
$this->set('headerDescription', __('Compare the cached indicator values across feeds and MISP servers.'));
$this->set('headerActions', [[
    'type' => 'navigate',
    'label' => __('Back to feeds'),
    'icon' => 'arrow-left',
    'url' => $baseurl . '/feeds/index',
]]);
?>
<div class="container-fluid px-3 px-md-4 pb-4 feed-overlap">
    <?= $this->element('Feeds/overlap', ['comparison' => $comparison]) ?>
</div>
