<?php
/*
 * A taxonomy's tile: the hue its tags wear (TagChipTool::hue of the
 * namespace) and, under it, the colours it declares when they tell its
 * values apart (Taxonomy::declaredPalettes()). Drawn on the index's cards,
 * its table and the view's header; styles in css/tag-chips.css.
 *
 *   $namespace  string
 *   $palette    string[] declared colours, none for no band
 *   $size       CSS length, 38px when absent; em follows the text around it
 *   $class      extra classes
 */
App::uses('TagChipTool', 'Tools');

$palette = array_values(array_filter((array)($palette ?? []), function ($colour) {
    return (bool)preg_match('/^#[0-9a-f]{3}(?:[0-9a-f]{3})?$/i', (string)$colour);
}));
$band = '';
if (count($palette) > 1) {
    $stops = [];
    foreach ($palette as $i => $colour) {
        $stops[] = sprintf(
            '%s %s%% %s%%',
            $colour,
            round($i * 100 / count($palette), 2),
            round(($i + 1) * 100 / count($palette), 2)
        );
    }
    $band = '<span class="tx-band" style="background:linear-gradient(to right,' . h(implode(',', $stops)) . ')"></span>';
}
$style = '--tx-h:' . (int)TagChipTool::hue((string)($namespace ?? ''));
if (!empty($size)) {
    $style .= ';--tx-size:' . $size;
}
?>
<span class="tx-tile<?= empty($class) ? '' : ' ' . h($class) ?>" style="<?= h($style) ?>" aria-hidden="true"><i class="fas fa-tags"></i><?= $band ?></span>
