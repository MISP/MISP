<?php
/**
 * The line under a list a full drawing cut at `ValueRendererBase::LIST_CAP`.
 * Prints nothing when the list was not cut.
 *
 * @var int $listed Rows the drawing lists
 * @var int $total Rows the answer holds
 */
if ((int)$total <= (int)$listed) {
    return;
}
?>
<p class="vp-rf-note vp-rf-cut"><?= h(sprintf(
    __('%1$s of %2$s listed.'),
    number_format((int)$listed),
    number_format((int)$total)
)) ?></p>
