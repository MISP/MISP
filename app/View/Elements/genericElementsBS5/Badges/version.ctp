<?php
/*
 * Expected:
 * $version (int|string)
 * $title   (string, optional)
 *
 * Index cards shrink it through .misp-version (index-cards.css).
 */

$version = isset($version) ? (string)$version : '';
$title = isset($title) ? (string)$title : '';

printf(
    '<span class="badge misp-version bg-primary-subtle text-primary-emphasis fw-semibold px-3 py-2"%s>v%s</span>',
    $title === '' ? '' : ' title="' . h($title) . '"',
    h($version)
);
