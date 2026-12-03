<?php
/**
 * What webroot/js/enrichment-extension-import.js reads in a results screen
 * whose import goes to an extension: the view-model and its labels.
 *
 * Params:
 *   extensionImport  array  Event::extensionImportChoice()
 *   distributions    array  level => label, as the results' pickers offer them
 */
$levels = [];
foreach ([0, 1, 2, 3, 4, 5] as $level) {
    $levels[$level] = $distributions[$level] ?? $this->DistributionLevel->get($level)['label'];
}
$strings = [
    'into' => __('Into'),
    'extId' => __('#{id}'),
    'sep' => ' · ',
    'skippedWhy' => __('{count} ({why})'),
    'whyItem' => __('{value}: {why}'),
    'whyJoin' => '; ',
    'tags' => __('Tags'),
    'importInto' => __('Import into extension #{id}'),
    'importNew' => __('Import into a new extension'),
    'importing' => __('Importing into extension #{id}…'),
    'importingNew' => __('Creating the new extension…'),
    'chooseTarget' => __('Choose where the results go'),

    'menuHead' => __('Your organisation\'s extensions of {org}\'s event'),
    'newItem' => __('A new extension'),
    'newItemMeta' => __('made with this import, unpublished'),
    'moreOne' => __('1 more extension of this event is not listed and can\'t be picked here.'),
    'moreMany' => __('{n} more extensions of this event are not listed and can\'t be picked here.'),
    'truncated' => __('+{n} not shown'),

    'updated' => __('updated {age}'),
    'attrOne' => __('1 attribute'),
    'attrMany' => __('{n} attributes'),
    'unpublished' => __('unpublished'),
    'published' => __('published'),
    'merged' => __('in this view'),
    'publishedNotice' => __('Importing unpublishes #{id}; republish it when you\'re ready.'),

    'newName' => __('A new extension'),
    'newMeta' => __('of {org}\'s event, made unpublished'),
    'fInfo' => __('Title'),
    'fDate' => __('Date'),
    'fThreat' => __('Threat level'),
    'fAnalysis' => __('Analysis'),
    'fDist' => __('Distribution'),
    'datePlaceholder' => __('YYYY-MM-DD'),
    'threat' => [1 => __('High'), 2 => __('Medium'), 3 => __('Low'), 4 => __('Undefined')],
    'analysis' => [0 => __('Initial'), 1 => __('Ongoing'), 2 => __('Completed')],
    'levels' => $levels,
    'aSharingGroup' => __('a sharing group'),
    'fallback' => __('Starts at Your organisation only: {org} shared their event with a sharing group your organisation cannot use.'),

    'tagsAdding' => __('Adding'),
    'tagsSet' => __('Already set'),
    'tagsNone' => __('No tags'),
    'addTags' => __('Add tags'),
    'untick' => __('Don\'t add {tag}'),
    'tagHeadExisting' => __('Tags for extension #{id}'),
    'tagHeadNew' => __('Tags for the new extension'),
    'tagSet' => __('Already on the extension'),
    'tagFoot' => __('Tags already on the extension stay; the import only adds.'),

    'capLineOne' => __('1 of {total} results is capped at {label}; the reason is under it.'),
    'capLineMany' => __('{n} of {total} results are capped at {label}; the reason is under each.'),
    'capLineNone' => __('Results can\'t be shared wider than {label}.'),
    'cappedAt' => __('Capped at {label}.'),
    'capPill' => '{label}',
    'pickerHead' => __('Distribution of this result'),
    'inheritAs' => __('as #{id}: {label}'),
    'inheritAsNew' => __('as the new extension: {label}'),

    'doneCreated' => __('Created extension #{id}'),
    'doneInto' => __('Imported into extension #{id}'),
    'doneSame' => __('Nothing new for extension #{id}'),
    'doneNothingInto' => __('Nothing was imported into extension #{id}'),
    'doneNone' => __('Nothing was imported, so no extension was created.'),
    'cSaved' => __('{n} added'),
    'cExisting' => __('{n} already there'),
    'cSkipped' => __('{n} skipped'),
    'cFailed' => __('{n} failed'),
    'cCapped' => __('{n} capped at {label}'),
    'cAttrFailed' => __('{n} object attributes did not save'),
    'whyBaseOne' => __('{value} is {org}\'s own and is not copied'),
    'whyBaseMany' => __('{n} are {org}\'s own and are not copied'),
    'whyTemplate' => __('its object template refuses a partial object'),
    'tagAddedOne' => __('Tag added'),
    'tagAddedMany' => __('Tags added'),
    'tagPresent' => __('already set'),
    'tagRefused' => __('not added'),
    'rowSaved' => __('Added'),
    'rowExisting' => __('Already there'),
    'rowSkippedBase' => __('{org}\'s own'),
    'rowSkipped' => __('Skipped'),
    'rowFailed' => __('Failed'),
    'rowCapped' => __('capped at {label}'),
    'rowAttrFailed' => __('{n} of its attributes did not save'),
    'openExtended' => __('Open extended view'),
    'close' => __('Close'),

    'failed' => __('The import did not go through: MISP answered with an error ({status}). Check extension #{id} before you import again.'),
    'failedNew' => __('The import did not go through: MISP answered with an error ({status}). Check your organisation\'s extensions of this event before you import again.'),
    'network' => __('MISP could not be reached, so nothing is confirmed. Try again.'),

    'ago' => __('{n} {unit} ago'),
    'justNow' => __('just now'),
    'units' => [
        'year' => [__('year'), __('years')], 'month' => [__('month'), __('months')], 'week' => [__('week'), __('weeks')],
        'day' => [__('day'), __('days')], 'hour' => [__('hour'), __('hours')], 'minute' => [__('minute'), __('minutes')],
    ],
];
$json = function ($value) {
    return json_encode($value, JSON_HEX_TAG | JSON_HEX_AMP | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
};
?>
<script type="application/json" data-extension-import><?= $json($extensionImport) ?></script>
<script type="application/json" data-extension-import-strings><?= $json($strings) ?></script>
