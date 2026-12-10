<?php
/*
 * A Sync rules tab of the Edit / Add Server modal as a filter bar
 * (pull-rules-builder.js): on Pull, the remote's events index; on Push, this
 * instance's events. The builder keeps the fields serverSubmitForm() packs
 * into pull_rules / push_rules current. The page loads its JS and CSS.
 *
 * Params: $mode ('pull' or 'push'), $serverId (null before the server is
 * saved), $rules (the decoded rules), $saveLabel (the footer's submit label).
 */
App::uses('PullRules', 'Tools');

$mode = ($mode ?? 'pull') === 'push' ? 'push' : 'pull';
$rules = is_array($rules ?? null) ? $rules : [];
$listOf = function ($type, $op) use ($rules) {
    $values = $rules[$type][$op] ?? [];
    return json_encode(array_values(is_array($values) ? $values : []));
};

$urlParams = $rules['url_params'] ?? '';
$urlParamsText = '';
$jsonFlags = JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;
if (is_array($urlParams)) {
    $urlParamsText = empty($urlParams) ? '' : json_encode($urlParams, $jsonFlags);
} elseif (is_string($urlParams) && trim($urlParams) !== '') {
    // Objects stay objects: {"0": …} must not come back as a list.
    $decoded = json_decode($urlParams);
    $urlParamsText = $decoded === null ? $urlParams : json_encode($decoded, $jsonFlags);
}

$units = [];
foreach (['d' => [__('day'), __('days')], 'h' => [__('hour'), __('hours')],
    'm' => [__('minute'), __('minutes')], 's' => [__('second'), __('seconds')]] as $unit => [$one, $many]) {
    $units['unit_' . $unit] = $one;
    $units['units_' . $unit] = $many;
}

$strings = $units + [
    'saveLabel' => $saveLabel,
    'theRemote' => __('the remote'),
    'lede' => __('Filter the remote\'s events as on its events index: %s.'),
    'ledeStrong' => __('what you filter is what this server pulls'),
    'reaching' => __('Reaching %s…'),
    'unreachable' => __('unreachable'),
    'mispVersion' => __('MISP %s'),
    'notSavedYet' => __('not saved yet'),
    'unsavedTitle' => __('Save the server first.'),
    'unsavedBody' => __('Until then, type values as the remote spells them: organisations by UUID or name, tags by name.'),
    'downTitle' => __('The remote cannot be reached.'),
    'downBody' => __('No suggestions and no preview. Saved values show as saved, organisations by UUID; values you type are kept as typed.'),
    'tryAgain' => __('Try again'),
    'oldRemote' => __('This remote runs %s: it does not read %s. A condition on them does not narrow the pull; it is flagged below.'),
    'orJoin' => __(' or '),

    'barAria' => __('Pull filters'),
    'time' => __('Time'),
    'moreFilters' => __('More filters'),
    'json' => __('JSON'),
    'jsonTitle' => __('The JSON saved, and what the remote receives'),
    'readingRemote' => __('Reading the remote…'),
    'galaxyOff' => __('MISP %s cannot filter on galaxy clusters'),
    'fixJsonFirst' => __('Fix the JSON first: this picker writes to it'),
    'since30' => __('3.0+'),

    'chipAria' => __('%s: %s'),
    'chipAriaNot' => __('%s not %s'),
    'editThis' => __('Edit %s'),
    'showInJson' => __('Show it in the JSON'),
    'remove' => __('Remove'),
    'removeThis' => __('Remove %s'),
    'staleJson' => __('The JSON has an error. Until it is fixed, the conditions from it show as they last read, and the pickers that write to it wait.'),
    'showJson' => __('Show the JSON'),
    'clearAll' => __('Clear all'),
    'undoClear' => __('Undo Clear all'),
    'emptyHint' => __('Narrow it with the pickers above.'),
    'ruleTag' => __('Tag'),
    'ruleOrg' => __('Creator organisation'),
    'ruleName' => __('%s rule'),
    'fixMove' => __('Move into the %s rule'),
    'fixRename' => __('Rename to %s'),
    'fixUuid' => __('Save by UUID'),
    'fixEdit' => __('Edit'),

    'timeUntil' => __('until %s'),
    'timeSince' => __('since %s'),
    'timeLast' => __('last %s %s'),
    'dateFrom' => __('from %s'),
    'dateUntil' => __('until %s'),
    'any' => __('Any'),
    'anyTitle' => __('No limit'),
    'custom' => __('Custom'),
    'customTitle' => __('Pick dates'),
    'from' => __('From'),
    'until' => __('Until'),
    'to' => __('To'),
    'notReadBy' => __('Not read by MISP %s'),
    'timeFoot' => __('Rows set apply together, when you close the picker.'),
    'today' => __('Today: %s'),
    'todayTitle' => __('Deltas such as 30d count back from the moment of each pull.'),

    'search_org' => __('Search %s\'s organisations'),
    'search_tag' => __('Search %s\'s tags'),
    'search_galaxy' => __('Search %s\'s galaxy clusters'),
    'search_sharinggroup' => __('Search %s\'s sharing groups'),
    'typeOffline' => __('Type a value: the remote cannot be reached'),
    'typeUnsaved' => __('Type a value as the remote spells it'),
    'typeOrgHidden' => __('Type an organisation\'s UUID or exact name'),
    'orgsHidden' => __('This remote doesn\'t list its organisations to the sync user: names can\'t be shown or checked.'),
    'orgsHiddenPicker' => __('This remote does not list its organisations to the sync user: names cannot be shown or checked. Type an organisation\'s UUID or exact name.'),
    'kInclude' => __('include'),
    'kExclude' => __('exclude'),
    'kAdd' => __('adds'),
    'kAddExcluded' => __('adds it excluded'),
    'kSet' => __('sets it'),
    'inRule' => __('In this rule'),
    'anyOfThese' => __('any of these'),
    'allOfThese' => __('all of these'),
    'allOfLabel' => __('%s (all of)'),
    'onHost' => __('On %s'),
    'statusIdle' => __('Type %s characters to search the remote.'),
    'statusOffline' => __('The remote cannot be reached: no suggestions. Type a value and press Enter to add it as typed.'),
    'statusOfflineShort' => __('The remote cannot be reached: no suggestions.'),
    'statusUnsaved' => __('No suggestions until the server is saved. Type a value and press Enter to add it as typed.'),
    'statusUnsavedShort' => __('No suggestions until the server is saved.'),
    'typeGalaxyHint' => __('A cluster is typed as its tag: misp-galaxy:type="value".'),
    'typeSgHint' => __('A sharing group is typed as its id on the remote.'),
    'statusSearching' => __('Searching %s…'),
    'statusNothing' => __('Nothing on the remote matches “%s”.'),
    'statusAllIn' => __('Every match is already in this rule.'),
    'moreN' => __('+%s more · type to narrow'),
    'moreMatch' => __('More match · type to narrow'),
    'addTyped' => __('Add “%s” as typed'),
    'excludeTitle' => __('Exclude: events carrying it are not pulled'),
    'includeInstead' => __('Include instead'),
    'excludeThis' => __('Exclude %s'),
    'includeThis' => __('Include %s'),

    'conditions' => __('Conditions'),
    'moreFoot' => __('Creator organisation, Tag, Galaxy cluster and Time sit on the bar.'),
    'appliesOnClose' => __('Applies when you close the picker.'),
    'slow' => __('slow'),
    'slowTitle' => __('Slow on large instances'),
    'pickTitle' => __('Pick a condition to set it.'),
    'pickBody' => __('Each one narrows the pull: an event comes over only when it matches every condition. Inside one condition, any of its values will do.'),
    'usedHere' => __('%s already set here, ticked on the left.'),
    'boolFoot' => __('One or the other. Pick it again to drop the condition.'),
    'anyOf' => __('Any of these.'),
    'oneValue' => __('One value.'),
    'add' => __('Add'),

    'pvAria' => __('What these rules pull'),
    'crumbEvents' => __('Events'),
    'asking' => __('Asking the remote…'),
    'scanning' => __('The remote is scanning its attributes…'),
    'countOf' => __('of %s published events'),
    'countOfOne' => __('of %s published event'),
    'matchingEvents' => __('published events match'),
    'everyOne' => __('every one of them'),
    'colEvent' => __('Event'),
    'colOrg' => __('Creator org'),
    'colDate' => __('Date'),
    'pvNone' => __('No published event on the remote matches these rules: this pull brings nothing.'),
    'pvNoSample' => __('The remote counted them but listed none.'),
    'pvFoot' => __('The %s most recently changed.'),
    'pvFootMore' => __('The %s most recently changed. A pull reads every matching event, page by page.'),
    'pvAskText' => __('See how many of the remote\'s published events these rules pull, and the newest of them.'),
    'pvAskButton' => __('Preview what this pull brings'),
    'pvStale' => __('The rules changed since this preview.'),
    'pvRefresh' => __('Refresh'),
    'pvHeavyNote' => __('An attribute value condition makes the remote scan every attribute: the preview can take a while.'),
    'pvBad' => __('No preview while the JSON has an error.'),
    'pvUnsaved' => __('No preview until the server is saved: it comes from the remote.'),
    'pvDown' => __('No preview: the remote cannot be reached.'),
    'pvFailed' => __('No preview: the remote refused the request.'),
    'noCountBack' => __('No count came back.'),
    'httpError' => __('HTTP %s'),
    'networkError' => __('The request did not reach this server.'),

    'savedUrlParams' => __('Saved %s'),
    'savedUrlParamsHelp' => __('Every condition except the Tag and Creator organisation rules. Edit it here: the bar follows.'),
    'jsonAria' => __('Saved url_params (JSON)'),
    'receives' => __('What the remote receives'),
    'receivesHelp' => __('The body of each pull\'s request to %s/events/index, read-only.'),
    'nothingYet' => __('Nothing yet: the saved url_params has an error.'),
    'setByPull' => __('set by every pull'),
    'typeIgnored' => __('type filtering, ignored by the remote'),
    'lineCol' => __('Line %s, column %s.'),
    'validKey' => __('Valid JSON · %s key'),
    'validKeys' => __('Valid JSON · %s keys'),
    'jsonEmpty' => __('Empty: nothing beyond the Tag and Creator organisation rules'),
    'mergedNote' => __('The Tag and Creator organisation rules are merged in; %s and %s are set by every pull.'),
    'fromPreview' => __('Confirmed by the preview.'),
    'notSaved' => __('Not saved.'),
    'refused' => __('Fix the error in the saved url_params, then press %s again.'),
    'refusedLine' => __('Fix the error in the saved url_params (line %s), then press %s again.'),

    'importTitle' => __('Rules from the events index.'),
    'importBody' => __('They replace the saved rules when you press %s: nothing is saved yet.'),
    'importOpenIndex' => __('The filtered index'),
    'importDropped' => __('Left out, as a pull cannot use them:'),
    'importUndo' => __('Put the saved rules back'),
    'importKeep' => __('Hide this note'),

    'lintInvalidJson' => __('The additional parameters are not valid JSON (%s). Saved like this, every pull from this server would fail.'),
    'lintNotObject' => __('The additional parameters must be a JSON object: {"key": "value"}.'),
    'lintList' => __('The additional parameters are a list: it adds nothing a pull reads. Use an object: {"key": "value"}.'),
    'lintNoRules' => __('No rules: every published event the sync user can see on the remote is pulled.'),
    'lintAlias' => __('"%s" is read as "%s".'),
    'lintDuplicate' => __('Also set as "%s": the remote reads only one of them.'),
    'lintMerged' => __('Added to the %s rule as one more value it accepts: it widens that rule instead of narrowing the pull.'),
    'lintMergedHint' => __('Move it into the %s rule.'),
    'lintLiteral' => __('Taken as one name, "%s", which matches nothing.'),
    'lintLiteralHint' => __('List the values separately.'),
    'lintUnknown' => __('The remote does not know "%s" and ignores it: the pull is not filtered by it.'),
    'lintUnknownHint' => __('Did you mean "%s"?'),
    'lintUnsupported' => __('This remote (MISP %s) does not read %s: the pull is not filtered by it.'),
    'lintHeavy' => __('%s makes the remote scan every attribute: each pull is slower, on large instances by minutes.'),
    'lintBadValue' => __('"%s" is not a %s the remote knows.'),
    'lintBadTime' => __('"%s" is not a time the remote understands: nothing matches.'),
    'lintBadDate' => __('Event dates are days: YYYY-MM-DD.'),
    'lintNoOrg' => __('Not an organisation on the remote: it matches nothing.'),
    'lintNoOrgNot' => __('Not an organisation on the remote.'),
    'lintNoTag' => __('Not a tag on the remote: it matches nothing.'),
    'lintNoTagNot' => __('Not a tag on the remote.'),
    'lintByName' => __('Saved by name. The remote knows this organisation: saved by UUID, the rule survives a rename.'),
];

// Push rules are checked here: the same words, said of this instance.
if ($mode === 'push') {
    $strings = array_merge($strings, [
        'lede' => __('Filter this instance\'s published events: %s.'),
        'ledeStrong' => __('what you filter is what is pushed to this server'),
        'thisInstance' => __('This instance'),
        'readingRemote' => __('Loading…'),
        'search_org' => __('Search this instance\'s organisations'),
        'search_tag' => __('Search this instance\'s tags'),
        'onHost' => __('On this instance'),
        'statusIdle' => __('Type %s characters to search this instance.'),
        'statusSearching' => __('Searching this instance…'),
        'statusNothing' => __('Nothing on this instance matches “%s”.'),
        'countOf' => __('of %s published events here would be pushed'),
        'countOfOne' => __('of %s published event here would be pushed'),
        'pvAria' => __('What these rules push'),
        'pvAskText' => __('See how many of this instance\'s published events these rules would push, and the newest of them.'),
        'pvAskButton' => __('Preview what this push sends'),
        'asking' => __('Counting the events here…'),
        'pvNone' => __('No published event here passes these rules: this server is sent nothing.'),
        'pvNoSample' => __('Counted, but none listed.'),
        'pvFootMore' => __('The %s most recently changed. A push sends every matching event.'),
        'pvFailed' => __('No preview: this instance could not count the events.'),
        'pvDown' => __('No preview: this instance did not answer.'),
        'fixUuid' => __('Use the id'),
        'jsonTitle' => __('The push rules as saved'),
        'savedUrlParams' => __('Saved push rules'),
        'savedUrlParamsHelp' => __('Tag and organisation ids, allowed (OR) and blocked (NOT). Edit it here: the bar follows.'),
        'jsonAria' => __('Saved push rules (JSON)'),
        'jsonEmpty' => __('Empty: no rule'),
        'validKey' => __('Valid JSON · %s value'),
        'validKeys' => __('Valid JSON · %s values'),
        'staleJson' => __('The JSON has an error. Until it is fixed, the chips show the rules as they last read, and the pickers wait.'),
        'refused' => __('Fix the error in the push rules, then press %s again.'),
        'refusedLine' => __('Fix the error in the push rules (line %s), then press %s again.'),
        'pushJsonKey' => __('"%s" is not part of the push rules: tags and orgs, each with OR and NOT lists of ids.'),
        'lintInvalidJson' => __('The push rules are not valid JSON (%s).'),
        'lintNotObject' => __('The push rules must be a JSON object: {"tags": {"OR": [], "NOT": []}, "orgs": {"OR": [], "NOT": []}}.'),
        'lintNoRules' => __('No rules: every event this instance would push goes to this server.'),
        'lintNoOrg' => __('Not an organisation on this instance: it matches nothing.'),
        'lintNoOrgNot' => __('Not an organisation on this instance.'),
        'lintNoTag' => __('Not a tag on this instance: it matches nothing.'),
        'lintNoTagNot' => __('Not a tag on this instance.'),
        'lintByNameOrg' => __('Saved by name: a push matches organisations by id or UUID, so this matches nothing.'),
        'lintByNameTag' => __('Saved by name: a push matches tags by id, so this matches nothing.'),
    ]);
}

$config = [
    'mode' => $mode,
    'serverId' => $serverId === null ? null : (int)$serverId,
    'saveLabel' => $saveLabel,
    'catalogue' => $mode === 'push' ? PullRules::pushCatalogue() : PullRules::catalogue(),
    'strings' => $strings,
];
?>
<div class="pib-root" id="<?= $mode ?>-rules-builder" data-mode="<?= $mode ?>" data-config="<?= h(json_encode($config)) ?>"></div>
<?php foreach (['tags', 'orgs'] as $type): ?>
<?php foreach (['allowedlist' => 'OR', 'blockedlist' => 'NOT'] as $list => $op): ?>
<input type="hidden" id="SyncRuleJson_<?= $mode ?>_<?= $type ?>_<?= $list ?>" value="<?= h($listOf($type, $op)) ?>">
<?php endforeach; ?>
<?php endforeach; ?>
<?php if ($mode === 'pull'): ?>
<textarea id="SyncRulePullUrlParams" class="d-none" hidden tabindex="-1" aria-hidden="true"><?= h($urlParamsText) ?></textarea>
<?php endif; ?>
<script>
// Re-opened modal: the library is already here. First open: it mounts itself on load.
if (window.PullRulesBuilder && window.PullRulesBuilder.mountAll) {
    window.PullRulesBuilder.mountAll();
}
</script>
