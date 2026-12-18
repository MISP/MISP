<?php
/**
 * The comparison's one-line heading, as plain text: which two profiles,
 * on which value. A change compared with its own saved profile is named
 * as the change rather than as a profile against itself.
 *
 * @var array $base
 * @var array|null $against
 * @var string $against_kind
 * @var bool $edited
 * @var string|null $focus
 */
if ($against !== null && $against_kind === 'saved') {
    $line = !empty($edited)
        ? sprintf(__('Your changes to %s against the saved profile'), $base['name'])
        : sprintf(__('%s as saved'), $base['name']);
} else {
    $line = sprintf(__('%1$s against %2$s'), $base['name'],
        $against === null ? __('nothing') : $against['name']);
}
echo $focus === null ? $line : sprintf(__('%1$s, on %2$s'), $line, $focus);
