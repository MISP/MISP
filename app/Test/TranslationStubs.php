<?php
// The only __n() stub in app/Test: PHP keeps the first definition loaded in a
// run, so tests require this one instead of defining their own.
if (!function_exists('__n')) {
    // As Cake's __n() with no translation loaded (see I18n::insertArgs()).
    function __n($singular, $plural, $count, $args = null)
    {
        if (!$singular) {
            return null;
        }
        $text = $count == 1 ? $singular : $plural;
        $args = array_slice(func_get_args(), 3);
        if (!$args || (count($args) === 1 && $args[0] === null)) {
            return $text;
        }
        if (is_array($args[0])) {
            $args = $args[0];
        }
        $text = preg_replace(
            '/(?<!%)%(?![%\'\-+bcdeEfFgGosuxX\d\.])/',
            '%%',
            $text
        );
        return vsprintf($text, $args);
    }
}
