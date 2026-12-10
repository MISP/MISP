<?php
// The only __() and __n() stubs in app/Test: PHP keeps the first definition
// loaded in a run, so tests require these instead of defining their own.
if (!class_exists('TranslationStubs', false)) {
    class TranslationStubs
    {
        /**
         * As Cake's I18n::insertArgs(): no arguments leave the text as it is.
         */
        public static function insertArgs($text, array $args)
        {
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
}

if (!function_exists('__')) {
    function __($singular, $args = null)
    {
        if (!$singular) {
            return null;
        }
        return TranslationStubs::insertArgs(
            $singular,
            array_slice(func_get_args(), 1)
        );
    }
}

if (!function_exists('__n')) {
    function __n($singular, $plural, $count, $args = null)
    {
        if (!$singular) {
            return null;
        }
        return TranslationStubs::insertArgs(
            $count == 1 ? $singular : $plural,
            array_slice(func_get_args(), 3)
        );
    }
}
