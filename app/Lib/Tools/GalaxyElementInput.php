<?php

/**
 * Reads a posted list of galaxy elements into the rows a cluster stores.
 */
class GalaxyElementInput
{
    const MAX_KEY_LENGTH = 255;
    const MAX_VALUE_BYTES = 65535;

    /**
     * Keys and values are trimmed, scalar values cast to text, empty values
     * dropped and repeated key/value pairs kept once. A value without a key,
     * or one that is not text, is refused.
     *
     * @param mixed $rows a list of ['key' => string, 'value' => scalar]
     * @return array [elements, errors]: elements as ['key' =>, 'value' =>]
     *               in the posted order, errors as readable strings
     */
    public static function normalise($rows)
    {
        if (!is_array($rows) || ($rows !== [] && array_keys($rows) !== range(0, count($rows) - 1))) {
            return [[], [__('The elements must be a list of {"key": …, "value": …} objects.')]];
        }
        $elements = [];
        $errors = [];
        $seen = [];
        foreach ($rows as $i => $row) {
            $position = $i + 1;
            if (!is_array($row)) {
                $errors[] = __('Element %s is not a {"key": …, "value": …} object.', $position);
                continue;
            }
            $key = $row['key'] ?? '';
            $value = $row['value'] ?? '';
            if (!is_scalar($key) || !(is_scalar($value) || $value === null)) {
                $errors[] = __('Element %s must have a text key and a text value.', $position);
                continue;
            }
            if (is_bool($value)) {
                $value = $value ? 'true' : 'false';
            }
            $key = trim((string)$key);
            $value = trim((string)$value);
            if ($value === '') {
                continue;
            }
            if ($key === '') {
                $errors[] = __('Element %s has a value but no key.', $position);
                continue;
            }
            if (mb_strlen($key) > self::MAX_KEY_LENGTH) {
                $errors[] = __('The key of element %s is longer than %s characters.', $position, self::MAX_KEY_LENGTH);
                continue;
            }
            if (strlen($value) > self::MAX_VALUE_BYTES) {
                $errors[] = __('The value of element %s is too long.', $position);
                continue;
            }
            $pair = $key . "\0" . $value;
            if (isset($seen[$pair])) {
                continue;
            }
            $seen[$pair] = true;
            $elements[] = ['key' => $key, 'value' => $value];
        }
        return [$elements, $errors];
    }
}
