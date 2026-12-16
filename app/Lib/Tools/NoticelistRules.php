<?php
/**
 * A noticelist's rules as MISP applies them: on the attribute form, a rule
 * shows its notice when the category or the type picked is one of its values
 * (Noticelist::getTriggerData(), checkNoticeList() in the page). A value
 * only matches as written, so one this instance does not know never shows.
 * Read by a noticelist's page: its Coverage card and its Notices tab.
 */
class NoticelistRules
{
    /** The scope and fields the attribute form checks. */
    const SCOPE = 'attribute';
    const FIELDS = ['category', 'type'];

    /**
     * @param array $entries NoticelistEntry rows, their data decoded
     * @param array $categories this instance's attribute categories
     * @param array $types this instance's attribute types
     * @return array ['rules' => list of rule, 'categories' => category => rule
     *               positions, every category, 'types' => type => rule positions,
     *               the types named, 'unknown' => list of [field, value, position,
     *               the instance's value it was likely meant as, or null]]
     *
     *   rule: ['position', 'scope', 'fields' => field => checked, 'values' =>
     *          value => known, 'messages' => lang => text, 'tags', 'checked' =>
     *          the checked fields, 'shown' => whether the form can show it]
     */
    public static function read(array $entries, array $categories, array $types)
    {
        $known = [
            'category' => array_flip(array_map('strval', $categories)),
            'type' => array_flip(array_map('strval', $types)),
        ];
        $byCategory = array_fill_keys(array_map('strval', $categories), []);
        $byType = [];
        $rules = $unknown = [];
        foreach (array_values($entries) as $i => $entry) {
            $data = (array)($entry['data'] ?? $entry);
            $position = $i + 1;
            $scope = self::strings($data['scope'] ?? []);
            $inScope = in_array(self::SCOPE, $scope, true);
            $fields = [];
            foreach (self::strings($data['field'] ?? []) as $field) {
                $fields[$field] = $inScope && in_array($field, self::FIELDS, true);
            }
            $checked = array_keys(array_filter($fields));
            $values = [];
            foreach (self::strings($data['value'] ?? []) as $value) {
                $matches = false;
                foreach ($checked as $field) {
                    if (!isset($known[$field][$value])) {
                        continue;
                    }
                    $matches = true;
                    if ($field === 'category') {
                        $byCategory[$value][] = $position;
                    } else {
                        $byType[$value][] = $position;
                    }
                }
                $values[$value] = $matches;
                if (!$matches && !empty($checked)) {
                    $unknown[] = [implode('/', $checked), $value, $position, self::near($value, $checked, $known)];
                }
            }
            $rules[] = [
                'position' => $position,
                'scope' => $scope,
                'fields' => $fields,
                'checked' => $checked,
                'values' => $values,
                'messages' => self::messages($data['message'] ?? []),
                'tags' => self::strings($data['tags'] ?? []),
                'shown' => in_array(true, $values, true),
            ];
        }
        foreach ($byType as &$positions) {
            $positions = array_values(array_unique($positions));
        }
        unset($positions);
        foreach ($byCategory as &$positions) {
            $positions = array_values(array_unique($positions));
        }
        unset($positions);
        return [
            'rules' => $rules,
            'categories' => $byCategory,
            'types' => $byType,
            'unknown' => $unknown,
        ];
    }

    /**
     * The notice in the language the form shows (English), else the first.
     *
     * @param array $rule a rule of read()
     * @return string
     */
    public static function message(array $rule)
    {
        $messages = $rule['messages'];
        return (string)($messages['en'] ?? reset($messages) ?: '');
    }

    /**
     * @param mixed $message a string, or language => text
     * @return array language => text, '' for a message of no language
     */
    private static function messages($message)
    {
        if (!is_array($message)) {
            $message = trim((string)$message);
            return $message === '' ? [] : ['' => $message];
        }
        $out = [];
        foreach ($message as $lang => $text) {
            if (!is_array($text) && trim((string)$text) !== '') {
                $out[is_string($lang) ? strtolower($lang) : ''] = trim((string)$text);
            }
        }
        return $out;
    }

    /**
     * The value of a checked field that reads the same but for case, spaces,
     * dashes or underscores.
     *
     * @return string|null
     */
    private static function near($value, array $fields, array $known)
    {
        $norm = function ($text) {
            return mb_strtolower(trim(preg_replace('/[\s_-]+/', ' ', (string)$text)));
        };
        $wanted = $norm($value);
        foreach ($fields as $field) {
            foreach (array_keys($known[$field]) as $candidate) {
                if ($norm($candidate) === $wanted) {
                    return (string)$candidate;
                }
            }
        }
        return null;
    }

    /**
     * Kept as written: the form matches them exactly.
     */
    private static function strings($items)
    {
        $out = [];
        foreach ((array)$items as $item) {
            if (!is_array($item) && trim((string)$item) !== '') {
                $out[] = (string)$item;
            }
        }
        return array_values(array_unique($out));
    }
}
