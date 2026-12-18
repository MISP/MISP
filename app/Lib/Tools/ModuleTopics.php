<?php

/**
 * The subjects misp-modules says a module covers, its `topics`: *DNS and
 * passive DNS*, *Sandbox analysis*. Absent on custom modules and on builds
 * that predate the field, which reads as none.
 *
 * They narrow a list for a reader. They do not say what a module returns
 * (its `objects` do) nor whether it is a lookup (`ModuleRole`).
 */
class ModuleTopics
{
    /** A list this short is read, not filtered. */
    const SHORT_LIST = 8;

    /**
     * @param array $module From misp-modules' listing
     * @return array Unique topic names, as declared
     */
    public static function of(array $module)
    {
        $topics = $module['mispattributes']['topics'] ?? null;
        if (!is_array($topics)) {
            return array();
        }
        $out = array();
        foreach ($topics as $topic) {
            if (is_string($topic) && trim($topic) !== '') {
                $out[trim($topic)] = true;
            }
        }
        return array_map('strval', array_keys($out));
    }

    /**
     * The topics worth offering over a list: those some of its modules
     * carry and others do not.
     *
     * @param array $topicsOf One list of topics per module
     * @return array Sorted topic names, none for a short list
     */
    public static function narrowing(array $topicsOf)
    {
        $total = count($topicsOf);
        if ($total <= self::SHORT_LIST) {
            return array();
        }
        $counts = array();
        foreach ($topicsOf as $topics) {
            foreach ($topics as $topic) {
                $counts[$topic] = ($counts[$topic] ?? 0) + 1;
            }
        }
        $out = array();
        foreach ($counts as $topic => $count) {
            if ($count < $total) {
                $out[] = (string)$topic;
            }
        }
        sort($out, SORT_NATURAL | SORT_FLAG_CASE);
        return $out;
    }
}
