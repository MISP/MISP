<?php

/**
 * A record's description, split for display: paragraphs of plain text,
 * Markdown links to http(s) URLs, and the <sup>[[title](url)]</sup>
 * citations some galaxies carry. Nothing else is read as markup.
 */
class DescriptionText
{
    const MARKUP = '/<sup>\s*\[\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)\]\s*<\/sup>'
        . '|\[([^\]\n]+)\]\((https?:\/\/[^)\s]+)\)/i';
    const UUID = '/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i';

    /**
     * @param string|null $text
     * @return array paragraphs: lists of segments, each one of
     *   ['type' => 'text', 'text'], ['type' => 'link', 'text', 'url'] or
     *   ['type' => 'cite', 'n'] (1-based index in references);
     *   references: ['title', 'url'] in order of first citation;
     *   plain: the text without markup; words: its word count
     */
    public static function parse($text)
    {
        $text = trim(str_replace("\r", '', (string)$text));
        $paragraphs = [];
        $references = [];
        $seen = [];
        $chunks = $text === '' ? [] : preg_split('/\n[ \t]*\n/', $text);
        foreach ($chunks as $chunk) {
            $chunk = trim($chunk);
            if ($chunk === '') {
                continue;
            }
            $segments = [];
            $offset = 0;
            preg_match_all(self::MARKUP, $chunk, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
            foreach ($matches as $match) {
                $start = $match[0][1];
                if ($start > $offset) {
                    $segments[] = ['type' => 'text', 'text' => substr($chunk, $offset, $start - $offset)];
                }
                if ($match[1][1] !== -1) {
                    $url = $match[2][0];
                    if (!isset($seen[$url])) {
                        $references[] = ['title' => trim($match[1][0]), 'url' => $url];
                        $seen[$url] = count($references);
                    }
                    $segments[] = ['type' => 'cite', 'n' => $seen[$url]];
                } else {
                    $segments[] = ['type' => 'link', 'text' => $match[3][0], 'url' => $match[4][0]];
                }
                $offset = $start + strlen($match[0][0]);
            }
            if ($offset < strlen($chunk)) {
                $segments[] = ['type' => 'text', 'text' => substr($chunk, $offset)];
            }
            $paragraphs[] = $segments;
        }

        $plain = [];
        foreach ($paragraphs as $segments) {
            $line = '';
            foreach ($segments as $segment) {
                if ($segment['type'] !== 'cite') {
                    $line .= $segment['text'];
                }
            }
            $plain[] = $line;
        }
        $plain = implode("\n\n", $plain);

        return [
            'paragraphs' => $paragraphs,
            'references' => $references,
            'plain' => $plain,
            'words' => count(preg_split('/\s+/u', $plain, -1, PREG_SPLIT_NO_EMPTY)),
        ];
    }

    /**
     * @param string $url
     * @return string|null the first uuid in the URL, lower case
     */
    public static function uuidOf($url)
    {
        return preg_match(self::UUID, (string)$url, $match) ? strtolower($match[0]) : null;
    }

    /**
     * Groups consecutive citation numbers, three or more in a row as a range.
     *
     * @param int[] $numbers
     * @return array lists of [first] or [first, last]
     */
    public static function citeRuns(array $numbers)
    {
        $runs = [];
        $count = count($numbers);
        for ($i = 0; $i < $count;) {
            $j = $i;
            while ($j + 1 < $count && $numbers[$j + 1] === $numbers[$j] + 1) {
                $j++;
            }
            if ($j - $i >= 2) {
                $runs[] = [$numbers[$i], $numbers[$j]];
            } else {
                for ($k = $i; $k <= $j; $k++) {
                    $runs[] = [$numbers[$k]];
                }
            }
            $i = $j + 1;
        }
        return $runs;
    }
}
