<?php
App::uses('AppHelper', 'View/Helper');
App::uses('RegexpBehavior', 'Model/Behavior');

/**
 * What an import regexp does to an attribute value, as RegexpBehavior runs
 * it on save, and the pieces the regexp index draws in both its card
 * (Regexp/index_card) and its table. Styled by regexp-index.css (.rxk-*), on
 * the events index's card tokens.
 */
class RegexpProfileHelper extends AppHelper
{
    const CLOSERS = ['(' => ')', '[' => ']', '{' => '}', '<' => '>'];

    /**
     * An entry with no replacement drops the attribute its expression
     * matches; one with a replacement rewrites the value.
     */
    public function blocks(array $regexp)
    {
        return empty($regexp['replacement']);
    }

    /**
     * @param string $pattern
     * @return array opening delimiter, body, closing delimiter; null when it
     *               has no delimiters
     */
    public function parts($pattern)
    {
        $pattern = (string)$pattern;
        if (strlen($pattern) < 2) {
            return null;
        }
        $open = $pattern[0];
        $close = self::CLOSERS[$open] ?? $open;
        $end = strrpos($pattern, $close);
        if ($end === false || $end === 0) {
            return null;
        }
        return [$open, substr($pattern, 1, $end - 1), $close];
    }

    /**
     * Why PHP cannot compile the expression, null when it can.
     */
    public function compileError($pattern)
    {
        $error = null;
        set_error_handler(function ($no, $message) use (&$error) {
            $error = preg_replace('/^preg_match\(\): /', '', $message);
            return true;
        });
        $result = preg_match((string)$pattern, '');
        restore_error_handler();
        if ($result !== false) {
            return null;
        }
        return $error ?: preg_last_error_msg();
    }

    /**
     * The expression without its modifiers, its delimiters muted; the
     * tooltip gives it whole.
     */
    public function pattern(array $regexp)
    {
        $pattern = (string)($regexp['regexp'] ?? '');
        $parts = $this->parts($pattern);
        if ($parts === null) {
            return sprintf('<code class="rxk-pat" title="%s">%s</code>', h($pattern), h($pattern));
        }
        [$open, $body, $close] = $parts;
        return sprintf(
            '<code class="rxk-pat" title="%s"><span class="rxk-delim">%s</span>%s<span class="rxk-delim">%s</span></code>',
            h($pattern),
            h($open),
            h($body),
            h($close)
        );
    }

    public function action(array $regexp)
    {
        if ($this->blocks($regexp)) {
            return sprintf(
                '<span class="rxk-act is-block" title="%s"><i class="fas fa-ban" aria-hidden="true"></i>%s</span>',
                h(__('An attribute whose value it matches is not saved')),
                h(__('Block'))
            );
        }
        return sprintf(
            '<span class="rxk-act is-rewrite" title="%s"><i class="fas fa-right-left" aria-hidden="true"></i>%s</span>',
            h(__('What it matches in a value is replaced before the attribute is saved')),
            h(__('Rewrite'))
        );
    }

    /**
     * What it leaves of a value: the replacement, or nothing for a block.
     */
    public function replacement(array $regexp)
    {
        if ($this->blocks($regexp)) {
            return sprintf('<span class="rxk-drop"><i class="fas fa-ban" aria-hidden="true"></i>%s</span>', h(__('Attribute not saved')));
        }
        $replacement = (string)$regexp['replacement'];
        return sprintf('<code class="rxk-rep" title="%s">%s</code>', h($replacement), h($replacement));
    }

    /**
     * The attribute types it runs on.
     */
    public function scope(array $regexp)
    {
        $type = (string)($regexp['type'] ?? '');
        if ($type === 'ALL') {
            return sprintf(
                '<span class="rxk-scope" title="%s"><i class="misp-icon misp-icon-attribute misp-simple" aria-hidden="true"></i>%s</span>',
                h(__('Every attribute type but %s', implode(', ', RegexpBehavior::EXCLUDED_TYPES))),
                h(__('All types'))
            );
        }
        return sprintf('<span class="dk-chip is-mit rxk-type" title="%s"><span>%s</span></span>', h(__('Only %s attributes', $type)), h($type));
    }

    /**
     * What keeps it from doing anything: an expression PHP cannot compile,
     * or an earlier identical entry.
     *
     * @param array $regexp
     * @param int|null $duplicateOf
     * @return string
     */
    public function issues(array $regexp, $duplicateOf)
    {
        $out = '';
        $error = $this->compileError($regexp['regexp'] ?? '');
        if ($error !== null) {
            $out .= sprintf(
                '<span class="rxk-issue is-invalid" title="%s"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i>%s</span>',
                h(__('PHP cannot compile it (%s): it never matches', $error)),
                h(__('Invalid'))
            );
        }
        if ($duplicateOf) {
            $out .= sprintf(
                '<span class="rxk-issue is-dup" title="%s"><i class="fas fa-clone" aria-hidden="true"></i>%s</span>',
                h(__('Same expression, replacement and type as #%s, which runs first: this one changes nothing', $duplicateOf)),
                h(__('Duplicate of #%s', $duplicateOf))
            );
        }
        return $out;
    }
}
