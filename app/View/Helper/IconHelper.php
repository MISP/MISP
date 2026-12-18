<?php
App::uses('AppHelper', 'View/Helper');

class IconHelper extends AppHelper
{
    /** @var array<string, string>|null object template name => framed glyph's codepoint (hex) */
    private static $objectGlyphs = null;

    /**
     * The codepoint of an object template's own glyph in the misp-iconify
     * font, framed variant, as webroot/css/misp-iconify-font.css lists it;
     * null when the font has none for that template.
     *
     * That stylesheet is read, not loaded: its `.misp-icon` base rule would
     * fight the mask-based misp-iconify.css every page loads. Draw the glyph
     * through the "MISP Icons" @font-face mainOvermind.css declares.
     *
     * @param string $name the object's template name, e.g. domain-ip
     * @return string|null e.g. "e053"
     */
    public function objectGlyph($name)
    {
        return $this->objectGlyphs()[strtolower((string)$name)] ?? null;
    }

    /**
     * Every object template's glyph, as objectGlyph() gives one, for a
     * client that draws them (the workspace's object popover).
     *
     * @return array<string, string> template name => codepoint (hex)
     */
    public function objectGlyphs()
    {
        if (self::$objectGlyphs === null) {
            self::$objectGlyphs = [];
            $css = @file_get_contents(WWW_ROOT . 'css' . DS . 'misp-iconify-font.css');
            if ($css !== false && preg_match_all(
                '/^\.misp-icon-([a-z0-9-]+)\.misp-objects-framed::before\s*\{\s*content:\s*"\\\\([0-9a-f]+)"/m',
                $css,
                $matches,
                PREG_SET_ORDER
            )) {
                foreach ($matches as $m) {
                    self::$objectGlyphs[$m[1]] = $m[2];
                }
            }
        }
        return self::$objectGlyphs;
    }

    /**
     * @param string $countryCode ISO 3166-1 alpha-2 two-letter country code
     * @param string $countryName Full country name for title
     * @return string
     */
    public function countryFlag($countryCode, $countryName = null)
    {
        if (strlen($countryCode) !== 2) {
            return '';
        }

        $output = [];
        foreach (str_split(strtolower($countryCode)) as $letter) {
            $letterCode = ord($letter);
            if ($letterCode < 97 || $letterCode > 122) {
                return ''; // invalid letter
            }
            $output[] = "1f1" . dechex(0xe6 + ($letterCode - 97));
        }

        $baseurl = $this->_View->viewVars['baseurl'];
        $title = __('Flag of %s',  strtoupper($countryName ? h($countryName) : $countryCode));
        return '<img src="' . $baseurl . '/img/flags/' . implode('-', $output) . '.svg" title="' . $title .'" alt="' . $title . '" aria-label="' . $title . '"  style="height: 18px" />';
    }
}
