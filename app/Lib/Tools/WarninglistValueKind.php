<?php
/**
 * What kind of value a warninglist entry is (an IPv4 range, a domain, a
 * hash...), and what its shape tells: a range's size, a domain's top-level
 * domain. Read by a warninglist's Contents card and its Entries tab.
 */
class WarninglistValueKind
{
    const HASHES = [32 => 'md5', 40 => 'sha1', 64 => 'sha256', 128 => 'sha512'];

    /**
     * @param string $value
     * @param string $listType the warninglist's type: a regex list holds patterns
     * @return string a key of labels()
     */
    public static function of($value, $listType = '')
    {
        if ($listType === 'regex') {
            return 'pattern';
        }
        $value = trim((string)$value);
        $address = explode('/', $value, 2)[0];
        if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return 'ipv4';
        }
        if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return 'ipv6';
        }
        if (strpos($value, '://') !== false) {
            return 'url';
        }
        if (strpos($value, '@') !== false) {
            return 'email';
        }
        if (ctype_xdigit($value) && isset(self::HASHES[strlen($value)])) {
            return self::HASHES[strlen($value)];
        }
        if (preg_match('/^\.?(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*\.?$/i', $value)) {
            return 'domain';
        }
        return 'other';
    }

    public static function labels()
    {
        return [
            'ipv4' => __('IPv4'),
            'ipv6' => __('IPv6'),
            'domain' => __('Domains'),
            'url' => __('URLs'),
            'email' => __('Email addresses'),
            'md5' => __('MD5'),
            'sha1' => __('SHA1'),
            'sha256' => __('SHA256'),
            'sha512' => __('SHA512'),
            'pattern' => __('Patterns'),
            'other' => __('Other'),
        ];
    }

    /**
     * One of them, in the singular.
     *
     * @param string $kind
     * @return string
     */
    public static function label($kind)
    {
        $labels = [
            'ipv4' => __('IPv4'),
            'ipv6' => __('IPv6'),
            'domain' => __('Domain'),
            'url' => __('URL'),
            'email' => __('Email address'),
            'md5' => __('MD5'),
            'sha1' => __('SHA1'),
            'sha256' => __('SHA256'),
            'sha512' => __('SHA512'),
            'pattern' => __('Pattern'),
            'other' => __('Other'),
        ];
        return $labels[$kind] ?? $labels['other'];
    }

    public static function icon($kind)
    {
        $icons = [
            'ipv4' => 'fas fa-network-wired',
            'ipv6' => 'fas fa-network-wired',
            'domain' => 'fas fa-globe',
            'url' => 'fas fa-link',
            'email' => 'fas fa-at',
            'md5' => 'fas fa-hashtag',
            'sha1' => 'fas fa-hashtag',
            'sha256' => 'fas fa-hashtag',
            'sha512' => 'fas fa-hashtag',
            'pattern' => 'fas fa-code',
        ];
        return $icons[$kind] ?? 'fas fa-font';
    }

    /**
     * An address or range's prefix length: a bare address is a single one.
     *
     * @param string $value
     * @param string $kind ipv4 or ipv6
     * @return int|null
     */
    public static function prefix($value, $kind)
    {
        if ($kind !== 'ipv4' && $kind !== 'ipv6') {
            return null;
        }
        $parts = explode('/', trim((string)$value), 2);
        $max = $kind === 'ipv4' ? 32 : 128;
        if (!isset($parts[1])) {
            return $max;
        }
        return ctype_digit($parts[1]) && (int)$parts[1] <= $max ? (int)$parts[1] : null;
    }

    /**
     * How many IPv4 addresses a range holds; IPv6 ranges are too large to read
     * as a count.
     *
     * @param int $prefix
     * @return int
     */
    public static function ipv4Size($prefix)
    {
        return 2 ** (32 - $prefix);
    }

    /**
     * @param string $value a domain
     * @return string its top-level domain, lower case, without the dot
     */
    public static function tld($value)
    {
        $value = rtrim(trim((string)$value), '.');
        $dot = strrpos($value, '.');
        return strtolower($dot === false ? $value : substr($value, $dot + 1));
    }
}
