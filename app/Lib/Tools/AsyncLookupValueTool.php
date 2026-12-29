<?php
require_once __DIR__ . '/AttributeValidationTool.php';
require_once __DIR__ . '/ComplexTypeTool.php';

/**
 * Input validation and lookup forms for the asynchronous IOC lookup.
 *
 * A value is looked up in the spellings MISP itself would have stored it in:
 * the trimmed input, plus, per family of types sharing one save-time rule,
 * ComplexTypeTool::refangValue() and modifyBeforeValidation() of the family's
 * first type. Structural rules (digits only, separators stripped, ...) apply
 * only to inputs already shaped like that type, so "evil.com" never becomes a
 * BIC. A form produced by a family matches only that family's types.
 */
class AsyncLookupValueTool
{
    const MAX_VALUE_BYTES = 4096;
    /** More octet values than this are read as the enclosing octet. */
    const MAX_OCTET_SPREAD = 32;

    /** Binary payloads and free-text, rule or key bodies. */
    const EXCLUDED_TYPES = [
        'attachment', 'malware-sample',
        'comment', 'text', 'other', 'hex', 'email-body', 'email-header',
        'snort', 'suricata', 'bro', 'zeek', 'yara', 'sigma',
        'stix2-pattern', 'kusto-query', 'pattern-in-file',
        'pattern-in-traffic', 'pattern-in-memory', 'pgp-public-key',
        'pgp-private-key', 'dkim-signature', 'cortex',
    ];

    /** Port halves would match most of these attributes. */
    const UNMATCHED_VALUE2 = ['ip-src|port', 'ip-dst|port', 'hostname|port'];

    const DOMAIN_TYPES = ['domain', 'domain|ip'];

    const IP_COLUMNS = [
        'ip-src' => 'value1', 'ip-dst' => 'value1', 'ip-src|port' => 'value1',
        'ip-dst|port' => 'value1', 'domain|ip' => 'value2',
    ];

    const FAMILIES = [
        'ip-src' => ['ip-src', 'ip-dst'],
        'md5' => [
            'md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512',
            'sha512/224', 'sha512/256', 'sha3-224', 'sha3-256', 'sha3-384',
            'sha3-512', 'ja3-fingerprint-md5', 'jarm-fingerprint', 'hassh-md5',
            'hasshserver-md5', 'pehash', 'authentihash', 'vhash', 'imphash',
            'telfhash', 'tlsh', 'anonymised', 'cdhash', 'target-email',
            'whois-registrant-email', 'dom-hash', 'onion-address', 'uuid',
        ],
        'hostname' => ['hostname'],
        'email' => ['email', 'email-src', 'email-dst'],
        'domain' => ['domain'],
        'url' => ['url', 'link'],
        'http-method' => ['http-method'],
        'vulnerability' => ['vulnerability'],
        'weakness' => ['weakness'],
        'cc-number' => ['cc-number', 'bin'],
        'iban' => ['iban', 'bic'],
        'phone-number' => ['phone-number', 'prtn', 'whois-registrant-phone'],
        'x509-fingerprint-md5' => [
            'x509-fingerprint-md5', 'x509-fingerprint-sha1',
            'x509-fingerprint-sha256',
        ],
        'mac-address' => ['mac-address', 'mac-eui-64'],
        'boolean' => ['boolean'],
        'datetime' => ['datetime'],
        'AS' => ['AS'],
        'domain|ip' => ['domain|ip'],
        'filename|md5' => [
            'filename|md5', 'filename|sha1', 'filename|imphash',
            'filename|sha224', 'filename|sha256', 'filename|sha384',
            'filename|sha512', 'filename|sha512/224', 'filename|sha512/256',
            'filename|sha3-224', 'filename|sha3-256', 'filename|sha3-384',
            'filename|sha3-512', 'filename|authentihash', 'filename|vhash',
            'filename|pehash', 'filename|tlsh',
        ],
        'ip-src|port' => ['ip-src|port', 'ip-dst|port'],
        'hostname|port' => ['hostname|port'],
    ];

    /** Families whose rule only applies to inputs of that shape. */
    const GUARDS = [
        'http-method' => '/^[A-Za-z]+$/D',
        'ip-src|port' => '/^(?:[0-9.]+[:|]|\[?[0-9A-Fa-f]*:[0-9A-Fa-f:.]*\]?(?:[|:#p.]| port ))\d{1,5}$/D',
        'hostname|port' => '/^[A-Za-z0-9._\-]+[:|]\d{1,5}$/D',
        'cc-number' => '/^[0-9][0-9 \-]*$/D',
        'iban' => '/^[A-Za-z0-9][A-Za-z0-9 \-]*$/D',
        'phone-number' => '/^\+?[0-9][0-9 ().\-]*$/D',
        'x509-fingerprint-md5' => '/^[0-9A-Fa-f]{2}(:?[0-9A-Fa-f]{2})+$/D',
        'mac-address' => '/^[0-9A-Fa-f]{2}(?:[.:\- ]?[0-9A-Fa-f]{2}){5}(?:(?:[.:\- ]?[0-9A-Fa-f]{2}){2})?$/D',
        'boolean' => '/^(?:true|false|0|1)$/Di',
        'datetime' => '/^\d{4}-\d{2}-\d{2}(?:[T ][0-9:.+\-Z]*)?$/D',
        'AS' => '/^(?:AS)?[0-9]+(?:\.[0-9]+)?$/Di',
    ];

    /** Composite components that are not type names themselves. */
    const COMPONENT_ALIASES = ['ip' => 'ip-dst'];

    /**
     * Under a case-insensitive collation, what a family's rule can change
     * besides ASCII case; false when it only changes case.
     */
    const TRIGGERS = [
        'ip-src' => '/[\[(:\/]/',
        'md5' => false,
        'hostname' => '/[\[(]/',
        'email' => '/[\[(]/',
        'domain' => '/[\[(]|^\.|\.$|[^\x00-\x7F]/',
        'url' => '/[\[(]|^(?:hxxp|hxtp|htxp|meow)/i',
        'http-method' => false,
        'vulnerability' => '/\x{2013}/u',
        'weakness' => '/\x{2013}/u',
        'cc-number' => '/[ \-]/',
        'iban' => '/[ \-]/',
        'phone-number' => '/[^0-9]|^00/',
        'x509-fingerprint-md5' => '/:/',
        'AS' => '/[Aa]|\./',
        'domain|ip' => '/\|/',
        'filename|md5' => '/\|/',
    ];

    /** @var string[] */
    private $types;
    /** @var array family => true, for families with a type in scope */
    private $families = [];
    /** @var array type => family */
    private $familyOf = [];
    /** @var array Composite types in scope, as keys. */
    private $composites = [];
    private $foldCase;
    /** @var array family => patterns an input must match, or false */
    private $checks = [];
    private $ipLookups;
    private $domainLookups;

    /**
     * @param string[] $types The attribute types in scope.
     * @param bool $foldCase Whether the value columns ignore ASCII case.
     */
    public function __construct(array $types, bool $foldCase = false)
    {
        $this->types = array_values($types);
        $this->foldCase = $foldCase;
        foreach (self::FAMILIES as $family => $members) {
            foreach ($members as $type) {
                $this->familyOf[$type] = $family;
                if (in_array($type, $types, true)) {
                    $this->families[$family] = true;
                }
            }
        }
        foreach (array_keys(self::FAMILIES) as $family) {
            $trigger = $foldCase ? self::TRIGGERS[$family] ?? null : null;
            $this->checks[$family] = $trigger === false ? false
                : array_filter([self::GUARDS[$family] ?? null, $trigger]);
        }
        foreach ($types as $type) {
            if (strpos($type, '|') !== false) {
                $this->composites[$type] = true;
            }
        }
        $this->ipLookups = (bool)array_intersect(
            array_keys(self::IP_COLUMNS),
            $types
        );
        $this->domainLookups = (bool)array_intersect(
            self::DOMAIN_TYPES,
            $types
        );
    }

    /**
     * @param string[] $known Every type MISP defines.
     * @param mixed $requested null for all, or a list of type names.
     * @return string[] The types a job looks up.
     * @throws InvalidArgumentException
     */
    public static function scopeTypes(array $known, $requested): array
    {
        if ($requested === null) {
            return array_values(array_diff($known, self::EXCLUDED_TYPES));
        }
        if (!is_array($requested) || !$requested
            || array_values($requested) !== $requested) {
            throw new InvalidArgumentException(
                'types must be a non-empty list of attribute types.'
            );
        }
        $types = [];
        foreach ($requested as $type) {
            if (!is_string($type) || !in_array($type, $known, true)) {
                throw new InvalidArgumentException(
                    'Unknown attribute type in types.'
                );
            }
            if (in_array($type, self::EXCLUDED_TYPES, true)) {
                throw new InvalidArgumentException(
                    "Attribute type $type cannot be looked up."
                );
            }
            $types[$type] = true;
        }
        return array_keys($types);
    }

    /**
     * @param mixed $value
     * @return string|null null when valid, else the reason code.
     */
    public static function invalidReason($value)
    {
        if (!is_string($value)) {
            return 'non_string';
        }
        if (strlen($value) > self::MAX_VALUE_BYTES) {
            return 'too_long';
        }
        if (preg_match('//u', $value) !== 1) {
            return 'invalid_utf8';
        }
        if (preg_match('/[\x00-\x08\x0A-\x1F\x7F]/', $value) === 1) {
            return 'control_characters';
        }
        $value = trim($value);
        if ($value === '') {
            return 'empty';
        }
        $ip = preg_replace('/\[\.\]|\[dot\]|\(dot\)/', '.', $value);
        if (preg_match('/^(.*)\/(.*)$/sD', $ip, $cidr)) {
            if (self::looksLikeIpv4($cidr[1])) {
                return 'malformed_ip';
            }
            if (filter_var($cidr[1], FILTER_VALIDATE_IP)) {
                $bits = strpos($cidr[1], ':') === false ? 32 : 128;
                if (!ctype_digit($cidr[2]) || strlen($cidr[2]) > 3
                    || (int)$cidr[2] > $bits
                    || ($cidr[2] !== '0' && $cidr[2][0] === '0')) {
                    return 'malformed_cidr';
                }
            }
        } elseif (self::looksLikeIpv4($ip)) {
            return 'malformed_ip';
        }
        return null;
    }

    private static function looksLikeIpv4(string $value): bool
    {
        return preg_match('/^\d{1,3}(?:\.\d{1,3}){3}$/D', $value) === 1
            && !filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4);
    }

    /**
     * Lookup forms of one valid input.
     * @return array{single: array, composite: array, ip: ?string, cidr: ?array, parents: string[]}
     *   single: form => [family => true] ('*' accepts every type);
     *   composite: "v1|v2" => [v1, v2, [type => true]];
     *   ip: packed address for CIDR containment; cidr: [packed network,
     *   prefix] of a network; parents: domains to match.
     */
    public function forms(string $value): array
    {
        $trimmed = trim($value);
        $identity = self::stored($trimmed);
        $single = [];
        $composite = [];
        $this->addSingle($single, $identity, '*');
        $saved = [];
        foreach ($this->families as $family => $unused) {
            $form = $this->formOf($family, $trimmed, $saved);
            if ($form === null) {
                continue;
            }
            if (strpos($family, '|') === false) {
                $this->addSingle($single, $form, $family);
                continue;
            }
            foreach (self::FAMILIES[$family] as $type) {
                if (isset($this->composites[$type])) {
                    $this->addComposite($composite, $form, $type);
                }
            }
        }
        if (strpos($identity, '|') !== false) {
            foreach ($this->composites as $type => $unused) {
                if (!isset($this->familyOf[$type])) {
                    $this->addComposite($composite, $identity, $type);
                }
            }
        }
        $ip = null;
        $cidr = null;
        if ($this->ipLookups) {
            $address = $this->formOf('ip-src', $trimmed, $saved) ?? $identity;
            if (filter_var($address, FILTER_VALIDATE_IP)) {
                $ip = inet_pton($address);
            } else {
                $cidr = self::cidr($trimmed);
            }
        }
        return [
            'single' => $single,
            'composite' => $composite,
            'ip' => $ip,
            'cidr' => $cidr,
            'parents' => $ip === null ? $this->parents($trimmed, $saved) : [],
        ];
    }

    /**
     * A network as MISP would store it, a /32 or /128 being an address.
     * @return array|null [packed masked network, prefix]
     */
    public static function cidr(string $value)
    {
        if (strpos($value, '/') === false) {
            return null;
        }
        $network = self::network(self::saved('ip-src', $value));
        if ($network === null || $network[1] === strlen($network[0]) * 8) {
            return null;
        }
        return $network;
    }

    /**
     * LIKE patterns that every stored spelling (dotted IPv4, compressed
     * IPv6) of an address in the network matches: text prefixes ending on
     * a separator, or whole addresses. The addresses found still have to be
     * checked numerically.
     * @return string[]
     */
    public static function likePrefixes(string $network, int $prefix): array
    {
        if (strlen($network) === 4) {
            $octets = array_values(unpack('C4', $network));
            $fixed = intdiv($prefix, 8);
            $spread = $prefix % 8 ? 1 << (8 - $prefix % 8) : 0;
            if ($spread > self::MAX_OCTET_SPREAD) {
                $spread = 0;
            }
            $base = $fixed ? implode('.', array_slice($octets, 0, $fixed)) . '.'
                : '';
            if ($spread === 0) {
                return [$base . '%'];
            }
            $patterns = [];
            for ($i = 0; $i < $spread; ++$i) {
                $patterns[] = $base . ($octets[$fixed] + $i)
                    . ($fixed === 3 ? '' : '.%');
            }
            return $patterns;
        }
        $groups = array_values(unpack('n8', $network));
        $fixed = min(6, intdiv($prefix, 16));
        if ($fixed === 0) {
            return ['%'];
        }
        $zeros = 0;
        while ($zeros < $fixed && $groups[$zeros] === 0) {
            ++$zeros;
        }
        if ($zeros === $fixed) {
            return ['::%', '0:%'];
        }
        $text = '';
        for ($i = $zeros; $i < $fixed && $groups[$i] !== 0; ++$i) {
            $text .= dechex($groups[$i]) . ':';
        }
        return $zeros ? ['::' . $text . '%', str_repeat('0:', $zeros) . $text
            . '%'] : [$text . '%'];
    }

    /** The last address of a network. */
    public static function last(string $network, int $prefix): string
    {
        $last = '';
        for ($i = 0; $i < strlen($network); ++$i) {
            $bits = max(0, min(8, $prefix - 8 * $i));
            $last .= chr(ord($network[$i]) | (0xff >> $bits));
        }
        return $last;
    }

    /**
     * The family's save-time form of $value, or null when its rule does not
     * apply: a failed guard, or a rule that only changes ASCII case under a
     * case-insensitive collation.
     */
    private function formOf(string $family, string $value, array &$saved)
    {
        if (!array_key_exists($family, $saved)) {
            $checks = $this->checks[$family];
            $saved[$family] = null;
            if ($checks === false) {
                return null;
            }
            foreach ($checks as $pattern) {
                if (preg_match($pattern, $value) !== 1) {
                    return null;
                }
            }
            $saved[$family] = self::saved($family, $value);
        }
        return $saved[$family];
    }

    private function addSingle(array &$single, string $form, string $family)
    {
        if ($form === '') {
            return;
        }
        $key = $this->foldCase ? strtolower($form) : $form;
        $single[$key][$family] = true;
    }

    private function addComposite(array &$composite, string $form, string $type)
    {
        $parts = explode('|', $form, 2);
        if (count($parts) === 2 && $parts[0] !== '' && $parts[1] !== '') {
            $key = $this->foldCase ? strtolower($form) : $form;
            $composite[$key][0] = $parts[0];
            $composite[$key][1] = $parts[1];
            $composite[$key][2][$type] = true;
        }
    }

    /** Parent domains of a domain or URL host, stored-domain spelling. */
    private function parents(string $value, array $saved): array
    {
        if (!$this->domainLookups) {
            return [];
        }
        $domain = self::domain(strtolower(
            $this->formOf('domain', $value, $saved) ?? $value
        ));
        $self = $domain;
        if ($domain === null) {
            $url = $this->formOf('url', $value, $saved) ?? $value;
            $host = preg_match('#^[a-z][a-z0-9+.\-]*://#i', $url)
                ? parse_url($url, PHP_URL_HOST) : null;
            if (!is_string($host)) {
                return [];
            }
            $domain = self::domain(self::saved('domain', $host));
            if ($domain === null) {
                return [];
            }
        }
        $parents = [];
        while (strpos($domain, '.') !== false) {
            if ($domain !== $self) {
                $parents[] = $domain;
            }
            $domain = substr($domain, strpos($domain, '.') + 1);
        }
        return $parents;
    }

    public static function domain(string $value)
    {
        if (strlen($value) > 253
            || !preg_match('/^[a-z0-9_-]+(?:\.[a-z0-9_-]+)+$/D', $value)) {
            return null;
        }
        foreach (explode('.', $value) as $label) {
            if (strlen($label) > 63) {
                return null;
            }
        }
        return $value;
    }

    /** What MISP stores for $value as an attribute of the family's first type. */
    public static function saved(string $family, string $value): string
    {
        $type = self::FAMILIES[$family][0] ?? $family;
        $value = ComplexTypeTool::refangValue(trim($value), $type);
        return (string)AttributeValidationTool::modifyBeforeValidation(
            $type,
            $value
        );
    }

    /** The save path replaces 4-byte UTF-8 characters for every type. */
    public static function stored(string $value): string
    {
        return preg_replace(
            '/[\xF0-\xF4][\x80-\xBF]{3}/',
            '?',
            $value
        );
    }

    /**
     * Whether a row matched on $column accepts a form produced by $families.
     */
    public function accepts(array $families, string $type, string $column): bool
    {
        if (isset($families['*'])) {
            return true;
        }
        if (strpos($type, '|') !== false) {
            $parts = explode('|', $type, 2);
            $type = $parts[$column === 'value1' ? 0 : 1];
            $type = self::COMPONENT_ALIASES[$type] ?? $type;
        }
        return isset($this->familyOf[$type])
            && isset($families[$this->familyOf[$type]]);
    }

    public function familyOf(string $type)
    {
        return $this->familyOf[$type] ?? null;
    }

    /** @return string[] Composite types whose value2 is matched alone. */
    public function value2Types(): array
    {
        return array_values(
            array_diff(array_keys($this->composites), self::UNMATCHED_VALUE2)
        );
    }

    /** @return string[] */
    public function compositeTypes(): array
    {
        return array_keys($this->composites);
    }

    /** @return array column => types, for CIDR containment. */
    public function ipColumns(): array
    {
        $columns = [];
        foreach (self::IP_COLUMNS as $type => $column) {
            if (in_array($type, $this->types, true)) {
                $columns[$column][] = $type;
            }
        }
        return $columns;
    }

    public function domainTypes(): array
    {
        return array_values(array_intersect(self::DOMAIN_TYPES, $this->types));
    }

    /** @return array|null [packed masked network, prefix] */
    public static function network(string $value)
    {
        $parts = explode('/', $value);
        if (count($parts) !== 2 || !filter_var($parts[0], FILTER_VALIDATE_IP)
            || !ctype_digit($parts[1]) || strlen($parts[1]) > 3) {
            return null;
        }
        $ip = inet_pton($parts[0]);
        $prefix = (int)$parts[1];
        if ($prefix > strlen($ip) * 8) {
            return null;
        }
        return [self::masked($ip, $prefix), $prefix];
    }

    public static function masked(string $ip, int $prefix): string
    {
        $full = intdiv($prefix, 8);
        $remaining = $prefix % 8;
        $network = substr($ip, 0, $full);
        if ($remaining) {
            $network .= chr(ord($ip[$full]) & (0xff << (8 - $remaining)));
            ++$full;
        }
        return $network . str_repeat("\0", strlen($ip) - $full);
    }
}
