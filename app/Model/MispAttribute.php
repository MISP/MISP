<?php

App::uses('AppModel', 'Model');
App::uses('Tag', 'Model');
App::uses('Folder', 'Utility');
App::uses('File', 'Utility');
App::uses('FinancialTool', 'Tools');
App::uses('RandomTool', 'Tools');
App::uses('AttachmentTool', 'Tools');
App::uses('TmpFileTool', 'Tools');
App::uses('ComplexTypeTool', 'Tools');
App::uses('AttributeValidationTool', 'Tools');
App::uses('JsonTool', 'Tools');

/**
 * @property Event $Event
 * @property AttributeTag $AttributeTag
 * @property Sighting $Sighting
 * @property MispObject $Object
 * @property SharingGroup $SharingGroup
 * @property Correlation $Correlation
 * @property-read array $typeDefinitions
 * @property-read array $categoryDefinitions
 */
class MispAttribute extends AppModel
{
    public $combinedKeys = array('event_id', 'category', 'type');

    public $name = 'Attribute';
    public $alias = 'Attribute';
    public $useTable = 'attributes';

    public $actsAs = array(
        'AuditLog',
        'SysLogLogable.SysLogLogable' => array( // TODO Audit, logable
            'userModel' => 'User',
            'userKey' => 'user_id',
            'change' => 'full',
            'ignore' => ['value1_id', 'value2_id']),
        'Trim',
        'Containable',
        'Regexp' => array('fields' => array('value')),
        'LightPaginator',
        'AnalystDataParent',
    );

    public $displayField = 'value';

    private $orgs_cache = [];

    /** @var bool|null Cached result of checking if 'idx_event_deleted_object' exists on attributes table */
    private static $hasLooseAttributeIndex = null;

    /** @var array Cached ACL conditions keyed by "{perm_site_admin}-{org_id}" */
    private $aclConditionsCache = [];

    // explanations of certain fields to be used in various views
    public $fieldDescriptions = array(
            'signature' => array('desc' => 'Is this attribute eligible to automatically create an IDS signature (network IDS or host IDS) out of it ?'),
            'distribution' => array('desc' => 'Describes who will have access to the attribute.')
    );

    const EDITABLE_FIELDS = [
        'timestamp',
        'category',
        'type',
        'value',
        'value1',
        'value2',
        'to_ids',
        'comment',
        'distribution',
        'sharing_group_id',
        'deleted',
        'disable_correlation',
        'first_seen',
        'last_seen',
    ];

    public $distributionDescriptions = array(
        0 => array('desc' => 'This field determines the current distribution of the event', 'formdesc' => "This setting will only allow members of your organisation on this server to see it."),
        1 => array('desc' => 'This field determines the current distribution of the event', 'formdesc' => "Organisations that are part of this MISP community will be able to see the event."),
        2 => array('desc' => 'This field determines the current distribution of the event', 'formdesc' => "Organisations that are either part of this MISP community or part of a directly connected MISP community will be able to see the event."),
        3 => array('desc' => 'This field determines the current distribution of the event', 'formdesc' => "This will share the event with all MISP communities, allowing the event to be freely propagated from one server to the next."),
        4 => array('desc' => 'This field determines the current distribution of the event', 'formdesc' => "This distribution of this event will be handled by the selected sharing group."),
        5 => array('desc' => 'This field determines the current distribution of the event', 'formdesc' => "Inherit the event's distribution settings"),
    );

    public $distributionLevels = array();

    public $shortDist = array(0 => 'Organisation', 1 => 'Community', 2 => 'Connected', 3 => 'All', 4 => ' Sharing Group', 5 => 'Inherit');

    /** @var array */
    private $old;

    private $updateLookupTable = [];

    public function __construct($id = false, $table = null, $ds = null)
    {
        parent::__construct($id, $table, $ds);

        $this->distributionLevels = array(
            0 => __('Your organisation only'),
            1 => __('This community only'),
            2 => __('Connected communities'),
            3 => __('All communities'),
            4 => __('Sharing group'),
            5 => __('Inherit event')
        );
    }


    // these are definitions of possible types + their descriptions and maybe later other behaviors
    // e.g. if the attribute should be correlated with others or not

    // if these then a category may have upload to be zipped
    const REST_SEARCH_ORDER_FIELDS = [
        'Attribute' => ['id', 'event_id', 'object_id', 'type', 'category', 'value', 'distribution', 'timestamp', 'object_relation'],
        'Event' => ['publish_timestamp'],
    ];

    const ZIPPED_DEFINITION = ['malware-sample'];

    // if these then a category may have upload
    const UPLOAD_DEFINITIONS = ['attachment'];

    // Curated list of MISP object templates that can be used as the target
    // container for an upload via /attributes/add_attachment. Split into two
    // pools depending on whether the "is a malware sample" checkbox is set.
    // The first entry in each pool is the default and reflects the current
    // implementation (a generic `file` object for malware samples, a flat
    // `attachment` attribute with no object for benign uploads).
    const ATTACHMENT_OBJECT_TEMPLATES = [
        'malicious' => [
            [
                'name' => 'file',
                'uuid' => '688c46fb-5edb-40a3-8273-1af7923e2215',
                'label' => 'Generic file (default)',
                'description' => 'File object describing a file with meta-information',
                'default' => true,
            ],
            [
                'name' => 'apk',
                'uuid' => '501bf5cf-28e0-4a5a-8056-e811c6447cfa',
                'label' => 'APK (Android package)',
                'description' => 'Apk object describing a file with meta-information',
            ],
            [
                'name' => 'lnk',
                'uuid' => 'ad13533e-1853-4da0-a111-33a7ce7e6c09',
                'label' => 'LNK (Windows shortcut)',
                'description' => 'LNK object describing a Windows LNK binary file (aka Windows shortcut)',
            ],
            [
                'name' => 'cs-beacon-config',
                'uuid' => 'd17355ef-ca1f-4b5a-86cd-65d877991f54',
                'label' => 'Cobalt Strike beacon config',
                'description' => 'Cobalt Strike Beacon Config',
            ],
            [
                'name' => 'malware-config',
                'uuid' => '8200b79b-1d8c-49a8-9a63-7710e613c059',
                'label' => 'Malware config',
                'description' => 'Malware configuration recovered or extracted from a malicious binary',
            ],
            [
                'name' => 'data-url',
                'uuid' => '8b478c14-bfe7-4f99-b370-753637bf60fe',
                'label' => 'Data URL',
                'description' => 'URL prefixed with the data: scheme, used to embed inline files in documents',
            ],
            [
                'name' => 'artifact',
                'uuid' => '0a46df3a-bd9b-472c-a1e7-6aede7094483',
                'label' => 'Artifact (raw bytes)',
                'description' => 'Artifact object capturing an array of bytes as a base64-encoded string',
            ],
            [
                'name' => 'exploit',
                'uuid' => '611a25d5-d8aa-4dde-b9c8-c084e786ebf3',
                'label' => 'Exploit',
                'description' => 'Exploit object describing a program used to abuse one or more vulnerabilities',
            ],
            [
                'name' => 'exploit-poc',
                'uuid' => 'e3bdeef8-78c3-48d8-9c2f-1be5e5bde93b',
                'label' => 'Exploit PoC',
                'description' => 'Exploit-poc object describing a proof of concept or exploit of a vulnerability',
            ],
            [
                'name' => 'script',
                'uuid' => '6bce7d01-dbec-4054-b3c2-3655a19382e2',
                'label' => 'Script',
                'description' => 'Object describing a computer program written to be run in a special run-time environment',
            ],
        ],
        'non_malicious' => [
            [
                'name' => null,
                'uuid' => null,
                'label' => 'Attachment attribute (default)',
                'description' => 'Store the file as a flat attachment attribute without wrapping it in an object',
                'default' => true,
            ],
            [
                'name' => 'file',
                'uuid' => '688c46fb-5edb-40a3-8273-1af7923e2215',
                'label' => 'Generic file',
                'description' => 'File object describing a file with meta-information',
            ],
            [
                'name' => 'image',
                'uuid' => 'ca78ec03-3321-4ed3-9840-9bfd52b91d82',
                'label' => 'Image',
                'description' => 'Object describing an image file',
            ],
            [
                'name' => 'meme-image',
                'uuid' => '6f6c3b61-f085-475e-93df-2e2d9c2fb0f6',
                'label' => 'Meme image',
                'description' => 'Object describing a meme (image)',
            ],
            [
                'name' => 'ocrized-image',
                'uuid' => 'fc2abf07-1228-4a14-8633-f39030b0220c',
                'label' => 'OCRized image',
                'description' => 'OCRized image, including the original image, extracted text, and context',
            ],
            [
                'name' => 'forged-document',
                'uuid' => '7e927620-b97c-4b00-98c0-8c0184d83d21',
                'label' => 'Forged document',
                'description' => 'Object describing a forged document',
            ],
            [
                'name' => 'leaked-document',
                'uuid' => 'ea145ecd-b3c2-4f57-ac11-c16e883c4247',
                'label' => 'Leaked document',
                'description' => 'Object describing a leaked document',
            ],
            [
                'name' => 'sandbox-report',
                'uuid' => '4d3fffd2-cd07-4357-96e0-a51c988faaef',
                'label' => 'Sandbox report',
                'description' => 'Sandbox report',
            ],
            [
                'name' => 'report',
                'uuid' => '70a68471-df22-4e3f-aa1a-5a3be19f82df',
                'label' => 'Report',
                'description' => 'Report object describing a report along with its metadata',
            ],
            [
                'name' => 'risk-assessment-report',
                'uuid' => '72989321-6866-40c6-a9b5-4c5869ec2a76',
                'label' => 'Risk assessment report',
                'description' => 'Risk assessment report object',
            ],
            [
                'name' => 'phishing',
                'uuid' => '2dad6f9d-d425-4217-8fda-0b0a2d815307',
                'label' => 'Phishing',
                'description' => 'Phishing template describing a phishing website and its analysis',
            ],
            [
                'name' => 'email',
                'uuid' => 'a0c666e0-fc65-4be8-b48f-3423d788b552',
                'label' => 'Email',
                'description' => 'Email object describing an email with meta-information',
            ],
            [
                'name' => 'paste',
                'uuid' => 'cedc055c-78aa-49a4-bfd7-4cc30cecef12',
                'label' => 'Paste',
                'description' => 'Paste or similar post from a website',
            ],
            [
                'name' => 'iot-firmware',
                'uuid' => '8bafb8fc-d986-4a58-b22b-6b8c7c0e8b70',
                'label' => 'IoT firmware',
                'description' => 'A firmware for an IoT device',
            ],
            [
                'name' => 'original-imported-file',
                'uuid' => '4cd560e9-2cfe-40a1-9964-7b2e797ecac5',
                'label' => 'Original imported file',
                'description' => 'Object describing the original file used to import data in MISP',
            ],
            [
                'name' => 'geojson',
                'uuid' => 'b6d67c8b-8d8c-4231-8830-7a159e5195e5',
                'label' => 'GeoJSON',
                'description' => 'GeoJSON file containing geographic data structures',
            ],
            [
                'name' => 'gpx',
                'uuid' => '64ee6f19-f154-45c0-bd9c-e659ff0e30f7',
                'label' => 'GPX (GPS exchange)',
                'description' => 'GPX (GPS Exchange Format) file',
            ],
            [
                'name' => 'trusted-timestamp',
                'uuid' => 'cb84ff28-a488-432e-8ba4-f0d54cc91172',
                'label' => 'Trusted timestamp',
                'description' => 'A trusted timestamp',
            ],
        ],
    ];

    // skip Correlation for the following types
    // An attachment whose file name carries one of these is shown as a picture
    const IMAGE_EXTENSIONS = ['jpg', 'jpeg', 'png', 'gif', 'webp'];

    // Most attributes a tag-only filter inlines as id lists
    const TAG_FILTER_ID_LIST_LIMIT = 10000;

    const NON_CORRELATING_TYPES = [
        'comment',
        'http-method',
        'aba-rtn',
        'gender',
        'counter',
        'integer',
        'float',
        'port',
        'nationality',
        'cortex',
        'boolean',
        'anonymised'
    ];

    const PRIMARY_ONLY_CORRELATING_TYPES = array(
        'ip-src|port',
        'ip-dst|port',
        'hostname|port',
    );

    // Rows per pre-pass of a bulk save, see primeValues()
    const PRIME_CHUNK = 1000;

    const RELATED_FIELDS = ['id','event_id','object_id','object_relation','category','type','value','uuid','timestamp','distribution','sharing_group_id','to_ids','comment'];

    const CAPTURE_FIELDS = array(
        'event_id',
        'category',
        'type',
        'value',
        'value1',
        'value2',
        'to_ids',
        'uuid',
        'timestamp',
        'distribution',
        'comment',
        'sharing_group_id',
        'deleted',
        'disable_correlation',
        'object_id',
        'object_relation',
        'first_seen',
        'last_seen'
    );

    public $validFormats = array(
        'attack-sightings' => array('json', 'AttackSightingsExport', 'json'),
        'cache' => array('txt', 'CacheExport', 'cache'),
        'count' => array('txt', 'CountExport', 'txt'),
        'csv' => array('csv', 'CsvExport', 'csv'),
        'hashes' => array('txt', 'HashesExport', 'txt'),
        'hosts' => array('txt', 'HostsExport', 'txt'),
        'json' => array('json', 'JsonExport', 'json'),
        'kunai' => ['json', 'KunaiExport', 'json'],
        'netfilter' => array('txt', 'NetfilterExport', 'sh'),
        'opendata' => array('txt', 'OpendataExport', 'txt'),
        'rpz' => array('txt', 'RPZExport', 'rpz'),
        'snort' => array('txt', 'NidsSnortExport', 'rules'),
        'stix' => array('xml', 'Stix1Export', 'xml'),
        'stix2' => array('json', 'Stix2Export', 'json'),
        'suricata' => array('txt', 'NidsSuricataExport', 'rules'),
        'text' => array('txt', 'TextExport', 'txt'),
        'xlsx' => array('xlsx', 'XlsxExport', 'xlsx'),
        'xml' => array('xml', 'XmlExport', 'xml'),
        'yara' => array('txt', 'YaraExport', 'yara'),
        'yara-json' => array('json', 'YaraExport', 'json')
    );

    // typeGroupings are a mapping to high level groups for attributes
    // for example, IP addresses, domain names, hostnames and e-mail addresses are network related attribute types
    // whilst filenames and hashes are file related attribute types
    // This helps generate quick filtering for the event view, but we may reuse this and enhance it in the future for other uses (such as the API?)
    const TYPE_GROUPINGS = [
        'file' => ['attachment', 'pattern-in-file', 'filename-pattern', 'md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'sha512/224', 'sha512/256', 'sha3-224', 'sha3-256', 'sha3-384', 'sha3-512', 'ssdeep', 'imphash', 'telfhash', 'impfuzzy', 'authentihash', 'vhash', 'pehash', 'tlsh', 'cdhash', 'filename', 'filename|md5', 'filename|sha1', 'filename|sha224', 'filename|sha256', 'filename|sha384', 'filename|sha512', 'filename|sha512/224', 'filename|sha512/256', 'filename|sha3-224', 'filename|sha3-256', 'filename|sha3-384', 'filename|sha3-512', 'filename|authentihash', 'filename|vhash', 'filename|ssdeep', 'filename|tlsh', 'filename|imphash', 'filename|pehash', 'malware-sample', 'x509-fingerprint-sha1', 'x509-fingerprint-sha256', 'x509-fingerprint-md5'],
        'network' => ['ip-src', 'ip-dst', 'ip-src|port', 'ip-dst|port', 'mac-address', 'mac-eui-64', 'hostname', 'hostname|port', 'domain', 'domain|ip', 'email-dst', 'url', 'uri', 'user-agent', 'http-method', 'AS', 'snort', 'suricata', 'bro', 'zeek',  'pattern-in-traffic', 'x509-fingerprint-md5', 'x509-fingerprint-sha1', 'x509-fingerprint-sha256','ja3-fingerprint-md5', 'jarm-fingerprint', 'favicon-mmh3', 'hassh-md5', 'hasshserver-md5', 'community-id', 'dom-hash'],
        'financial' => ['btc', 'xmr', 'iban', 'bic', 'bank-account-nr', 'aba-rtn', 'bin', 'cc-number', 'prtn', 'phone-number']
    ];

    private $__fTool = false;

    public $order = array("Attribute.event_id" => "DESC");

    public $validate = array(
        'event_id' => array(
            'numeric' => array(
                'rule' => array('numeric')
            )
        ),
        'type' => array(
            'rule' => array('validateTypeValue'),
            'message' => 'Options depend on the selected category.',
            'required' => true
        ),
        'category' => array(
            'rule' => array('validCategory'),
            'message' => 'Options : Payload delivery, Antivirus detection, Payload installation, Files dropped ...'
        ),
        'value' => array(
            'stringNotEmpty' => array(
                'rule' => array('stringNotEmpty')
            ),
            'stringControlCharacters' => array(
                'rule' => array('stringNotControlCharacters'),
                'message' => 'Value provided consists purely of control characters and is therefore considered to be empty.'
            ),
            'validComposite' => array(
                'rule' => array('validComposite'),
                'message' => 'Composite type found but the value not in the composite (value1|value2) format.'
            ),
            'userdefined' => array(
                'rule' => array('validateAttributeValue'),
                'message' => 'Value not in the right type/format. Please double check the value or select type "other".'
            ),
            'uniqueValue' => array(
                'rule' => array('valueIsUnique'),
                'message' => 'A similar attribute already exists for this event.'
            ),
            'maxTextLength' => array(
                'rule' => array('maxTextLength')
            )
        ),
        'to_ids' => array(
            'boolean' => array(
                'rule' => array('boolean'),
                'required' => false
            )
        ),
        'uuid' => array(
            'uuid' => array(
                'rule' => 'uuid',
                'message' => 'Please provide a valid RFC 4122 UUID'
            ),
            'unique' => array(
                'rule' => 'isUnique',
                'message' => 'The UUID provided is not unique',
                'on' => 'create'
            )
        ),
        'distribution' => array(
            'rule' => array('inList', array('0', '1', '2', '3', '4', '5')),
            'message' => 'Options: Your organisation only, This community only, Connected communities, All communities, Sharing group, Inherit event',
            'required' => true
        ),
        'first_seen' => array(
            'rule' => array('datetimeOrNull'),
            'required' => false,
            'message' => array('Invalid ISO 8601 format')
        ),
        'last_seen' => array(
            'datetimeOrNull' => array(
                'rule' => array('datetimeOrNull'),
                'required' => false,
                'message' => array('Invalid ISO 8601 format')
            ),
            'validateLastSeenValue' => array(
                'rule' => array('validateLastSeenValue'),
                'required' => false,
                'message' => array('Last seen value should be greater than first seen value')
            ),
        )
    );

    // automatic resolution of complex types
    // If the complex type "file" is chosen for example, then the system will try to categorise the values entered into a complex template field based
    // on the regular expression rules
    public $validTypeGroups = array(
            'File' => array(
                'description' => '',
                'types' => array('filename', 'filename|md5', 'filename|sha1', 'filename|sha256', 'md5', 'sha1', 'sha256'),
            ),
            'CnC' => array(
                'description' => '',
                'types' => array('url', 'domain', 'hostname', 'ip-dst'),
            ),
    );

    public $typeGroupCategoryMapping = array(
            'Payload delivery' => array('File', 'CnC'),
            'Payload installation' => array('File'),
            'Artifacts dropped' => array('File'),
            'Network activity' => array('CnC'),
    );

    public $belongsTo = array(
        'Event' => array(
            'className' => 'Event',
            'foreignKey' => 'event_id',
            'conditions' => '',
            'fields' => '',
            //'counterCache' => 'attribute_count',
            //'counterScope' => array('Attribute.deleted' => 0),
            'order' => ''
        ),
        'SharingGroup' => array(
                'className' => 'SharingGroup',
                'foreignKey' => 'sharing_group_id'
        ),
        'Object' => array(
            'className' => 'MispObject',
            'foreignKey' => 'object_id'
        )
    );

    public $hasMany = [
        'AttributeTag' => [
            'dependent' => true
        ],
        'Correlation' => [
            'dependent' => false
        ],
        'Sighting' => [
                'className' => 'Sighting',
                'dependent' => true,
        ]
    ];

    const FILE_HASH_TYPES = array(
        'md5' => 32,
        'sha1' => 40,
        'sha256' => 64,
        'sha512' => 128,
    );

    public $fast_update = false;

    // The paginator sorts only by fields and virtual fields; beforeFind sorts by the value
    public function hasField($name, $checkVirtual = false)
    {
        if ($checkVirtual && in_array($name, ['value', $this->alias . '.value'], true)) {
            return true;
        }
        return parent::hasField($name, $checkVirtual);
    }

    public function beforeFind($query)
    {
        if (!empty($query['conditions'])) {
            $query['conditions'] = $this->loadAttributeValue()->rewriteConditions($query['conditions'], $this->alias);
        }
        return $this->loadAttributeValue()->prepareFind($query, $this->alias);
    }

    public function subQueryConditions($conditions, $alias)
    {
        return $this->loadAttributeValue()->rewriteConditions($conditions, $alias);
    }

    public function afterFind($results, $primary = false)
    {
        foreach ($results as &$v) {
            if (!isset($v[$this->alias]) || !is_array($v[$this->alias])) {
                continue;
            }
            $attribute = &$v[$this->alias];
            if (!empty($attribute['first_seen'])) {
                $attribute['first_seen'] = $this->microTimestampToIso($attribute['first_seen']);
            }
            if (!empty($attribute['last_seen'])) {
                $attribute['last_seen'] = $this->microTimestampToIso($attribute['last_seen']);
            }
            unset($attribute);
        }
        unset($v);
        $this->loadAttributeValue()->attachFound($results, $this->alias, $primary);
        return $results;
    }

    /**
     * The value as beforeValidate shapes it, before the import regexps run.
     *
     * @param string $type
     * @param string|null $value
     * @return string
     */
    public function massageValue($type, $value)
    {
        $value = ComplexTypeTool::refangValue(trim($value), $type);
        return AttributeValidationTool::modifyBeforeValidation($type, $value);
    }

    /**
     * The value1 and non-empty value2 that beforeSave splits a value into,
     * none when a composite value does not split in two.
     *
     * @param string $type
     * @param string $value
     * @return string[]
     */
    public function valueParts($type, $value)
    {
        if (!in_array($type, $this->getCompositeTypes(), true)) {
            return [$value];
        }
        $pieces = explode('|', $value);
        if (count($pieces) !== 2) {
            return [];
        }
        return $pieces[1] === '' ? [$pieces[0]] : $pieces;
    }

    /**
     * Interns the values that saving $rows will write, ahead of the saves and
     * of any transaction around them. Hand the result to releaseValues() once
     * they are done.
     *
     * @param array $rows Flat attribute rows
     * @param bool $massaged True when beforeValidate already ran on the rows
     *   and their saves skip validation
     * @return array
     */
    public function primeValues(array $rows, $massaged = false)
    {
        $values = [];
        foreach ($rows as $row) {
            if (empty($row['type']) || !isset($this->typeDefinitions[$row['type']])) {
                continue;
            }
            $value = $this->shapedValue($row, $massaged);
            if ($value !== null) {
                array_push($values, ...$this->valueParts($row['type'], $value));
            }
        }
        return $this->loadAttributeValue()->prime($values);
    }

    /**
     * The value beforeValidate will leave in $row, or null when there is
     * none or an import regexp blocks it.
     *
     * @param array $row A flat attribute row with a known type
     * @param bool $massaged True when beforeValidate already ran on the row
     * @return string|null
     */
    private function shapedValue(array $row, $massaged = false)
    {
        $type = $row['type'];
        $value = $row['value'] ?? null;
        if (empty($value)) {
            if (!empty($row['value1']) && !empty($row['value2'])) {
                $value = "{$row['value1']}|{$row['value2']}";
            } else if (!empty($row['value1'])) {
                $value = $row['value1'];
            }
        }
        if (!is_scalar($value)) {
            return null;
        }
        $value = (string)$value;
        if (!$massaged) {
            $value = $this->massageValue($type, $value);
            if (!$this->fast_update) {
                $value = $this->runRegexp($type, $value);
                if ($value === false) {
                    return null;
                }
            }
        }
        return $value;
    }

    /**
     * @param array $previous What primeValues() returned
     * @return void
     */
    public function releaseValues(array $previous)
    {
        $this->loadAttributeValue()->release($previous);
    }

    /**
     * $rows in chunks, each primed while the caller saves it.
     *
     * @param array $rows Flat attribute rows
     * @param int $size
     * @return Generator
     */
    public function primedChunks(array $rows, $size = self::PRIME_CHUNK)
    {
        foreach (array_chunk($rows, $size) as $key => $chunk) {
            $previous = $this->primeValues($chunk);
            try {
                yield $key => $chunk;
            } finally {
                $this->releaseValues($previous);
            }
        }
    }

    /**
     * @return AttributeValue
     */
    public function loadAttributeValue()
    {
        if (!isset($this->AttributeValue)) {
            $this->AttributeValue = ClassRegistry::init('AttributeValue');
        }
        return $this->AttributeValue;
    }

    public function beforeSave($options = array())
    {
        $attribute = &$this->data['Attribute'];
        if (empty($attribute['uuid'])) {
            $attribute['uuid'] = CakeText::uuid();
        }
        $insert = empty($attribute['id']) && empty($this->id);
        if (!$this->fast_update && !empty($attribute['id'])) {
            $this->old = $this->find('first', array(
                'recursive' => -1,
                'conditions' => array('Attribute.id' => $attribute['id']),
                'fields' => ['value', 'disable_correlation', 'type', 'distribution', 'sharing_group_id', 'deleted'],
            ));
            // An id with no row behind it is an insert, as a log recovery does.
            $insert = empty($this->old);
        } else {
            $this->old = null;
        }
        // Cake fills `created` on insert but keeps a sent value, on edits too.
        if ($insert) {
            $attribute['created'] = time();
        } else {
            unset($attribute['created']);
        }
        // explode value of composite type in value1 and value2
        // or copy value to value1 if not composite type
        if (!empty($attribute['type'])) {
            // explode composite types in value1 and value2
            if (in_array($attribute['type'], $this->getCompositeTypes(), true)) {
                $pieces = explode('|', $attribute['value']);
                if (2 !== count($pieces)) {
                    throw new InternalErrorException(__('Composite type, but value not explodable'));
                }
                $attribute['value1'] = $pieces[0];
                $attribute['value2'] = $pieces[1];
            } else {
                $attribute['value1'] = $attribute['value'];
                $attribute['value2'] = '';
            }
        }
        $attributeValue = $this->loadAttributeValue();
        $attributeValue->assignIds($attribute, $this->whitelist);
        $this->whitelist = $attributeValue->withIdFields($this->whitelist);

        $this->data = $this->ISODatetimeToUTC($this->data, $this->alias);
        // always return true after a beforeSave()
        return true;
    }

    /**
     * Append extension to filename if no extension provided. This is typical for attachments imported from STIX file.
     * @param array $attribute
     * @return void
     */
    private function checkAttachmentExtension(array &$attribute)
    {
        if (pathinfo($attribute['value'], PATHINFO_EXTENSION) !== '' || empty($attribute['data_raw'])) {
            return;
        }

        if (!class_exists('finfo')) {
            return;
        }

        $finfo = new finfo(FILEINFO_EXTENSION);
        $extension = explode('/', $finfo->buffer($attribute['data_raw']))[0];

        // Append recognized extension, that are considered as safe
        if (in_array($extension, ['png', 'jpeg', 'zip', 'gif', 'webp'], true)) {
            $attribute['value'] = rtrim($attribute['value'], '.') . $extension;
        }
    }

    /**
     * @param int $event_id
     * @param bool $increment True for increment, false for decrement,
     * @return bool
     */
    private function __alterAttributeCount($event_id, $increment = true)
    {
        // Temporary unbind models that we don't need to prevent deadlocks
        $this->Event->unbindModel([
            'belongsTo' => array_keys($this->Event->belongsTo),
        ]);
        try {
            return $this->Event->updateAll(
                array('Event.attribute_count' => $increment ? 'Event.attribute_count+1' : 'GREATEST(Event.attribute_count, 1) - 1'),
                array('Event.id' => $event_id)
            );
        } catch (Exception $e) {
            $this->logException('Exception when updating event attribute count', $e);
            return false;
        } finally {
            $this->Event->resetAssociations();
        }
    }

    public function afterSave($created, $options = array())
    {
        // Passing event in `parentEvent` field will speed up correlation
        $passedEvent = $options['parentEvent'] ?? false;

        $attribute = $this->data['Attribute'];

        // Let's store all the uuid -> ID lookups so we can extract the IDs after a SaveMany() easily
        $this->updateLookupTable[$attribute['uuid']] = $attribute['id'];
        if (!$this->fast_update) {
            // update correlation...
            if (isset($attribute['deleted']) && $attribute['deleted']) {
                if ($this->Correlation->getCorrelationModelName() !== 'OnDemand') {
                    $this->Correlation->beforeSaveCorrelation($attribute);
                }
                // Only when it turns deleted: re-saving a deleted attribute
                // (deleteObject() does, after its own cascade) must not count again.
                $wasLive = $created || empty($this->old) || empty($this->old['Attribute']['deleted']);
                if (isset($attribute['event_id']) && $wasLive) {
                    $this->__alterAttributeCount($attribute['event_id'], false);
                }
            } else if (empty($attribute['skip_correlation']) && $this->Correlation->getCorrelationModelName() !== 'OnDemand') {
                /*
                * Only recorrelate if:
                * - We are dealing with a new attribute OR
                * - The existing attribute's previous state is known AND
                *   value, type, disable correlation or distribution have changed
                * This will avoid recorrelations when it's not really needed, such as adding a tag
                */
                if (!$created) {
                    if (
                        empty($this->old) ||
                        $attribute['value'] != $this->old['Attribute']['value'] ||
                        (
                            isset($attribute['disable_correlation']) && 
                            $attribute['disable_correlation'] != $this->old['Attribute']['disable_correlation']
                        ) ||
                        $attribute['type'] != $this->old['Attribute']['type'] ||
                        $attribute['distribution'] != $this->old['Attribute']['distribution'] ||
                        $attribute['sharing_group_id'] != $this->old['Attribute']['sharing_group_id']
                    ) {
                        $this->Correlation->beforeSaveCorrelation($attribute);
                        $this->Correlation->afterSaveCorrelation($attribute, false, $passedEvent);
                    }
                } else {
                    $this->Correlation->afterSaveCorrelation($attribute, false, $passedEvent);
                }
            }
        }
        $result = true;
        // if the 'data' field is set on the $attribute then save the data to the correct file
        if (isset($attribute['type']) && $this->typeIsAttachment($attribute['type'])) {
            if (isset($attribute['data_raw'])) {
                $attribute['data'] = $attribute['data_raw'];
                unset($attribute['data_raw']);
                $result = $this->saveAttachment($attribute);
            } elseif (isset($attribute['data'])) {
                $attribute['data'] = base64_decode($attribute['data']);
                $result = $this->saveAttachment($attribute);
            }
        }
        if (!$this->fast_update) {
            $pubToZmq = $this->pubToZmq('attribute');
            $kafkaTopic = $this->kafkaTopic('attribute');
            $isTriggerCallable = $this->isTriggerCallable('attribute-after-save');
            if ($pubToZmq || $kafkaTopic || $isTriggerCallable) {
                $attributeForPublish = $this->fetchAttribute($this->id);
                if (!empty($attributeForPublish)) {
                    $user = array(
                        'org_id' => -1,
                        'Role' => array(
                            'perm_site_admin' => 1
                        )
                    );
                    $attributeForPublish['Attribute']['Sighting'] = $this->Sighting->attachToEvent($attributeForPublish, $user, $attributeForPublish);
                    $action = $created ? 'add' : 'edit';
                    if (!empty($attribute['deleted'])) {
                        $action = 'soft-delete';
                    }
                    if ($pubToZmq) {
                        if (Configure::read('Plugin.ZeroMQ_include_attachments') && $this->typeIsAttachment($attributeForPublish['Attribute']['type'])) {
                            $attributeForPublish['Attribute']['data'] = $this->base64EncodeAttachment($attributeForPublish['Attribute']);
                        }
                        $pubSubTool = $this->getPubSubTool();
                        $pubSubTool->attribute_save($attributeForPublish, $action);
                        unset($attributeForPublish['Attribute']['data']);
                    }
                    if ($kafkaTopic) {
                        if (Configure::read('Plugin.Kafka_include_attachments') && $this->typeIsAttachment($attributeForPublish['Attribute']['type'])) {
                            $attributeForPublish['Attribute']['data'] = $this->base64EncodeAttachment($attributeForPublish['Attribute']);
                        }
                        $kafkaPubTool = $this->getKafkaPubTool();
                        $kafkaPubTool->publishJson($kafkaTopic, $attributeForPublish, $action);
                    }
                    if ($isTriggerCallable) {
                        $workflowErrors = [];
                        $logging = [
                            'model' => 'Attribute',
                            'action' => $action,
                            'id' => $attributeForPublish['Attribute']['id'],
                        ];
                        $triggerData = $attributeForPublish;
                        $this->executeTrigger('attribute-after-save', $triggerData, $workflowErrors, $logging);
                    }
                }
            }
        }
        if ($created && isset($attribute['event_id']) && empty($attribute['skip_auto_increment'])) {
            $this->__alterAttributeCount($attribute['event_id']);
        }
        return $result;
    }

    /**
     * This method is called after all data are successfully saved into database
     * @return void
     * @throws Exception
     */
    private function afterDatabaseSave(array $data)
    {
        $attribute = $data['Attribute'];
        if (isset($attribute['type']) && $this->typeIsAttachment($attribute['type'])) {
            $this->loadAttachmentScan()->backgroundScan(AttachmentScan::TYPE_ATTRIBUTE, $attribute);
        }
    }

    public function save($data = null, $validate = true, $fieldList = array())
    {
        $result = parent::save($data, $validate, $fieldList);
        if ($result) {
            $this->afterDatabaseSave($result);
        }
        return $result;
    }

    public function beforeDelete($cascade = true)
    {
        // delete attachments from the disk
        $attribute = $this->find('first', [
            'recursive' => -1,
            'conditions' => [
                'id' => $this->id,
            ]
        ]);
        if ($this->typeIsAttachment($attribute['Attribute']['type'])) {
            $this->loadAttachmentTool()->delete($attribute['Attribute']['event_id'], $attribute['Attribute']['id']);
        }
        ClassRegistry::init('Review')->forget($attribute['Attribute']['uuid']);
        // update correlation..
        $this->Correlation->beforeSaveCorrelation($attribute['Attribute']);

        if ($this->pubToZmq('attribute')) {
            $pubSubTool = $this->getPubSubTool();
            $pubSubTool->attribute_save($attribute, 'delete');
        }
        $kafkaTopic = $this->kafkaTopic('attribute');
        if ($kafkaTopic) {
            $kafkaPubTool = $this->getKafkaPubTool();
            $kafkaPubTool->publishJson($kafkaTopic, $attribute, 'delete');
        }
    }

    public function afterDelete()
    {
        if (isset($this->data['Attribute']['event_id'])) {
            if (empty($this->data['Attribute']['deleted'])) {
                $this->__alterAttributeCount($this->data['Attribute']['event_id'], false);
            }
        }
        if (!empty($this->data['Attribute']['id'])) {
            $this->Object->ObjectReference->deleteAll(
                array(
                    'ObjectReference.referenced_type' => 0,
                    'ObjectReference.referenced_id' => $this->data['Attribute']['id'],
                ),
                false
            );
            if ($this->data['Attribute']['type'] === 'ssdeep') {
                $this->FuzzyCorrelateSsdeep = ClassRegistry::init('FuzzyCorrelateSsdeep');
                $this->FuzzyCorrelateSsdeep->purge(null, $this->data['Attribute']['id']);
            }
        }
    }

    public function beforeValidate($options = array())
    {
        $attribute = &$this->data['Attribute'];
        if (empty($attribute['type'])) {
            $this->validationErrors['type'] = ['No type set.'];
            return false;
        }

        $type = $attribute['type'];
        if (!isset($this->typeDefinitions[$type])) {
            $this->validationErrors['type'] = ['Invalid type.'];
            return false;
        }

        if (is_array($attribute['value'])) {
            $this->validationErrors['value'] = ['Value is an array.'];
            return false;
        }

        if (!empty($attribute['object_id']) && empty($attribute['object_relation'])) {
            $this->validationErrors['object_relation'] = ['Object attribute sent, but no object_relation set.'];
            return false;
        }

        if (!empty($attribute['_encryptionFailed'])) {
            $this->validationErrors['data'] = ['Could not create the encrypted malware sample.'];
            return false;
        }

        $attribute = $this->beforeValidateMassage($attribute);
        // return true, otherwise the object cannot be saved
        return true;
    }

    public function beforeValidateMassage($attribute)
    {
        $type = $attribute['type'];
        // If `value1` or `value2` provided and `value` is empty, merge them into `value` because of validation
        if (empty($attribute['value'])) {
            if (!empty($attribute['value1']) && !empty($attribute['value2'])) {
                $attribute['value'] = "{$attribute['value1']}|{$attribute['value2']}";
            } else if (!empty($attribute['value1'])) {
                $attribute['value'] = $attribute['value1'];
            }
        }

        $attribute['value'] = $this->massageValue($type, $attribute['value']);
        // Run user defined regexp to attribute value
        if (!$this->fast_update) {
            $result = $this->runRegexp($type, $attribute['value']);
            if ($result === false) {
                $this->invalidate('value', 'This value is blocked by a regular expression in the import filters.');
            } else {
                $attribute['value'] = $result;
            }
        }

        if (empty($attribute['comment'])) {
            $attribute['comment'] = "";
        }
        if (!empty($attribute['uuid'])) {
            $attribute['uuid'] = strtolower($attribute['uuid']);
        }
        // generate timestamp if it doesn't exist
        if (empty($attribute['timestamp'])) {
            $attribute['timestamp'] = time();
        }

        // parse first_seen different formats
        if (isset($attribute['first_seen'])) {
            $attribute['first_seen'] = $attribute['first_seen'] === '' ? null : $attribute['first_seen'];
        }
        // parse last_seen different formats
        if (isset($attribute['last_seen'])) {
            $attribute['last_seen'] = $attribute['last_seen'] === '' ? null : $attribute['last_seen'];
        }

        // Set defaults for when some of the mandatory fields don't have defaults
        // These fields all have sane defaults either based on another field, or due to server settings
        if (!isset($attribute['distribution'])) {
            $attribute['distribution'] = $this->defaultDistribution();
        }
        if ($attribute['distribution'] != 4) {
            $attribute['sharing_group_id'] = 0;
        }
        // If category is not provided, assign default category by type
        if (empty($attribute['category'])) {
            $attribute['category'] = $this->typeDefinitions[$type]['default_category'];
        }

        if (!isset($attribute['to_ids'])) {
            $attribute['to_ids'] = $this->typeDefinitions[$type]['to_ids'];
        }

        if ($type === 'attachment') {
            $this->checkAttachmentExtension($attribute);

            // Disable correlation for image attachment filename that often leads to false positive correlation because of
            // generic names
            if (!isset($attribute['disable_correlation']) && $this->isImage($attribute)) {
                $attribute['disable_correlation'] = true;
            }
        }
        return $attribute;
    }

    public function validComposite($fields)
    {
        return $this->compositeValueIsValid($this->data['Attribute']['type'], $fields['value']);
    }

    /**
     * @param string $type
     * @param string $value
     * @return bool
     */
    public function compositeValueIsValid($type, $value)
    {
        if (in_array($type, $this->getCompositeTypes(), true)) {
            if (substr_count($value, '|') !== 1) {
                return false;
            }
        }
        return true;
    }

    public function stringNotControlCharacters($fields)
    {
        return $this->notOnlyControlCharacters($this->data['Attribute']['type'], $this->data['Attribute']['value']);
    }

    /**
     * @param string $type
     * @param string $value
     * @return bool False when the value, or a part of a composite, is only control characters
     */
    public function notOnlyControlCharacters($type, $value)
    {
        if (ctype_cntrl($value)) {
            return false;
        }
        if (in_array($type, $this->getCompositeTypes(), true)) {
            $values = explode('|', $value);
            if (ctype_cntrl($values[0])) {
                return false;
            }
            if (!empty($values[1]) && ctype_cntrl($values[1])) {
                return false;
            }
        }
        return true;
    }

    public function maxTextLength($fields)
    {
        if (strlen($fields['value']) > 65535) {
            return __('The entered string is too long and would get truncated. Please consider adding the data as an attachment instead');
        }
        return true;
    }

    public function validCategory($fields)
    {
        return isset($this->categoryDefinitions[$fields['category']]);
    }

    /**
     * Check if the attribute already exists in the same event.
     *
     * @param array $fields
     * @return bool
     */
    public function valueIsUnique($fields)
    {
        // This is somewhat dangerous, fast_update assumes that you are just updating an existing attribute's
        // non uniqueness modifying fields (first/last seen, comment, tags, timestamp, etc)
        // By ignoring this warning, you are introducing potential duplicates.
        if ($this->fast_update) {
            return true;
        }

        if (!empty($this->data['Attribute']['deleted'])) {
            return true;
        }
        // We escape this rule for objects as we can have the same category/type/value combination in different objects
        if (!empty($this->data['Attribute']['object_relation'])) {
            return true;
        }

        $existingAttribute = $this->findAttributeByValue($this->data['Attribute']);

        return empty($existingAttribute);
    }

    public function validateTypeValue($fields)
    {
        $category = $this->data['Attribute']['category'];
        if (isset($this->categoryDefinitions[$category]['types'])) {
            return in_array($fields['type'], $this->categoryDefinitions[$category]['types'], true);
        }
        return false;
    }

    public function validateAttributeValue($fields)
    {
        $value = $fields['value'];
        return AttributeValidationTool::validate($this->data['Attribute']['type'], $value);
    }

    // check whether the variable is null or datetime
    public function datetimeOrNull($fields)
    {
        $seen = current($fields);
        if ($seen === null) {
            return true;
        }
        return strtotime($seen) !== false;
    }

    public function validateLastSeenValue($fields)
    {
        $ls = $fields['last_seen'];
        if (!isset($this->data['Attribute']['first_seen']) || $ls === null) {
            return true;
        }
        $converted = $this->ISODatetimeToUTC(['Attribute' => [
            'first_seen' => $this->data['Attribute']['first_seen'],
            'last_seen' => $ls
        ]], 'Attribute');
        if ($converted['Attribute']['first_seen'] > $converted['Attribute']['last_seen']) {
            return false;
        }
        return true;
    }

    public function getCompositeTypes()
    {
        static $compositeTypes;

        if ($compositeTypes === null) {
            // build the list of composite Attribute.type dynamically by checking if type contains a |
            // default composite types
            $compositeTypes = array('malware-sample');  // TODO hardcoded composite
            // dynamically generated list
            foreach ($this->typeDefinitions as $type => $foo) {
                if (str_contains($type, '|')) {
                    $compositeTypes[] = $type;
                }
            }
        }
        return $compositeTypes;
    }

    /**
     * @return array
     */
    public function getNonAttachmentTypes()
    {
        $output = [];
        foreach ($this->typeDefinitions as $type => $foo) {
            if ($type === "attachment" || $type === "malware-sample") {
                continue;
            }
            $output[] = $type;
        }
        return $output;
    }

    public function typeIsMalware($type)
    {
        return in_array($type, self::ZIPPED_DEFINITION, true);
    }

    public function typeIsAttachment($type)
    {
        return in_array($type, self::ZIPPED_DEFINITION, true) || in_array($type, self::UPLOAD_DEFINITIONS, true);
    }

    public function getAttachment($attribute)
    {
        return $this->loadAttachmentTool()->getContent($attribute['event_id'], $attribute['id']);
    }

    /**
     * @param array $attribute
     * @param string $path_suffix
     * @return File
     * @throws Exception
     */
    public function getAttachmentFile(array $attribute)
    {
        return $this->loadAttachmentTool()->getFile($attribute['event_id'], $attribute['id']);
    }

    /**
     * @param array $attribute
     * @return bool
     * @throws Exception
     */
    private function saveAttachment(array $attribute)
    {
        if ($attribute['data'] === false) {
            $this->log("Invalid attachment data provided for attribute with ID {$attribute['id']}.");
            return false;
        }
        $result = $this->loadAttachmentTool()->save($attribute['event_id'], $attribute['id'], $attribute['data']);
        if ($result) {
            // Clean thumbnail cache
            if ($this->isImage($attribute) && Configure::read('MISP.thumbnail_in_redis')) {
                $redis = RedisTool::init();
                RedisTool::deleteKeysByPattern($redis, "misp:thumbnail:attribute:{$attribute['id']}:*");
            }
        }
        return $result;
    }

    /**
     * Returns attribute attachment content as base64 encoded string. If file doesn't exists, empty string is returned.
     *
     * @param array $attribute
     * @return string
     */
    public function base64EncodeAttachment(array $attribute)
    {
        try {
            return base64_encode($this->getAttachment($attribute));
        } catch (NotFoundException $e) {
            $this->log($e->getMessage(), LOG_NOTICE);
            return '';
        }
    }

    /**
     * Currently, as image are considered files with JPG (JPEG), PNG, GIF or WEBP extension.
     * @param array $attribute
     * @return bool
     */
    public function isImage(array $attribute)
    {
        return $attribute['type'] === 'attachment' &&
            Validation::extension($attribute['value'], self::IMAGE_EXTENSIONS);
    }

    /**
     * @param array $attribute
     * @return File
     * @throws Exception
     */
    public function getPictureData(array $attribute)
    {
        return $this->loadAttachmentTool()->getFile($attribute['Attribute']['event_id'], $attribute['Attribute']['id']);
    }

    /**
     * @param array $attribute
     * @param string $outputFormat Can be 'png' or 'webp'
     * @param int|null $maxWidth
     * @param int|null $maxHeight
     * @return string|File
     * @throws Exception
     */
    public function getThumbnail(array $attribute, $outputFormat = 'png', $maxWidth = null, $maxHeight = null)
    {
        if (!extension_loaded('gd')) {
            return $this->getPictureData($attribute);
        }

        // Use two times bigger thumbnail for webp to generate hires preview image
        $defaultMaxSize = $outputFormat === 'webp' ? 400 : 200;
        $maxWidth = $maxWidth ?: $defaultMaxSize;
        $maxHeight = $maxHeight ?: $defaultMaxSize;
        $suffix = null;

        if ($maxWidth == $defaultMaxSize && $maxHeight == $defaultMaxSize) {
            $thumbnailInRedis = Configure::read('MISP.thumbnail_in_redis');
            if ($thumbnailInRedis) {
                $redis = RedisTool::init();
                if ($data = $redis->get("misp:thumbnail:attribute:{$attribute['Attribute']['id']}:$outputFormat")) {
                    return $data;
                }
            } else {
                $suffix = $outputFormat === 'png' ? '_thumbnail' : '_thumbnail_' . $outputFormat;
                // Return thumbnail directly if already exists
                try {
                    return $this->loadAttachmentTool()->getFile($attribute['Attribute']['event_id'], $attribute['Attribute']['id'], $suffix);
                } catch (NotFoundException $e) {
                    // pass
                }
            }
        }

        // Thumbnail doesn't exists, we need to generate it
        $imageData = $this->getAttachment($attribute['Attribute']);
        $imageData = $this->loadAttachmentTool()->resizeImage($imageData, $maxWidth, $maxHeight, $outputFormat);

        // Save just when requested default thumbnail size
        if ($maxWidth == $defaultMaxSize && $maxHeight == $defaultMaxSize) {
            if ($thumbnailInRedis) {
                $redis->setex("misp:thumbnail:attribute:{$attribute['Attribute']['id']}:$outputFormat", 3600, $imageData);
            } else {
                $this->loadAttachmentTool()->save($attribute['Attribute']['event_id'], $attribute['Attribute']['id'], $imageData, $suffix);
            }
        }
        return $imageData;
    }

    /**
     * @param array $user
     * @param array $resultArray
     * @throws Exception
     */
    public function fetchRelated(array $user, array &$resultArray)
    {
        if (empty($resultArray)) {
            return;
        }

        $composeTypes = $this->getCompositeTypes();
        $ors = [];
        $terms = [];
        foreach ($resultArray as $key => $result) {
            if (in_array($result['default_type'], $composeTypes, true)) {
                $pieces = explode('|', $result['value']);
                if (in_array($result['default_type'], self::PRIMARY_ONLY_CORRELATING_TYPES, true)) {
                    $or = ['Attribute.value1' => $pieces[0], 'Attribute.value2' => $pieces[0]];
                } else {
                    $or = ['Attribute.value1' => $pieces, 'Attribute.value2' => $pieces];
                }
            } else {
                $or = ['Attribute.value1' => $result['value'], 'Attribute.value2' => $result['value']];
            }
            $ors[$key] = $or;
            array_push($terms, ...(array)$or['Attribute.value1']);
        }
        // One dictionary read for the terms of every row, one for the values found
        $attributeValue = $this->loadAttributeValue();
        $rewriter = $attributeValue->batchRewriter($this->alias, $terms);
        $related = [];
        foreach ($ors as $key => $or) {
            $options = array(
                'conditions' => $rewriter->rewrite([
                    'OR' => $or,
                    'NOT' => [
                        'Attribute.type' => MispAttribute::NON_CORRELATING_TYPES,
                    ],
                    'Attribute.disable_correlation' => 0,
                ]),
                'fields' => ['Attribute.uuid', 'Attribute.type', 'Attribute.category', 'Attribute.value', 'Attribute.comment'],
                'order' => false,
                'limit' => 11,
                'flatten' => 1,
                'contain' => ['AttributeTag' => false],
                'valueText' => false,
            );
            $related[$key] = $this->fetchAttributes($user, $options);
        }
        $attributeValue->attachNested($related);
        foreach ($related as $key => $rows) {
            $resultArray[$key]['related'] = $rows;
        }
    }

    public function ISODatetimeToUTC($data, $alias)
    {
        // convert into utc and micro sec
        if (!empty($data[$alias]['first_seen'])) {
            $d = new DateTime($data[$alias]['first_seen'], new DateTimeZone('GMT'));
            $data[$alias]['first_seen'] = $d->format('Uu');
        }
        if (!empty($data[$alias]['last_seen'])) {
            $d = new DateTime($data[$alias]['last_seen'], new DateTimeZone('GMT'));
            $data[$alias]['last_seen'] = $d->format('Uu');
        }
        return $data;
    }

    /**
     * @param $data
     * @param $alias
     * @return array
     * @deprecated
     */
    public function UTCToISODatetime($data, $alias)
    {
        if (!empty($data[$alias]['first_seen'])) {
            $data[$alias]['first_seen'] = $this->microTimestampToIso($data[$alias]['first_seen']);
        }
        if (!empty($data[$alias]['last_seen'])) {
            $data[$alias]['last_seen'] = $this->microTimestampToIso($data[$alias]['last_seen']);
        }
        return $data;
    }

    /**
     * Tag-only positive filter. OR-ed IN subqueries can't be semi-joined, so
     * a rare tag made the database probe every attribute. When the tags match
     * few attributes, their ids go in as literal lists instead (an index
     * merge); the lists are complete or not used, so both forms match the
     * same rows.
     *
     * @param int[] $tagIds
     * @return array|string
     */
    private function __tagOnlyCondition(array $tagIds)
    {
        $inList = implode(',', $tagIds);
        $subqueries = "(Attribute.id IN (
                SELECT at.attribute_id FROM attribute_tags at WHERE at.tag_id IN ({$inList})
            )
            OR Attribute.event_id IN (
                SELECT et.event_id FROM event_tags et WHERE et.tag_id IN ({$inList})
            ))";

        $budget = self::TAG_FILTER_ID_LIST_LIMIT;
        $events = $this->Event->EventTag->find('all', [
            'recursive' => -1,
            'conditions' => ['EventTag.tag_id' => $tagIds],
            'fields' => ['EventTag.event_id', 'Event.attribute_count'],
            'joins' => [[
                'table' => 'events',
                'alias' => 'Event',
                'type' => 'INNER',
                'conditions' => ['Event.id = EventTag.event_id'],
            ]],
            'limit' => $budget + 1,
        ]);
        $eventIds = [];
        foreach ($events as $event) {
            $eventIds[(int)$event['EventTag']['event_id']] = true;
            // attribute_count only picks the form; at least 1 per row, so a
            // list cut off by the limit always falls back
            $budget -= max(1, (int)$event['Event']['attribute_count']);
            if ($budget < 0) {
                return $subqueries;
            }
        }
        $capped = $this->AttributeTag->query(sprintf(
            'SELECT COUNT(*) AS c FROM (SELECT 1 FROM attribute_tags WHERE tag_id IN (%s) LIMIT %d) AS capped',
            $inList,
            $budget + 1
        ));
        if ((int)$capped[0][0]['c'] > $budget) {
            return $subqueries;
        }
        $attributeIds = $this->AttributeTag->find('column', [
            'conditions' => ['AttributeTag.tag_id' => $tagIds],
            'fields' => ['AttributeTag.attribute_id'],
        ]);

        $or = [];
        if (!empty($attributeIds)) {
            $or[] = ['Attribute.id' => array_values(array_unique(array_map('intval', $attributeIds)))];
        }
        if (!empty($eventIds)) {
            $or[] = ['Attribute.event_id' => array_keys($eventIds)];
        }
        return empty($or) ? ['Attribute.id' => -1] : ['OR' => $or];
    }

    public function set_filter_tags(
        &$params, $conditions, $options
    ) {
        if (
            empty($params['tags']) &&
            empty($params['event_tags'])
        ) {
            return $conditions;
        }

        /** @var Tag $Tag */
        $Tag = ClassRegistry::init('Tag');
        $tag_key = !empty($params['tags'])
            ? 'tags' : 'event_tags';

        $params[$tag_key] = $this->dissectArgs(
            $params[$tag_key]
        );
        $tagArray = [];
        foreach ([0, 1, 2] as $op) {
            $tagArray[$op] = $Tag->fetchTagIdsSimple(
                $params[$tag_key][$op]
            );
            if (
                $op === 2 &&
                count($params[$tag_key][2])
                    !== count($tagArray[2])
            ) {
                $tagArray[2] = [-1];
            }
        }

    //
    // Detect whether the query has selective attribute-
    // level filters. When it does, MySQL narrows the
    // outer scan first and correlated EXISTS probes are
    // cheap. When tags are the sole driver, see
    // __tagOnlyCondition().
    //
    $attributeSelective = false;
    $selectiveFields = [
        'value', 'value1', 'value2', 'type',
        'category', 'object_relation', 'uuid',
        'timestamp', 'attribute_timestamp', 'attribute_created',
        'first_seen', 'last_seen', 'to_ids',
    ];
    foreach ($selectiveFields as $f) {
        if (
            isset($params[$f]) &&
            $params[$f] !== '' &&
            $params[$f] !== false
        ) {
            $attributeSelective = true;
            break;
        }
    }

    //
    // 1) Positive OR-tags: element must have *any* of
    //    these tags (via attribute_tags or event_tags).
    //
    if (!empty($tagArray[0])) {
        if ($tagArray[0][0] === -1) {
            $conditions[] = ['Event.id' => -1];
        } else {
            $posIds = array_map('intval', $tagArray[0]);
            $inPosList = implode(',', $posIds);

            if ($options['scope'] === 'Event') {
                $attributeTagged = $this->Event->visibleAttributeTagSubquery(
                    $options['user'], $posIds
                )[0];
                $conditions['AND'][] =
                    "(Event.id IN (
                        SELECT et.event_id
                        FROM event_tags et
                        WHERE et.tag_id IN ({$inPosList})
                    )
                    OR {$attributeTagged})";
            } elseif ($attributeSelective) {
                // Selective mode: correlated EXISTS
                // probes are cheap when the outer scan
                // is already narrow. Avoids OR of two
                // IN subqueries on different columns
                // which prevents MySQL from using either
                // index efficiently.
                $conditions['AND'][] =
                    "(EXISTS (
                        SELECT 1
                        FROM attribute_tags at_pos
                        WHERE at_pos.attribute_id
                            = Attribute.id
                        AND at_pos.tag_id
                            IN ({$inPosList})
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM event_tags et_pos
                        WHERE et_pos.event_id
                            = Attribute.event_id
                        AND et_pos.tag_id
                            IN ({$inPosList})
                    ))";
            } else {
                $conditions['AND'][] = $this->__tagOnlyCondition($posIds);
            }
        }
    }

    //
    // 2) Negative tags: exclude elements that carry any
    //    of these tags. Uses NOT EXISTS which can
    //    short-circuit on first match and avoids the
    //    NULL-safety issues of NOT IN.
    //
    if (!empty($tagArray[1])) {
        if (
            !(count($tagArray[1]) === 1
                && $tagArray[1][0] === -1)
        ) {
            $negIds = array_map('intval', $tagArray[1]);
            $inNegList = implode(',', $negIds);

            // Event-level negation
            if (
                $options['scope'] === 'all' ||
                $options['scope'] === 'Event'
            ) {
                $evtField = (
                    $options['scope'] === 'Event'
                ) ? 'Event.id' : 'Attribute.event_id';

                $conditions['AND'][] =
                    "NOT EXISTS (
                        SELECT 1
                        FROM event_tags et_neg
                        WHERE et_neg.event_id
                            = {$evtField}
                        AND et_neg.tag_id
                            IN ({$inNegList})
                    )";
            }

            // Attribute-level negation
            if (
                empty($options['skip_neg']) &&
                ($options['scope'] === 'all' ||
                    $options['scope'] === 'Attribute')
            ) {
                $attrField = (
                    $options['scope'] === 'Event'
                ) ? 'Event.id' : 'Attribute.id';

                $conditions['AND'][] =
                    "NOT EXISTS (
                        SELECT 1
                        FROM attribute_tags at_neg
                        WHERE at_neg.attribute_id
                            = {$attrField}
                        AND at_neg.tag_id
                            IN ({$inNegList})
                    )";
            }
        }
    }

    //
    // 3) AND-group tags: must have *each* tag.
    //    Each tag becomes a separate uncorrelated IN
    //    subquery — one index seek per tag rather than
    //    a UNION + derived table per tag.
    //
    if (!empty($tagArray[2])) {
        if ($tagArray[2][0] === -1) {
            $conditions[] = ['Event.id' => -1];
        } else {
            foreach ($tagArray[2] as $t) {
                $t = (int)$t;

                if ($options['scope'] === 'Event') {
                    $conditions['AND'][] =
                        "Event.id IN (
                            SELECT et.event_id
                            FROM event_tags et
                            WHERE et.tag_id = {$t}
                        )";
                } elseif ($attributeSelective) {
                    $conditions['AND'][] =
                        "(EXISTS (
                            SELECT 1
                            FROM attribute_tags at_and
                            WHERE at_and.attribute_id
                                = Attribute.id
                            AND at_and.tag_id = {$t}
                        )
                        OR EXISTS (
                            SELECT 1
                            FROM event_tags et_and
                            WHERE et_and.event_id
                                = Attribute.event_id
                            AND et_and.tag_id = {$t}
                        ))";
                } else {
                    $conditions['AND'][] =
                        "(Attribute.id IN (
                            SELECT at.attribute_id
                            FROM attribute_tags at
                            WHERE at.tag_id = {$t}
                        )
                        OR Attribute.event_id IN (
                            SELECT et.event_id
                            FROM event_tags et
                            WHERE et.tag_id = {$t}
                        ))";
                }
            }
        }
    }

    //
    // 4) Clean up the $params[$tag_key] array for
    //    UI/state
    //
    $params[$tag_key] = [];
    if (!empty($tagArray[0]) && empty($options['pop'])) {
        $params[$tag_key]['OR'] = $tagArray[0];
    }
    if (!empty($tagArray[1])) {
        $params[$tag_key]['NOT'] = $tagArray[1];
    }
    if (
        !empty($tagArray[2]) && empty($options['pop'])
    ) {
        $params[$tag_key]['AND'] = $tagArray[2];
    }
    if (empty($params[$tag_key])) {
        unset($params[$tag_key]);
    }
    return $conditions;
}



    /**
     * @param $jobId
     * @param $eventId
     * @param $attributeId
     * @return void
     * @throws Exception
     * @deprecated Use Correlation::generateCorrelation directly
     */
    public function generateCorrelation($jobId = false, $eventId = false, $attributeId = false)
    {
        $this->Correlation->generateCorrelation($jobId, $eventId, $attributeId);
    }

    /**
     * @param $eventId
     * @return void
     * @deprecated Use Correlation::purgeCorrelations directly
     */
    public function purgeCorrelations($eventId = false)
    {
        $this->Correlation->purgeCorrelations($eventId);
    }

    /**
     * This method is useful if you want to iterate all attributes sorted by ID
     * @param array $conditions
     * @param array $fields
     * @param bool|string $callbacks
     * @param int $chunk_size
     * @return Generator<array>|void
     */
    public function fetchAttributesInChunks(array $conditions = [], array $fields = [], $callbacks = true, $chunk_size = 500)
    {
        $query = [
            'recursive' => -1,
            'conditions' => $conditions,
            'limit' => $chunk_size,
            'order' => ['Attribute.id'],
            'fields' => $fields,
            'callbacks' => $callbacks,
        ];

        while (true) {
            $attributes = $this->find('all', $query);
            foreach ($attributes as $attribute) {
                yield $attribute;
            }
            $count = count($attributes);
            if ($count < $chunk_size) {
                return;
            }
            $lastAttribute = $attributes[$count - 1];
            $query['conditions']['Attribute.id >'] = $lastAttribute['Attribute']['id'];
        }
    }

        /**
     * This method is useful if you want something semi compatible to fetchAttributesInChunks, but with single iterations
     * @param array $conditions
     * @param array $fields
     * @param bool|string $callbacks
     * @param int $chunk_size
     * @param int $last_id
     * @param bool $continue
     * @return array
     */
    public function fetchAttributesInChunksSingle(array $conditions = [], array $fields = [], $callbacks = true, $chunk_size = 500, &$last_id = 0, &$continue = false)
    {
        $conditions['Attribute.id > '] = $last_id;
        $query = [
            'recursive' => -1,
            'conditions' => $conditions,
            'limit' => $chunk_size,
            'order' => ['Attribute.id'],
            'fields' => $fields,
            'callbacks' => $callbacks,
        ];
        $attributes = $this->find('all', $query);
        if (empty($attributes)) {
            $continue = false;
            return [];
        }
        $lastAttribute = $attributes[count($attributes) - 1];
        $last_id = $lastAttribute['Attribute']['id'];
        return $attributes;
    }

    /**
     * @param int|null $eventId
     * @return Generator
     */
    public function reportValidationIssuesAttributes($eventId = null)
    {
        $conditions = array();
        if ($eventId && is_numeric($eventId)) {
            $conditions = array('event_id' => $eventId);
        }

        $attributes = $this->fetchAttributesInChunks($conditions);

        foreach ($attributes as $attribute) {
            $this->set($attribute);
            if (!$this->validates()) {
                $resultErrors = [];
                foreach ($this->validationErrors as $field => $error) {
                    $resultErrors[$field] = ['value' => $attribute['Attribute'][$field], 'error' => $error[0]];
                }
                yield [
                    'id' => $attribute['Attribute']['id'],
                    'error' => $resultErrors,
                    'details' => 'Event ID: [' . $attribute['Attribute']['event_id'] . "] - Category: [" . $attribute['Attribute']['category'] . "] - Type: [" . $attribute['Attribute']['type'] . "] - Value: [" . $attribute['Attribute']['value'] . ']',
                ];
            }
        }
    }

    /**
     * @param bool $dryRun If true, no changes will be made to
     * @param int $chunkSize Changed attributes primed and saved together
     * @return Generator
     * @throws Exception
     */
    public function normalizeIpAddress($dryRun = false, $chunkSize = self::PRIME_CHUNK)
    {
        $attributes = $this->fetchAttributesInChunks([
            'Attribute.type' => ['ip-src', 'ip-dst', 'ip-dst|port', 'ip-src|port', 'domain|ip'],
        ]);

        $changed = [];
        foreach ($attributes as $attribute) {
            $value = $attribute['Attribute']['value'];
            $normalizedValue = AttributeValidationTool::modifyBeforeValidation($attribute['Attribute']['type'], $value);
            if ($value !== $normalizedValue) {
                $attribute['Attribute']['value'] = $normalizedValue;
                $changed[] = ['attribute' => $attribute, 'value' => $value];
                if (count($changed) >= $chunkSize) {
                    foreach ($this->saveNormalizedIps($changed, $dryRun) as $result) {
                        yield $result;
                    }
                    $changed = [];
                }
            }
        }
        foreach ($this->saveNormalizedIps($changed, $dryRun) as $result) {
            yield $result;
        }
    }

    /**
     * @param array $changed ['attribute' => normalized attribute, 'value' => original value]
     * @param bool $dryRun
     * @return Generator
     */
    private function saveNormalizedIps(array $changed, $dryRun)
    {
        $primed = null;
        if (!$dryRun && !empty($changed)) {
            $primed = $this->primeValues(array_column(array_column($changed, 'attribute'), 'Attribute'));
        }
        try {
            foreach ($changed as $item) {
                $attribute = $item['attribute'];
                if (!$dryRun) {
                    $this->save($attribute, true, ['value1', 'value2']);
                }

                yield [
                    'id' => (int) $attribute['Attribute']['id'],
                    'event_id' => (int) $attribute['Attribute']['event_id'],
                    'type' => $attribute['Attribute']['type'],
                    'value' => $item['value'],
                    'normalized_value' => $attribute['Attribute']['value'],
                ];
            }
        } finally {
            if ($primed !== null) {
                $this->releaseValues($primed);
            }
        }
    }

    /**
     * This method takes a string from an argument with several elements (separated by '&&' and negated by '!') and returns 2 arrays
     * array 1 will have all of the non negated terms and array 2 all the negated terms
     *
     * @param string|array $args
     * @return array[]
     */
    public function dissectArgs($args)
    {
        $result = array(0 => array(), 1 => array(), 2 => array());
        if (empty($args)) {
            return $result;
        }
        if (!is_array($args)) {
            $args = explode('&&', $args);
        }
        if (isset($args['OR']) || isset($args['NOT']) || isset($args['AND'])) {
            if (!empty($args['OR'])) {
                $result[0] = $args['OR'];
            }
            if (!empty($args['NOT'])) {
                $result[1] = $args['NOT'];
            }
            if (!empty($args['AND'])) {
                $result[2] = $args['AND'];
            }
        } else {
            foreach ($args as $arg) {
                if (is_string($arg) && $arg[0] === '!') {
                    $result[1][] = substr($arg, 1);
                } else {
                    $result[0][] = $arg;
                }
            }
        }
        return $result;
    }

    /**
     * Condition keeping the attributes that carry (or, with $has false, do
     * not carry) a note, an opinion or a relationship the user can see — the
     * same set the analyst data column counts. $objectType and $uuidField
     * point it at another kind of parent, an object for instance.
     *
     * @param array $user
     * @param bool $has
     * @param string $objectType the analyst data's object_type
     * @param string|null $uuidField column holding that object's uuid
     * @return string
     */
    public function analystDataCondition(array $user, $has, $objectType = 'Attribute', $uuidField = null)
    {
        $sgids = empty($user['Role']['perm_site_admin'])
            ? $this->SharingGroup->authorizedIds($user)
            : null;
        $subQueries = [];
        foreach (['Note', 'Opinion', 'Relationship'] as $type) {
            $Model = ClassRegistry::init($type);
            $typeConditions = [$type . '.object_type' => $objectType];
            if ($sgids !== null) {
                $typeConditions['OR'] = [
                    $type . '.orgc_uuid' => $user['Organisation']['uuid'],
                    $type . '.org_uuid' => $user['Organisation']['uuid'],
                    $type . '.distribution' => [1, 2, 3],
                    'AND' => [
                        $type . '.distribution' => 4,
                        $type . '.sharing_group_id' => $sgids,
                    ],
                ];
            }
            $subQueries[] = $this->subQueryGenerator(
                $Model,
                [
                    'fields' => [$type . '.object_uuid'],
                    'conditions' => $typeConditions,
                ],
                $uuidField ?? $this->alias . '.uuid',
                !$has
            )[0];
        }
        return '(' . implode($has ? ' OR ' : ' AND ', $subQueries) . ')';
    }

    /**
     * Condition keeping the attributes tagged with $tagNames (exact names) or,
     * with $galaxyType, with any cluster of that galaxy.
     *
     * @param array|string|null $tagNames
     * @param string|null $galaxyType
     * @param array|null $eventIds scope of the attribute_tags lookup
     * @return string
     */
    public function tagCondition($tagNames, $galaxyType = null, $eventIds = null)
    {
        $tagConditions = [];
        if (!empty($tagNames)) {
            $tagConditions['Tag.name'] = $tagNames;
        }
        if (!empty($galaxyType)) {
            $tagConditions['Tag.name LIKE'] =
                'misp-galaxy:' . $galaxyType . '="%';
        }
        if ($eventIds !== null) {
            $tagConditions['AttributeTag.event_id'] = $eventIds;
        }
        return $this->subQueryGenerator(
            $this->AttributeTag,
            [
                'fields' => ['AttributeTag.attribute_id'],
                'conditions' => $tagConditions,
                'joins' => [[
                    'table' => 'tags',
                    'alias' => 'Tag',
                    'type' => 'INNER',
                    'conditions' => ['Tag.id = AttributeTag.tag_id'],
                ]],
            ],
            $this->alias . '.id'
        )[0];
    }

    /**
     * Option lists of the attribute indexes' filter pickers, shared by the
     * global index and the event view so both offer the same choices. Tags are
     * searched as you type (tags/pickerSearch), so no list of them is sent.
     *
     * @return array view var name => [value => label], each led by ''
     */
    public function indexFilterOptions()
    {
        $categoryKeys = array_keys($this->categoryDefinitions);
        $typeKeys = array_keys($this->typeDefinitions);
        sort($typeKeys);
        return [
            'categoryOptions' => ['' => '']
                + array_combine($categoryKeys, $categoryKeys),
            'typeOptions' => ['' => ''] + array_combine($typeKeys, $typeKeys),
            'galaxyOptions' => ['' => ''] + ClassRegistry::init('Galaxy')->find('list', [
                'fields' => ['Galaxy.type', 'Galaxy.name'],
                'order' => ['Galaxy.name' => 'ASC'],
            ]),
        ];
    }

    public function buildConditions($user)
    {
        $cacheKey = ($user['Role']['perm_site_admin']
            ? '1' : '0') . '-' . $user['org_id'];
        if (isset($this->aclConditionsCache[$cacheKey])) {
            return $this->aclConditionsCache[$cacheKey];
        }

        $conditions = [];
        if (!$user['Role']['perm_site_admin']) {
            $sgids = $this->SharingGroup
                ->authorizedIds($user);

            // Use direct conditions on the already-joined
            // Event table rather than subqueries. The
            // events table is always joined in
            // fetchAttributes(), so referencing Event.*
            // directly avoids redundant subquery overhead.
            $eventLaxCondition = [
                'Event.distribution IN' => [1, 2, 3],
            ];
            $eventSgCondition = [
                'Event.distribution' => 4,
                'Event.sharing_group_id' => $sgids,
            ];
            if (Configure::read('MISP.unpublishedprivate')) {
                $eventLaxCondition['Event.published'] = 1;
                $eventSgCondition['Event.published'] = 1;
            }
            $conditions = [
                'OR' => [
                    ['Event.org_id' => $user['org_id']],
                    'AND' => [
                        'OR' => [
                            $eventLaxCondition,
                            $eventSgCondition,
                        ],
                        [
                            'OR' => [
                                'Attribute.distribution'
                                    => [1, 2, 3, 5],
                                'AND' => [
                                    'Attribute.distribution'
                                        => 4,
                                    'Attribute.sharing_group_id'
                                        => $sgids,
                                ],
                            ],
                        ],
                        [
                            'OR' => [
                                'Attribute.object_id' => 0,
                                'Object.distribution'
                                    => [1, 2, 3, 5],
                                'AND' => [
                                    'Object.distribution'
                                        => 4,
                                    'Object.sharing_group_id'
                                        => $sgids,
                                ],
                            ],
                        ],
                    ],
                ],
            ];
        }

        $this->aclConditionsCache[$cacheKey] = $conditions;
        return $conditions;
    }

    /**
     * The values that at least one attribute the user can see holds, as
     * value1 or value2, by the rules of fetchAttributes().
     *
     * @param array $user
     * @param array $valueIds
     * @param int $limit Stop once this many are found.
     * @param array|null $reach Only attributes shared at one of these levels,
     *      by their event, their object and themselves (inherit passes)
     * @return int[] in ascending order
     */
    public function visibleValueIds(array $user, array $valueIds, $limit, array $reach = null)
    {
        $valueIds = array_values(array_unique(array_map('intval', $valueIds)));
        sort($valueIds);
        $db = $this->getDataSource();
        $values = $this->loadAttributeValue();
        $conditions = ['Attribute.deleted' => 0];
        $joins = [[
            'table' => 'events',
            'alias' => 'Event',
            'type' => 'INNER',
            'conditions' => ['Event.id = Attribute.event_id'],
        ]];
        if ($reach !== null) {
            $reach = array_values(array_map('intval', $reach));
            $inherit = array_merge($reach, [5]);
            $conditions['AND'][] = [
                'Event.distribution' => $reach,
                'Attribute.distribution' => $inherit,
                'OR' => ['Attribute.object_id' => 0, 'Object.distribution' => $inherit],
            ];
        }
        $acl = $this->buildConditions($user);
        if (!empty($acl) || $reach !== null) {
            if (!empty($acl)) {
                $conditions['AND'][] = $acl;
            }
            $joins[] = [
                'table' => 'objects',
                'alias' => 'Object',
                'type' => 'LEFT',
                'conditions' => ['Object.id = Attribute.object_id'],
            ];
        }
        $exists = [];
        foreach (['value1_id', 'value2_id'] as $column) {
            $exists[] = 'EXISTS (' . $db->buildStatement([
                'fields' => ['1'],
                'table' => $db->fullTableName($this),
                'alias' => 'Attribute',
                'joins' => $joins,
                'conditions' => array_merge($conditions, ["Attribute.$column = AttributeValue.id"]),
                'limit' => null,
                'offset' => null,
                'order' => null,
                'group' => null,
            ], $this) . ')';
        }
        $visible = [];
        // Under 1000: MariaDB turns a longer IN list into a join, and the
        // EXISTS checks into a scan of every attribute
        foreach (array_chunk($valueIds, 500) as $chunk) {
            $sql = sprintf(
                'SELECT %1$s FROM %2$s AS %3$s WHERE %1$s IN (%4$s) AND (%5$s) ORDER BY %1$s',
                $db->name('AttributeValue.id'),
                $db->fullTableName($values, true, false),
                $db->name('AttributeValue'),
                implode(', ', $chunk),
                implode(' OR ', $exists)
            );
            foreach ($db->fetchAll($sql, [], ['cache' => false]) as $row) {
                // Under the table alias on MySQL, under 0 on PostgreSQL
                $visible[] = (int)array_merge(...array_values($row))['id'];
            }
            if (count($visible) >= $limit) {
                break;
            }
        }
        return array_slice($visible, 0, $limit);
    }

    /**
     * buildConditions() for the attributes of one event the user can already
     * see: the event's owner org and site admins see all of them.
     */
    public function buildConditionsInEvent(array $user, $eventOrgId)
    {
        $objectConditions = $this->Object->buildConditionsInEvent($user, $eventOrgId);
        if (empty($objectConditions)) {
            return [];
        }
        $visibleObject = $this->subQueryGenerator($this->Object, [
            'fields' => ['Object.id'],
            'conditions' => ['Object.id = Attribute.object_id', $objectConditions],
        ], 'Attribute.object_id');
        return [
            'AND' => [
                ['OR' => [
                    'Attribute.distribution' => [1, 2, 3, 5],
                    'AND' => [
                        'Attribute.distribution' => 4,
                        'Attribute.sharing_group_id' => $this->SharingGroup->authorizedIds($user),
                    ],
                ]],
                ['OR' => [
                    'Attribute.object_id' => 0,
                    $visibleObject[0],
                ]],
            ],
        ];
    }

    /**
     * Unlike the other fetchers, this one foregoes any ACL checks.
     * the objective is simple: Fetch the given attribute with all related objects needed for the ZMQ output,
     * standardising on this function for fetching the attribute to be passed to Attribute->save()
     * @param int $id
     * @returns array
     */
    public function fetchAttribute($id)
    {
        $attribute = $this->find('first', array(
            'recursive' => -1,
            'order' => [],
            'conditions' => array('Attribute.id' => $id),
            'contain' => array(
                'Event' => array(
                    'Orgc' => array(
                        'fields' => array('Orgc.id', 'Orgc.uuid', 'Orgc.name')
                    ),
                    'fields' => array('Event.id', 'Event.date', 'Event.info', 'Event.uuid', 'Event.published', 'Event.analysis', 'Event.threat_level_id', 'Event.org_id', 'Event.orgc_id', 'Event.distribution', 'Event.sharing_group_id')
                ),
                'AttributeTag' => array(
                    'fields' => ['AttributeTag.tag_id', 'AttributeTag.local'],
                    'Tag' => array('fields' => array('Tag.id', 'Tag.name', 'Tag.colour', 'Tag.exportable'))
                ),
                'Object'
            )
        ));
        if (!empty($attribute)) {
            if (!empty($attribute['AttributeTag'])) {
                foreach ($attribute['AttributeTag'] as $at) {
                    $at['Tag']['local'] = !empty($at['local']);
                    $attribute['Attribute']['Tag'][] = $at['Tag'];
                }
            }
            unset($attribute['AttributeTag']);

            if (empty($attribute['Object']['id'])) {
                unset($attribute['Object']);
            }
        }
        return $attribute;
    }

    /**
     * @param array $user
     * @param array $options
     * @return array
     */
    public function fetchAttributeSimple(array $user, array $options = [])
    {
        $query = [
            'recursive' => -1,
            'conditions' => $this->buildConditions($user),
            'contain' => ['Event', 'Object'], // by default include Event and Object, because it is required for conditions
        ];
        if (isset($options['conditions'])) {
            $query['conditions']['AND'][] = $options['conditions'];
        }
        if (isset($options['fields'])) {
            $query['fields'] = $options['fields'];
        }
        if (isset($options['contain'])) {
            $query['contain'] = $options['contain'];
        }
        return $this->find('first', $query);
    }

    /**
     * Fetches attributes that $user can see.
     *
     * @param array $user
     * @param array $options
     * @return array
     */
    public function fetchAttributesSimple(array $user, array $options = array())
    {
        $params = array(
            'conditions' => $this->buildConditions($user),
            'fields' => array(),
            'contain' => ['Event', 'Object'], // by default include Event and Object, because it is required for conditions
        );
        if (isset($options['conditions'])) {
            $params['conditions']['AND'][] = $options['conditions'];
        }
        if (isset($options['fields'])) {
            $params['fields'] = $options['fields'];
        }
        if (isset($options['contain'])) {
            $params['contain'] = $options['contain'];
        }
        $query = array(
            'conditions' => $params['conditions'],
            'recursive' => -1,
            'fields' => $params['fields'],
            'contain' => $params['contain'],
            'order' => false,
        );
        // Optional and guarded: a caller that passes none of these
        // reaches the same unordered, unbounded query it always did.
        foreach (array('order', 'limit', 'page') as $key) {
            if (isset($options[$key])) {
                $query[$key] = $options[$key];
            }
        }
        return $this->find('all', $query);
    }

    /**
     * Live attributes the user may read, shaped as
     * MispObject::fetchGraphObjects() shapes an object's.
     *
     * @param array $user
     * @param array $conditions
     * @return array
     */
    public function fetchGraphAttributes(array $user, array $conditions)
    {
        $conditions['Attribute.deleted'] = 0;
        $rows = $this->fetchAttributesSimple($user, [
            'conditions' => $conditions,
            'contain' => [
                'Event' => ['fields' => ['Event.id', 'Event.org_id']],
                'Object' => ['fields' => ['Object.id']],
                'AttributeTag' => ['Tag'],
            ],
        ]);
        $objectModel = ClassRegistry::init('MispObject');
        $out = [];
        foreach ($rows as $row) {
            $attribute = $row['Attribute'];
            $attribute['AttributeTag'] = $row['AttributeTag'] ?? [];
            $shaped = $objectModel->graphAttributes($user, [$attribute], $row['Event']['org_id'] ?? null);
            $out[] = $shaped[0];
        }
        return $out;
    }

    /**
     * The index to pin a read of some events' live loose attributes to:
     * (event_id, deleted, object_id) once its migration has run, event_id
     * before; null on a driver without index hints. Left alone, the optimiser
     * intersects event_id with object_id, whose 0 range holds every loose
     * attribute of the instance.
     *
     * @return string|null
     */
    public function looseAttributeIndex()
    {
        if (!$this->checkDbSupport('indexHints')) {
            return null;
        }
        if (self::$hasLooseAttributeIndex === null) {
            self::$hasLooseAttributeIndex = $this->getSchemaInspector()->hasNamedIndex('attributes', 'idx_event_deleted_object');
        }
        return self::$hasLooseAttributeIndex ? 'idx_event_deleted_object' : 'event_id';
    }

    /**
     * Method that fetches all attributes for the various exports
     * very flexible, it's basically a replacement for find, with the addition that it restricts access based on user
     * options:
     *  - fields
     *  - contain
     *  - conditions
     *  - order
     *  - group
     *  - count: return the number of matching attributes instead, counted before any
     *    filter that drops rows after the fetch (warninglists, decay, proposals)
     *
     * @param array $user
     * @param array $options
     * @param int|false $result_count If false, count is not fetched
     * @param bool $real_count
     * @param int|false $skipped_item_count Rows read but not returned (warninglists, decay, proposals)
     * @param int $last_read_id Id of the last row read, returned or not
     * @return array|int
     * @throws Exception
     */
        public function fetchAttributes(array $user, array $options = [], &$result_count = false, $real_count = false, &$skipped_item_count = false, &$last_read_id = 0)
        {
            if (!empty($options['list'])) {
                $conditions = $this->buildConditions($user);
                if (!empty($options['conditions'])) {
                    $conditions['AND'][] = $options['conditions'];
                }
                if (!empty($options['event_ids'])) {
                    $data = $this->find('column', [
                        'fields'     => ['event_id'],
                        'conditions' => $conditions,
                        'recursive'  => -1,
                        'contain'    => ['Event', 'Object'],
                        'order'      => false,
                        'group'      => false
                    ]);
                    return array_unique($data);
                }
                return $this->find('list', [
                    'fields'     => ['Attribute.event_id','Attribute.event_id'],
                    'conditions' => $conditions,
                    'recursive'  => -1,
                    'contain'    => ['Event','Object'],
                    'order'      => false
                ]);
            }

            $attrSpecific = [];
            $eventSpecific = [];
            $objectSpecific = [];
            $other = [];

            foreach ($options['conditions'] ?? [] as $k => $v) {
                if (strpos($k, 'Attribute.') === 0) {
                    $attrSpecific[$k] = $v;
                } elseif (strpos($k, 'Event.') === 0) {
                    $eventSpecific[$k] = $v;
                } elseif (strpos($k, 'Object.') === 0) {
                    $objectSpecific[$k] = $v;
                } else {
                    $other[$k] = $v;
                }
            }
        
            $aclConditions = $this->buildConditions($user);
            $conditions = ['AND' => []];


            // reworked filter pipeline, nudging mariadb/mysql optimizers to be a bit less stupid

            // 1. Deletion status - still not convinced by this one, but let's try. May move this further down the line, perhaps after 2.
            if (isset($options['deleted']) && $options['deleted'] === 'only') {
                $conditions['AND'][] = ['Attribute.deleted' => 1];
                if (!$user['Role']['perm_sync']) {
                    // soft-deleted data is only shown to the event owner, as in fetchEvent()
                    $conditions['AND'][] = ['Event.org_id' => $user['org_id']];
                }
            } elseif (!$user['Role']['perm_sync'] || empty($options['deleted'])) {
                $conditions['AND'][] = ['Attribute.deleted' => 0];
            }

            // 2. Attribute conditions
            if (!empty($attrSpecific)) {
                $conditions['AND'][] = $attrSpecific;
            }

            // 3. Flatten attributes added
            if (empty($options['flatten'])) {
                $conditions['AND'][] = ['Attribute.object_id' => 0];
            }


            // 4. Object-specific conditions, closest parent filter to 2., but rarely used (until we properly document the object filters at least...)
            if (!empty($objectSpecific)) {
                $conditions['AND'][] = $objectSpecific;
            }

            // 5. Event conditions
            if (!empty($eventSpecific)) {
                $conditions['AND'][] = $eventSpecific;
            }

            // 6. ACL - this one isn't very selective, we don't want this to be the driving filter.
            // With that said, there might be edge cases with a user specifically looking for data related to a sharing group....
            $conditions['AND'][] = $aclConditions;

            // 7. Everything else
            if (!empty($other)) {
                foreach ($other as $k => $v) {
                    $conditions['AND'][] = [$k => $v];
                }
            }

            $flags = [
                'withAttachments','includeSightings','includeCorrelations',
                'includeContext','includeEventTags','includeWarninglistHits',
                'enforceWarninglist','includeDecayScore','decayingModel',
                'includeAttributeUuid','includeEventUuid','includeGalaxy',
                'includeProposals','allow_proposal_blocking'
            ];
                foreach ($flags as $f) {
                if (!isset($options[$f])) {
                    $options[$f] = false;
                }
            }

            if (!isset($options['modelOverrides'])) {
                $options['modelOverrides'] = [];
            }
            
            if (isset($options['score'])) {
                $options['modelOverrides']['threshold'] = $options['score'];
            }
            if (!empty($options['excludeDecayed'])) {
                $options['includeDecayScore'] = true;
            }
            if (!empty($options['includeDecayScore'])) {
                $options['includeEventTags'] = true;
            }

            $default_fields = [
                'Attribute.*',
                'Event.id','Event.info','Event.org_id','Event.orgc_id','Event.uuid','Event.user_id','Event.threat_level_id', 'Event.distribution', 'Event.analysis', 'Event.date', 'Event.timestamp',
                'Object.id','Object.distribution','Object.sharing_group_id', 'Object.timestamp'
            ];
            if (!empty($options['fields']) && is_array($options['fields'])) {
                $fields = array_merge($default_fields, $options['fields']);
            } else {
                $fields = $default_fields;
            }
            $sgids     = $this->SharingGroup->authorizedIds($user);
            $params = [
                'fields'     => $fields,
                'conditions' => $conditions,
                'recursive'  => -1,
                'contain'    => ['AttributeTag'],
                'joins'      => [
                    [
                        'table'      => 'events',
                        'alias'      => 'Event',
                        // Remove this for now, seems to hurt more than it helps 
                        //'type'       => $this->checkDbSupport('straightJoin') ? 'STRAIGHT' : 'LEFT',
                        'conditions' => ['Event.id = Attribute.event_id']
                    ],
                    [
                        'table'      => 'objects',
                        'alias'      => 'Object',
                        'type'       => 'LEFT',
                        'conditions' => ['Object.id = Attribute.object_id']
                    ],
                ]
            ];

            if (array_key_exists('group',$options)) $params['group']  = $options['group'] ?: false;

            if ( 
                (!empty($options['includeProposals']))
                || (!empty($options['allow_proposal_blocking'])
                    && Configure::read('MISP.proposals_block_attributes'))
            ) {
                $this->bindModel([
                    'hasMany' => [
                        'ShadowAttribute' => [
                            'className'  => 'ShadowAttribute',
                            'foreignKey' => 'old_id',
                            'conditions' => ['ShadowAttribute.deleted' => 0],
                            'fields'     => [
                                'id','old_id','event_id','type','category','value1_id','value2_id',
                                'to_ids','uuid','org_id','event_org_id','comment','timestamp',
                                'proposal_to_delete','disable_correlation'
                            ]
                        ]
                    ]
                ], false);
            
                $params['contain'] = ['ShadowAttribute'];
            }
        
            if (isset($options['page']))   $params['page']   = $options['page'];
            if (isset($options['limit']))  $params['limit']  = $options['limit'];
            if (isset($options['offset'])) $params['offset'] = $options['offset'];
            // False leaves the value ids for the caller to fill in, with those of other fetches
            if (isset($options['valueText'])) $params['valueText'] = $options['valueText'];
        
            if (!empty($options['order'])) {
                $params['order'] = $this->findOrder(
                    $options['order'],
                    'Attribute',
                    [
                        'Attribute' => ['id','event_id','object_id','type','category','value','distribution','timestamp','object_relation'],
                        'Event'     => ['publish_timestamp']
                    ]
                );
            } else {
                $params['order'] = [];
            }

            $loop = empty($params['limit']);
            if ($loop) {
                $params['limit'] = 50000;
                $params['page']  = 1;
            }
            // Resolved once for the count and every page
            $params['conditions'] = $this->loadAttributeValue()->rewriteConditions($params['conditions'], $this->alias);

            if (!empty($options['count'])) {
                unset($params['limit'], $params['page'], $params['offset']);
                return $this->find('count', $params);
            }
            if ($result_count !== false && $real_count) {
                $cnt = $params;
                unset($cnt['limit'], $cnt['page']);
                $result_count = $this->find('count', $cnt);
                if ($result_count === 0) {
                    return [];
                }
            }

            if (($options['enforceWarninglist'] || $options['includeWarninglistHits']) && !isset($this->Warninglist)) {
                $this->Warninglist = ClassRegistry::init('Warninglist');
            }

            if (!empty($options['includeSightings']) && !isset($this->Sighting)) {
                $this->Sighting = ClassRegistry::init('Sighting');
            }
            
            if (!empty($options['includeCorrelations']) && !isset($this->Correlation)) {
                $this->Correlation = ClassRegistry::init('Correlation');
            }
            
        
            $all    = [];
            $skipped = 0;
            $eventTags = [];
            $threat_levels = $this->Event->ThreatLevel->find('all', [
                'fields' => ['id', 'name'],
                'recursive' => -1
            ]);

            do {
                $batch = $this->find('all', $params);
                if (empty($batch)) {
                    break;
                }
                $last_read_id = $batch[count($batch) - 1]['Attribute']['id'];
                if ($real_count !== true) {
                    $result_count += count($batch);
                }
        
                if (!empty($options['includeContext'])) {
                    $eventIds = [];
                    foreach ($batch as $r) {
                        $eventIds[$r['Attribute']['event_id']] = true;
                    }
                    $eventsById = $this->__fetchEventsForAttributeContext(
                        $user,
                        array_keys($eventIds),
                        !empty($options['includeAllTags'])
                    );
                    unset($eventIds);
                }

                $this->attachTagsToAttributes($batch, $options);

                if (!empty($options['includeSightings'])) {
                    // Fetch sightings for the whole batch at once instead of two queries per attribute.
                    // Conditions are built from the raw joined Event fields, before the context substitution below.
                    $sightingsByAttributeId = $this->Sighting->attachToAttributes($batch, $user);
                }
                if (!empty($options['includeCorrelations'])) {
                    $relatedByAttributeId = $this->relatedAttributesOf($user, $sgids, $batch);
                }

                // per-attribute pipeline
                foreach ($batch as $attr) {
                    if (!empty($options['includeContext'])) {
                        $attr['Event'] = $eventsById[$attr['Attribute']['event_id']];
                    }
                    foreach (['Org' => 'org_id', 'Orgc' => 'orgc_id'] as $event_org_field => $org_field) {
                        if (empty($this->orgs_cache[$attr['Event'][$org_field]])) {
                            $this->orgs_cache[$attr['Event'][$org_field]] = $this->Event->Org->find('first', [
                                'conditions' => ['Org.id' => $attr['Event'][$org_field]],
                                'fields' => ['id', 'name', 'uuid'],
                                'recursive' => -1
                            ]);
                        }
                        $attr['Event'][$event_org_field] = $this->orgs_cache[$attr['Event'][$org_field]]['Org'];
                    }
                    $attr['Event']['ThreatLevel'] = $threat_levels[$attr['Event']['threat_level_id']]['ThreatLevel'] ?? '';
                    if (!empty($options['includeSightings'])) {
                        $attr['Attribute']['Sighting'] =
                            $sightingsByAttributeId[$attr['Attribute']['id']] ?? [];
                    }
                    if (!empty($options['includeCorrelations'])) {
                        $attr['Attribute']['RelatedAttribute'] =
                            $relatedByAttributeId[$attr['Attribute']['id']];
                    }
                    if (!empty($options['enforceWarninglist'])
                        && !$this->Warninglist->filterWarninglistAttribute($attr['Attribute'])
                    ) {
                        $skipped++;
                        continue;
                    }
                    if (!empty($options['includeEventTags'])) {
                        $attr = $this->__attachEventTagsToAttributes($eventTags, $attr, $options);
                    }
                    if (!empty($options['includeWarninglistHits'])) {
                        $attr['Attribute'] =
                            $this->Warninglist->checkForWarning($attr['Attribute']);
                    }
                    if (!empty($options['includeAttributeUuid'])
                        || !empty($options['includeEventUuid'])
                    ) {
                        $attr['Attribute']['event_uuid'] = $attr['Event']['uuid'];
                    }
                    if (!empty($options['withAttachments'])
                        && $this->typeIsAttachment($attr['Attribute']['type'])
                    ) {
                        $attr['Attribute']['data'] =
                            $this->base64EncodeAttachment($attr['Attribute']);
                    }
                    if (!empty($options['includeDecayScore'])) {
                        $this->DecayingModel = ClassRegistry::init('DecayingModel');
                        $full = !empty($options['includeFullModel']) ? 1 : 0;
                        if (empty($attr['Attribute']['AttributeTag'])) {
                            $attr['Attribute']['AttributeTag'] =
                                $attr['AttributeTag'] ?? [];
                            $attr['Attribute']['EventTag'] =
                                $attr['EventTag'] ?? [];
                        }
                        $attr['Attribute'] = $this->DecayingModel
                            ->attachScoresToAttribute($user, $attr['Attribute'], $options['decayingModel'], $options['modelOverrides'], $full);
                        unset($attr['Attribute']['AttributeTag'], $attr['Attribute']['EventTag']);
                        if (!empty($options['excludeDecayed']) && isset($attr['Attribute']['decay_score'])) {
                            $allDecayed = true;
                            foreach ($attr['Attribute']['decay_score'] as $ds) {
                                $allDecayed = $allDecayed && $ds['decayed'];
                            }
                            if ($allDecayed) {
                                $skipped++;
                                continue;
                            }
                        }
                    }
                    if (!empty($options['includeGalaxy'])) {
                        $ma = $this->Event->massageTags($user, $attr, 'Attribute');
                        $me = $this->Event->massageTags($user, $attr, 'Event');
                        $ma['Galaxy'] = array_merge_recursive($ma['Galaxy'], $me['Galaxy']);
                        $attr = $ma;
                    }

                    if (!empty($options['allow_proposal_blocking'])
                        && Configure::read('MISP.proposals_block_attributes')
                        && $this->__blockAttributeViaProposal($attr)
                    ) {
                        $skipped++;
                        continue;
                    }
                    $all[] = $attr;
                }
                // exit batching if done
                if ($loop && count($batch) < $params['limit']) {
                    break;
                }
                if ($loop) {
                    $params['page']++;
                }
            } while ($loop);
        
            $skipped_item_count = $skipped;
            return $all;
        }

    /**
     * The correlations of each attribute in a batch, by attribute id, with
     * the related values read from the dictionary at once rather than per
     * attribute.
     *
     * @param array $user
     * @param array $sgids
     * @param array $batch Rows as find('all') returns them.
     * @param array $fields The related attributes' fields, [] for every column.
     * @return array
     */
    public function relatedAttributesOf(array $user, array $sgids, array $batch, array $fields = self::RELATED_FIELDS)
    {
        $related = [];
        foreach ($batch as $row) {
            $related[$row['Attribute']['id']] =
                $this->Correlation->getRelatedAttributes($user, $sgids, $row['Attribute'], $fields, true, false);
        }
        // The value keys a find with these fields fills: every column brings all three
        $keys = empty($fields) ? null : array_values(array_intersect(['value1', 'value2', 'value'], $fields));
        $this->loadAttributeValue()->attachNested($related, $keys);
        return $related;
    }

    /**
     * @param array $user
     * @param array $eventIds
     * @param bool $includeAllTags
     * @return array
     * @throws Exception
     */
    private function __fetchEventsForAttributeContext(array $user, array $eventIds, $includeAllTags)
    {
        if (empty($eventIds)) {
            return [];
        }
        $events = $this->Event->fetchEvent($user, [
            'eventid' => $eventIds,
            'metadata' => true,
            'sgReferenceOnly' => true,
            'includeEventCorrelations' => false,
            'includeAllTags' => $includeAllTags,
        ]);
        $eventFields = ['id', 'orgc_id', 'org_id', 'date', 'threat_level_id', 'info', 'published', 'uuid', 'analysis', 'timestamp', 'distribution', 'publish_timestamp', 'sharing_group_id', 'extends_uuid'];
        $tagFields = ['id', 'name', 'colour', 'numerical_value'];

        $eventsById = [];
        // Reformat to required format
        foreach ($events as $event) {
            $newEvent = [];
            foreach ($eventFields as $eventField) {
                $newEvent[$eventField] = $event['Event'][$eventField];
            }
            $tags = [];
            foreach ($event['EventTag'] as $et) {
                $tag = ['local' => $et['local']];
                foreach ($tagFields as $tagField) {
                    $tag[$tagField] = $et['Tag'][$tagField];
                }
                $tags[] = $tag;
            }
            $newEvent['Tag'] = $tags;
            $newEvent['Orgc'] = $event['Orgc'];
            $eventsById[$newEvent['id']] = $newEvent;
        }
        return $eventsById;
    }

    /**
     * Options:
     *  - includeAllTags - if true, include also exportable tags
     *
     * @param array $attributes
     * @param array $options
     */
    public function attachTagsToAttributes(array &$attributes, array $options)
    {
        $tagIdsToFetch = [];
        foreach ($attributes as $attribute) {
            if (!empty($attribute['AttributeTag'])) {
                foreach ($attribute['AttributeTag'] as $at) {
                    $tagIdsToFetch[$at['tag_id']] = true;
                }
            }
        }

        if (empty($tagIdsToFetch)) {
            return;
        }

        $conditions = ['Tag.id' => array_keys($tagIdsToFetch)];
        unset($tagIdsToFetch);
        if (empty($options['includeAllTags'])) {
            $conditions['Tag.exportable'] = 1;
        }

        $tags = $this->AttributeTag->Tag->find('all', [
            'conditions' => $conditions,
            'fields' => ['id', 'name', 'colour', 'numerical_value', 'is_galaxy'],
            'recursive' => -1,
        ]);
        $tags = array_column(array_column($tags, 'Tag'), null, 'id');
        foreach ($attributes as $k => $attribute) {
            $tagCulled = false;
            foreach ($attribute['AttributeTag'] as $k2 => $at) {
                if (!isset($tags[$at['tag_id']])) {
                    unset($attributes[$k]['AttributeTag'][$k2]);
                    $tagCulled = true;
                } else {
                    $tag = $tags[$at['tag_id']];
                    $tag['local'] = $at['local'];
                    $attributes[$k]['AttributeTag'][$k2]['Tag'] = $tag;
                }
            }
            if ($tagCulled) {
                $attributes[$k]['AttributeTag'] = array_values($attributes[$k]['AttributeTag']);
            }
        }
    }

    /**
     * @param array $eventTags
     * @param array $attribute
     * @param array $options
     * @return array
     */
    private function __attachEventTagsToAttributes(&$eventTags, $attribute, $options)
    {
        $eventId = $attribute['Event']['id'];
        if (!isset($eventTags[$eventId])) {
            $tagConditions = array('EventTag.event_id' => $eventId);
            if (empty($options['includeAllTags'])) {
                $tagConditions['Tag.exportable'] = 1;
            }
            $temp = $this->Event->EventTag->find('all', array(
                'recursive' => -1,
                'contain' => ['Tag' => ['fields' => ['id', 'name', 'colour', 'numerical_value']]],
                'conditions' => $tagConditions,
            ));
            if (empty($temp)) {
                $eventTags[$eventId] = [];
            } else {
                foreach ($temp as $tag) {
                    $tag['Tag']['inherited'] = true;
                    $tag['EventTag']['Tag'] = $tag['Tag'];
                    $eventTags[$eventId][] = $tag['EventTag'];
                }
            }
        }
        $attribute['EventTag'] = $eventTags[$eventId];
        return $attribute;
    }

    /**
     * This method will update attribute and object timestamp and unpublish event
     * @param int|array $attribute
     * @return bool
     * @throws Exception
     */
    public function touch($attribute)
    {
        if (!isset($attribute['Attribute'])) {
            if (!is_numeric($attribute)) {
                throw new InvalidArgumentException("Attribute must be array or ID.");
            }
            $attribute = $this->find('first', [
                'conditions' => ['Attribute.id' => $attribute],
                'recursive' => -1,
            ]);
            if (empty($attribute)) {
                throw new NotFoundException("Attribute not found.");
            }
        }

        // If attribute array contains event, reuse it for event unpublishing
        $event = isset($attribute['Event']) ? $attribute : $attribute['Attribute']['event_id'];

        $timestamp = time();
        $attribute['Attribute']['timestamp'] = $timestamp;
        $saveSuccess = $this->save($attribute['Attribute'], ['fieldList' => ['timestamp'], 'skipAuditLog' => true]);
        if ($saveSuccess && $attribute['Attribute']['object_id'] != 0) {
            $saveSuccess = $this->Object->updateTimestamp($attribute['Attribute']['object_id'], $timestamp);
        }
        if ($saveSuccess) {
            $saveSuccess = $this->Event->unpublishEvent($event, false, $timestamp);
        }
        return $saveSuccess;
    }

    public function attachTagsToAttributeAndTouch($attribute_id, $event_id, array $options, array $user, array &$tagAttached=[])
    {
        $tags = $options['tags'];
        $local = $options['local'];
        $relationship = $options['relationship_type'];
        $touchAttribute = false;
        $success = false;
        $capturedTags = [];
        foreach ($tags as $tag_name) {
            $nothingToChange = false;
            $tag_id = $this->Event->captureTagWithCache(
                [
                    'name' => $tag_name,
                ],
                $user,
                $capturedTags
            );
            $saveSuccess = $this->AttributeTag->attachTagToAttribute($attribute_id, $event_id, $tag_id, $local, $relationship, $nothingToChange);
            if ($saveSuccess) {
                $tagAttached[] = $tag_name;
            }
            $success = $success || !empty($saveSuccess);
            $touchAttribute = $touchAttribute || !$nothingToChange;
        }
        if ($touchAttribute) {
            return $this->touch($attribute_id);
        }
        return $success;
    }

    public function detachTagsFromAttributeAndTouch($attribute_id, $event_id, array $options, array &$tagDetached=[])
    {
        $tags = $options['tags'];
        $local = $options['local'];
        $touchAttribute = false;
        $success = false;
        foreach ($tags as $tag_name) {
            $nothingToChange = false;
            $tag_id = $this->AttributeTag->Tag->lookupTagIdFromName($tag_name);
            if ($tag_id == -1) {
                $success = $success || true;
                continue;
            }
            $saveSuccess = $this->AttributeTag->detachTagFromAttribute($attribute_id, $event_id, $tag_id, $local, $nothingToChange);
            $success = $success || !empty($saveSuccess);
            if ($saveSuccess) {
                $tagDetached[] = $tag_name;
            }
            $touchAttribute = $touchAttribute || !$nothingToChange;
        }
        if ($touchAttribute) {
            return $this->touch($attribute_id);
        }
        return $success;
    }

    private function __blockAttributeViaProposal($attribute)
    {
        if (!empty($attribute['ShadowAttribute'])) {
            foreach ($attribute['ShadowAttribute'] as $sa) {
                if ($sa['value'] === $attribute['Attribute']['value'] &&
                    $sa['type'] === $attribute['Attribute']['type'] &&
                    $sa['category'] === $attribute['Attribute']['category'] &&
                    ($sa['to_ids'] == 0 || $sa['to_ids'] == '') &&
                    $attribute['Attribute']['to_ids'] == 1
                ) {
                    return true;
                }
            }
        }
        return false;
    }

    // Method gets and converts the contents of a file passed along as a base64 encoded string with the original filename into a zip archive
    // The zip archive is then passed back as a base64 encoded string along with the md5 hash and a flag whether the transaction was successful
    // The archive is password protected using the "infected" password
    // The contents of the archive will be the actual sample, named <md5> and the original filename in a text file named <md5>.filename.txt
    public function handleMaliciousBase64($event_id, $original_filename, $base64, $hash_types, $proposal = false)
    {
        if (!is_numeric($event_id)) {
            throw new Exception(__('Something went wrong. Received a non-numeric event ID while trying to create a zip archive of an uploaded malware sample.'));
        }

        $content = base64_decode($base64);

        $attachmentTool = $this->loadAttachmentTool();
        $hashes = $attachmentTool->computeHashes($content, $hash_types);
        try {
            $encrypted = $attachmentTool->encrypt($original_filename, $content, $hashes['md5']);
        } catch (Exception $e) {
            $this->logException("Could not create encrypted malware sample.", $e);
            return array('success' => false);
        }

        $result = array_merge(array('data' => base64_encode($encrypted), 'success' => true), $hashes);
        return $result;
    }

    /**
     * @param string $originalFilename
     * @param string $content
     * @param array $hashTypes
     * @return array
     */
    /**
     * Thin public wrapper around handleMaliciousRaw() so that the attachment object
     * builder (and any other caller outside the model) can obtain the encrypt+zip
     * payload without reaching into private methods.
     *
     * @param string   $filename
     * @param string   $content
     * @param string[] $hashTypes
     * @return array  ['success' => bool, 'data_raw' => string|null, 'md5' => ..., 'sha1' => ..., ...]
     */
    public function encryptForMalwareSample($filename, $content, array $hashTypes = ['md5', 'sha1', 'sha256'])
    {
        return $this->handleMaliciousRaw($filename, $content, $hashTypes);
    }

    private function handleMaliciousRaw($originalFilename, $content, array $hashTypes)
    {
        $attachmentTool = $this->loadAttachmentTool();
        $hashes = $attachmentTool->computeHashes($content, $hashTypes);
        try {
            $encrypted = $attachmentTool->encrypt($originalFilename, $content, $hashes['md5']);
        } catch (Exception $e) {
            $this->logException("Could not create encrypted malware sample.", $e);
            return ['success' => false];
        }

        $hashes['success'] = true;
        $hashes['data_raw'] = $encrypted;
        return $hashes;
    }

    /**
     * @return bool Return true if at least one advanced extraction tool is available
     */
    public function isAdvancedExtractionAvailable()
    {
        try {
            $types = $this->loadAttachmentTool()->checkAdvancedExtractionStatus();
        } catch (Exception $e) {
            return false;
        }

        foreach ($types as $type => $missing) {
            if ($missing === false) {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns which advanced-extraction tools are available. Keys are tool names
     * (pymisp, lief, pydeep, magic) and values are booleans (true = installed).
     * Empty array when the helper script itself can't be executed.
     *
     * @return array<string,bool>
     */
    public function advancedExtractionTools()
    {
        try {
            $types = $this->loadAttachmentTool()->checkAdvancedExtractionStatus();
        } catch (Exception $e) {
            return [];
        }
        $out = [];
        foreach ($types as $tool => $missing) {
            // The helper returns `false` to indicate the tool is NOT missing.
            $out[$tool] = ($missing === false);
        }
        return $out;
    }

    /**
     * Public wrapper around the advanced extraction helper script so that callers
     * outside the model (e.g. the attachment object builder) can invoke LIEF-backed
     * enrichment the same way the simple/advanced malware flow does.
     *
     * @param string $filePath
     * @return array  The JSON-decoded response from generate_file_objects.py.
     * @throws Exception
     */
    public function runAdvancedExtraction($filePath)
    {
        return $this->loadAttachmentTool()->advancedExtraction($filePath);
    }

    public function resolveHashType($hash)
    {
        $validTypes = [];
        $length = strlen($hash);
        foreach (self::FILE_HASH_TYPES as $type => $hashLength) {
            if ($length === $hashLength && ctype_xdigit($hash)) {
                $validTypes[] = $type;
            }
        }
        return $validTypes;
    }

    /**
     * @param array $attribute
     * @param bool $context
     * @return array|true
     */
    public function validateAttribute(array $attribute, $context = true)
    {
        $this->set($attribute);
        if (!$context) {
            unset($this->validate['event_id']);
            unset($this->validate['value']['uniqueValue']);
            unset($this->validate['uuid']['unique']);
        }
        if ($this->validates()) {
            return true;
        } else {
            return $this->validationErrors;
        }
    }

    public function restore($id, $user)
    {
        $this->id = $id;
        if (!$this->exists()) {
            return 'Attribute doesn\'t exist, or you lack the permission to edit it.';
        }
        $attribute = $this->find('first', array('conditions' => array('Attribute.id' => $id), 'recursive' => -1, 'contain' => array('Event')));
        if (!$user['Role']['perm_site_admin']) {
            if (!($attribute['Event']['orgc_id'] == $user['org_id'] && (($user['Role']['perm_modify'] && $attribute['Event']['user_id'] == $user['id']) || $user['Role']['perm_modify_org']))) {
                return 'Attribute doesn\'t exist, or you lack the permission to edit it.';
            }
        }
        unset($attribute['Attribute']['timestamp']);
        $attribute['Attribute']['deleted'] = 0;
        $date = new DateTime();
        $attribute['Attribute']['timestamp'] = $date->getTimestamp();
        if ($this->save($attribute['Attribute'])) {
            $attribute['Event']['published'] = 0;
            $attribute['Event']['timestamp'] = $date->getTimestamp();
            $this->Event->save($attribute['Event']);
            $this->__alterAttributeCount($attribute['Event']['id']);
            return true;
        } else {
            return 'Could not save changes.';
        }
    }

    public function saveAttributes($attributes, $user)
    {
        $defaultDistribution = $this->defaultDistribution();
        $saveResult = true;
        $primed = $this->primeValues($attributes);
        try {
            foreach ($attributes as $attribute) {
                if (!empty($attribute['encrypt']) && $attribute['encrypt']) {
                    $attribute = $this->onDemandEncrypt($attribute);
                }
                if (!isset($attribute['distribution'])) {
                    $attribute['distribution'] = $defaultDistribution;
                }
                unset($attribute['Attachment'], $attribute[$this->alias]);
                $this->create();
                $currentSave = $this->save($attribute);
                $saveResult = $saveResult && $currentSave;
                if ($currentSave) {
                    $attribute['id'] = $this->id;
                    $this->AttributeTag->handleAttributeTags($user, $attribute, $attribute['event_id'], $capture=true);
                }
            }
        } finally {
            $this->releaseValues($primed);
        }
        return $saveResult;
    }

    /**
     * @param array $attribute
     * @return array
     */
    public function onDemandEncrypt(array $attribute)
    {
        if (str_contains($attribute['value'], '|')) {
            $temp = explode('|', $attribute['value']);
            $attribute['value'] = $temp[0];
        }

        $content = base64_decode($attribute['data']);
        if ($content === false) {
            $this->log("Invalid attachment data provided for attribute with ID {$attribute['id']}.");
            return $attribute;
        }

        $result = $this->handleMaliciousRaw($attribute['value'], $content, array('md5'));
        unset($attribute['data']);
        if (!$result['success']) {
            $attribute['_encryptionFailed'] = true;
            return $attribute;
        }
        $attribute['data_raw'] = $result['data_raw'];
        $attribute['value'] = $attribute['value'] . '|' . $result['md5'];
        return $attribute;
    }

    public function setTimestampConditions($timestamp, $conditions, $scope = 'Event.timestamp', $returnRaw = false)
    {
        if (is_array($timestamp)) {
            if (count($timestamp) !== 2) {
                throw new InvalidArgumentException('Invalid date specification, must be string or array with two elements');
            }

            $timestamp[0] = $this->resolveTimeDelta($timestamp[0]);
            $timestamp[1] = $this->resolveTimeDelta($timestamp[1]);
            if ($timestamp[0] > $timestamp[1]) {
                $temp = $timestamp[0];
                $timestamp[0] = $timestamp[1];
                $timestamp[1] = $temp;
            }
            if ($timestamp[0] != 0) {
                $conditions['AND'][] = array($scope . ' >=' => $timestamp[0]);
            }
            $conditions['AND'][] = array($scope . ' <=' => $timestamp[1]);
        } else {
            $timestamp = $this->resolveTimeDelta($timestamp);
            if ($timestamp !== 0) {
                $conditions['AND'][] = array($scope . ' >=' => $timestamp);
            }
        }
        if ($returnRaw) {
            return $timestamp;
        }
        return $conditions;
    }

    public function setTimestampSeenConditions($timestamp, $conditions, $scope = 'Attribute.first_seen', $returnRaw = false)
    {
        if (is_array($timestamp)) {
            $timestamp[0] = intval($this->resolveTimeDelta($timestamp[0])) * 1000000; // seen in stored in micro-seconds in the DB
            $timestamp[1] = intval($this->resolveTimeDelta($timestamp[1])) * 1000000; // seen in stored in micro-seconds in the DB
            if ($timestamp[0] > $timestamp[1]) {
                $temp = $timestamp[0];
                $timestamp[0] = $timestamp[1];
                $timestamp[1] = $temp;
            }
            $conditions['AND'][] = array($scope . ' >=' => $timestamp[0]);
            $conditions['AND'][] = array($scope . ' <=' => $timestamp[1]);
        } else {
            $timestamp = intval($this->resolveTimeDelta($timestamp)) * 1000000; // seen in stored in micro-seconds in the DB
            if ($scope == 'Attribute.first_seen' || $scope == 'Object.first_seen') {
                $conditions['AND'][] = array($scope . ' >=' => $timestamp);
            } else {
                $conditions['AND'][] = array($scope . ' <=' => $timestamp);
            }
        }
        if ($returnRaw) {
            return $timestamp;
        }
        return $conditions;
    }

    public function fetchDistributionData($user)
    {
        $initialDistribution = $this->defaultDistribution();
        $sgs = $this->SharingGroup->fetchAllAuthorised($user, 'name', 1);
        $distributionLevels = $this->distributionLevels;
        if (empty($sgs)) {
            unset($distributionLevels[4]);
        }
        return array('sgs' => $sgs, 'levels' => $distributionLevels, 'initial' => $initialDistribution);
    }

    /**
     * Dispatch an uploaded attachment to the object-template handler that matches the selected pool + UUID.
     * Returns a normalized payload of the shape:
     *   ['Attribute' => [], 'Object' => [], 'ObjectReference' => []]
     *
     * @param string      $pool          'malicious' | 'non_malicious'
     * @param string|null $templateUuid  Curated template UUID; null or '' for the non-malicious flat-attachment sentinel.
     * @param int         $eventId
     * @param array       $attributeSettings  Posted Attribute fields.
     * @param string      $filename
     * @param File        $tmpfile
     * @return array
     * @throws InvalidArgumentException  When the pool/UUID pair is not in the curated list or has no handler yet.
     */
    public function buildAttachmentPayload($pool, $templateUuid, $eventId, array $attributeSettings, $filename, $tmpfile)
    {
        App::uses('AttachmentObjectBuilder', 'Tools');
        return (new AttachmentObjectBuilder($this))->build($pool, $templateUuid, $eventId, $attributeSettings, $filename, $tmpfile);
    }

    public function simpleAddMalwareSample($event_id, $attribute_settings, $filename, $tmpfile)
    {
        $attributes = array(
            'malware-sample' => array('type' => 'malware-sample', 'category' => '', 'to_ids' => 1, 'disable_correlation' => 0, 'object_relation' => 'malware-sample'),
            'filename' => array('type' => 'filename', 'category' => '', 'to_ids' => 0, 'disable_correlation' => 0, 'object_relation' => 'filename'),
            'md5' => array('type' => 'md5', 'category' => '', 'to_ids' => 1, 'disable_correlation' => 0, 'object_relation' => 'md5'),
            'sha1' => array('type' => 'sha1', 'category' => '', 'to_ids' => 1, 'disable_correlation' => 0, 'object_relation' => 'sha1'),
            'sha256' => array('type' => 'sha256', 'category' => '', 'to_ids' => 1, 'disable_correlation' => 0, 'object_relation' => 'sha256'),
            'size-in-bytes' => array('type' => 'size-in-bytes', 'category' => 'Other', 'to_ids' => 0, 'disable_correlation' => 1, 'object_relation' => 'size-in-bytes')
        );
        $hashes = array('md5', 'sha1', 'sha256');
        $current = $this->Object->ObjectTemplate->find('first', array(
            'fields' => array('MAX(version) AS version', 'uuid'),
            'conditions' => array('uuid' => '688c46fb-5edb-40a3-8273-1af7923e2215'),
            'recursive' => -1,
            'group' => array('uuid')
        ));
        if (!empty($current)) {
            $object_template = $this->Object->ObjectTemplate->find('first', array(
                'conditions' => array(
                    'ObjectTemplate.uuid' => '688c46fb-5edb-40a3-8273-1af7923e2215',
                    'ObjectTemplate.version' => $current[0]['version']
                ),
                'recursive' => -1
            ));
        }
        if (empty($object_template)) {
            $object_template = array(
                'ObjectTemplate' => array(
                    'meta-category' => 'file',
                    'name' => 'file',
                    'uuid' => '688c46fb-5edb-40a3-8273-1af7923e2215',
                    'version' => 1,
                    'description' => 'File object describing a file with meta-information'
                )
            );
        }
        $object = array(
            'distribution' => $attribute_settings['distribution'],
            'sharing_group_id' => isset($attribute_settings['sharing_group_id']) ? $attribute_settings['sharing_group_id'] : 0,
            'meta-category' => $object_template['ObjectTemplate']['meta-category'],
            'name' => $object_template['ObjectTemplate']['name'],
            'template_version' => $object_template['ObjectTemplate']['version'],
            'description' => $object_template['ObjectTemplate']['description'],
            'template_uuid' => $object_template['ObjectTemplate']['uuid'],
            'event_id' => $event_id,
            'comment' => !empty($attribute_settings['comment']) ? $attribute_settings['comment'] : ''
        );
        $result = $this->handleMaliciousRaw($filename, $tmpfile->read(), $hashes);
        if (!$result['success']) {
            return false;
        }
        foreach ($attributes as $k => $v) {
            $attribute = array(
                'distribution' => 5,
                'category' => empty($v['category']) ? $attribute_settings['category'] : $v['category'],
                'type' => $v['type'],
                'to_ids' => $v['to_ids'],
                'disable_correlation' => $v['disable_correlation'],
                'object_id' => $this->Object->id,
                'event_id' => $event_id,
                'object_relation' => $v['object_relation']
            );
            if ($k === 'malware-sample') {
                $attribute['value'] = $filename . '|' . $result['md5'];
                $attribute['data_raw'] = $result['data_raw'];
            } elseif ($k === 'size-in-bytes') {
                $attribute['value'] = $tmpfile->size();
            } elseif ($k === 'filename') {
                $attribute['value'] = $filename;
            } else {
                $attribute['value'] = $result[$v['type']];
            }
            $object['Attribute'][] = $attribute;
        }
        return array('Object' => array($object));
    }

    public function advancedAddMalwareSample($event_id, $attribute_settings, $filename, $tmpfile)
    {
        try {
            $result = $this->loadAttachmentTool()->advancedExtraction($tmpfile->path);
        } catch (Exception $e) {
            $this->logException("Could not finish advanced extraction", $e);
            return $this->simpleAddMalwareSample($event_id, $attribute_settings, $filename, $tmpfile);
        }

        if (isset($result['objects'])) {
            $result['Object'] = $result['objects'];
            unset($result['objects']);
        }
        if (isset($result['references'])) {
            $result['ObjectReference'] = $result['references'];
            unset($result['references']);
        }
        foreach ($result['Object'] as $k => $object) {
            $result['Object'][$k]['distribution'] = $attribute_settings['distribution'];
            $result['Object'][$k]['sharing_group_id'] = isset($attribute_settings['sharing_group_id']) ? $attribute_settings['sharing_group_id'] : 0;
            if (!empty($result['Object'][$k]['Attribute'])) {
                foreach ($result['Object'][$k]['Attribute'] as $k2 => $attribute) {
                    if ($attribute['value'] == $tmpfile->name) {
                        $result['Object'][$k]['Attribute'][$k2]['value'] = $filename;
                    }
                }
            }
        }

        return $result;
    }

    // gets an attribute, saves it
    // handles encryption, attaching to event/object, logging of issues, tag capturing
    public function captureAttribute($attribute, $eventId, $user, $objectId = false, $log = false, $parentEvent = false, &$validationErrors = false, $params = array())
    {
        $attribute['event_id'] = $eventId;
        $attribute['object_id'] = $objectId ?: 0;
        $attribute['object_relation'] = !empty($objectId) ? $attribute['object_relation'] : null;
        if (!isset($attribute['to_ids'])) {
            $attribute['to_ids'] = $this->typeDefinitions[$attribute['type']]['to_ids'];
        }
        $attribute['to_ids'] = $attribute['to_ids'] ? 1 : 0;
        $attribute['disable_correlation'] = empty($attribute['disable_correlation']) ? 0 : 1;
        unset($attribute['id']);
        if (isset($attribute['base64'])) {
            $attribute['data'] = $attribute['base64'];
        }
        if (!empty($attribute['enforceWarninglist']) || !empty($params['enforceWarninglist'])) {
            $this->Warninglist = ClassRegistry::init('Warninglist');
            if (!$this->Warninglist->filterWarninglistAttribute($attribute)) {
                $this->validationErrors['warninglist'] = 'Attribute could not be saved as it trips over a warninglist and enforceWarninglist is enforced.';
                $validationErrors = $this->validationErrors['warninglist'];
                $this->logDropped($user, $attribute);
                return $attribute;
            }
        }
        if (isset($attribute['encrypt'])) {
            $attribute = $this->onDemandEncrypt($attribute);
        }
        $this->create();
        if (!isset($attribute['distribution'])) {
            $attribute['distribution'] = $this->defaultDistribution();
        }
        $breakOnDuplicate = true;
        if (isset($params['breakOnDuplicate'])) {
            $breakOnDuplicate = (bool)$params['breakOnDuplicate'];
        }
        $params = array(
            'fieldList' => self::CAPTURE_FIELDS,
        );
        if (!empty($parentEvent)) {
            $params['parentEvent'] = $parentEvent;
        }
        if (!empty($attribute['SharingGroup'])) {
            $attribute['sharing_group_id'] = $this->SharingGroup->captureSG($attribute['SharingGroup'], $user);
        } elseif (!empty($attribute['sharing_group_id'])) {
            $sharingGroupId = $this->SharingGroup->authorisedIdFromInput($user, $attribute['sharing_group_id']);
            if ($sharingGroupId === false) {
                unset($attribute['sharing_group_id']);
            } else {
                $attribute['sharing_group_id'] = $sharingGroupId;
            }
        }
        // if breakOnDuplicate=false, try to find the existing attribute by value and set the id and uuid
        if ($breakOnDuplicate === false) {
            unset($this->validate['value']['uniqueValue']);
            // Look the value up as the save will store it
            $lookup = ['value' => $this->shapedValue($attribute)] + $attribute;
            $existingAttribute = $lookup['value'] === null ? [] : $this->findAttributeByValue($lookup);
            if (!empty($existingAttribute)) {
                $attribute['id'] = $existingAttribute['Attribute']['id'];
                $attribute['uuid'] = $existingAttribute['Attribute']['uuid'];
                $this->id = $attribute['id'];
            }
        }
        $savedAttribute = $this->save(['Attribute' => $attribute], $params);
        if (!$savedAttribute) {
            $this->logDropped($user, $attribute);
        } else {
            $mayTag = Tag::userCanAttachTags($user);
            if ($mayTag && !empty($attribute['AttributeTag']) && is_array($attribute['AttributeTag'])) {
                $toSave = [];
                foreach ($attribute['AttributeTag'] as $at) {
                    $tagId = isset($at['tag_id']) ? $this->AttributeTag->tagIdFromInput($at['tag_id']) : false;
                    if ($tagId === false) {
                        continue;
                    }
                    unset($at['id'], $at[$this->AttributeTag->alias]);
                    $at['tag_id'] = $tagId;
                    $at['attribute_id'] = $this->id;
                    $at['event_id'] = $eventId;
                    $toSave[] = $at;
                }
                $attachable = $this->AttributeTag->Tag->attachableTagIdsForUser($user, array_column($toSave, 'tag_id'));
                $toSave = array_values(array_filter($toSave, function ($at) use ($attachable) {
                    return isset($attachable[$at['tag_id']]);
                }));
                if (!empty($toSave)) {
                    if (!$this->AttributeTag->saveMany($toSave, ['validate' => true])) {
                        $this->log("Could not save tags when capturing attribute with ID {$this->id}.", LOG_WARNING);
                    } else if (!empty($this->AttributeTag->validationErrors)) {
                        $this->log("Could not save some tags when capturing attribute with ID {$this->id}: " . json_encode($this->AttributeTag->validationErrors), LOG_WARNING);
                    }
                }
            }
            if ($mayTag && isset($attribute['Tag'])) {
                if (!empty($attribute['Tag']['name'])) {
                    $attribute['Tag'] = array($attribute['Tag']);
                }
                foreach ($attribute['Tag'] as $tag) {
                    $tag_id = $this->AttributeTag->Tag->captureTag($tag, $user);
                    if ($tag_id) {
                        // NEW: Check if the relationship already exists to prevent duplication
                        $existingAssociation = $this->AttributeTag->find('count', array(
                            'conditions' => array(
                                'attribute_id' => $this->id,
                                'tag_id' => $tag_id
                            ),
                            'recursive' => -1
                        ));

                        if ($existingAssociation === 0) {
                            $this->AttributeTag->create();
                            $at = [
                                'attribute_id' => $this->id,
                                'event_id' => $eventId,
                                'tag_id' => $tag_id,
                                'local' => !empty($tag['local']) ? $tag['local'] : 0,
                                'relationship_type' => empty($tag['relationship_type']) ? null : $tag['relationship_type']
                            ];
                            $this->AttributeTag->save($at);
                        }
                    }
                }
            }
            if (!empty($attribute['Sighting'])) {
                $this->Sighting->captureSightings($attribute['Sighting'], $this->id, $eventId, $user);
            }
            $this->Event->captureAnalystData($user, $attribute, 'Attribute', $savedAttribute['Attribute']['uuid']);
        }
        if (!empty($this->validationErrors)) {
            $validationErrors = $this->validationErrors;
        }
        return $attribute;
    }

    public function editAttribute($attribute, array $event, $user, $objectId, $log = false, $force = false, &$nothingToChange = false, $server = null)
    {
        if ($this->fast_update) {
            $this->Behaviors->unload('SysLogLogable.SysLogLogable');
        }
        $eventId = $event['Event']['id'];
        $attribute['event_id'] = $eventId;
        $attribute['object_id'] = $objectId;
        if (isset($attribute['encrypt'])) {
            $attribute = $this->onDemandEncrypt($attribute);
        }
        $attribute['_materialChange'] = false;
        unset($attribute['id']);
        if (isset($attribute['uuid'])) {
            $existingAttribute = $this->find('first', array(
                'conditions' => array('Attribute.uuid' => $attribute['uuid']),
                'recursive' => -1,
            ));
            if (!empty($existingAttribute)) {
                if ($existingAttribute['Attribute']['event_id'] != $eventId || $existingAttribute['Attribute']['object_id'] != $objectId) {
                    $change = 'An attribute was blocked from being saved due to a duplicate UUID. The uuid in question is: ' . $attribute['uuid'] . '. This can also be due to the same attribute (or an attribute with the same UUID) existing in a different event / object)';
                    $this->loadLog()->createLogEntry($user, 'edit', 'Attribute', 0, 'Duplicate UUID found in attribute', $change);
                    return true;
                }
                // If a field is not set in the request, just reuse the old value
                $recoverFields = array('value', 'to_ids', 'distribution', 'category', 'type', 'comment', 'sharing_group_id', 'object_id', 'object_relation', 'first_seen', 'last_seen');
                foreach ($recoverFields as $rF) {
                    if (!isset($attribute[$rF])) {
                        $attribute[$rF] = $existingAttribute['Attribute'][$rF];
                    }
                }
                $attribute['id'] = $existingAttribute['Attribute']['id'];
                // Check if the attribute's timestamp is bigger than the one that already exists.
                // If yes, it means that it's newer, so insert it. If no, it means that it's the same attribute or older - don't insert it, insert the old attribute.
                // Alternatively, we could unset this attribute from the request, but that could lead with issues if we decide that we want to start deleting attributes that don't exist in a pushed event.
                if (isset($attribute['timestamp'])) {
                    if (!$force && $attribute['timestamp'] <= $existingAttribute['Attribute']['timestamp']) {
                        $nothingToChange = true;
                        return true;
                    }
                } else {
                    $attribute['timestamp'] = time();
                }
                foreach (['value','type','distribution','sharing_group_id'] as $relevantField) {
                    if (isset($attribute[$relevantField]) && $existingAttribute['Attribute'][$relevantField] !== $attribute[$relevantField]) {
                        $attribute['_materialChange'] = true;
                    }
                }
            } else {
                $attribute['_materialChange'] = true;
                $this->create();
            }
        } else {
            $attribute['uuid'] = CakeText::uuid();
            $attribute['_materialChange'] = true;
            $this->create();
        }
        $attribute['event_id'] = $eventId;
        if (isset($attribute['distribution']) && $attribute['distribution'] == 4) {
            if (!empty($attribute['SharingGroup'])) {
                $attribute['sharing_group_id'] = $this->SharingGroup->captureSG($attribute['SharingGroup'], $user);
            } elseif (!empty($attribute['sharing_group_id'])) {
                $sharingGroupId = $this->SharingGroup->authorisedIdFromInput($user, $attribute['sharing_group_id']);
                if ($sharingGroupId === false) {
                    unset($attribute['sharing_group_id']);
                } else {
                    $attribute['sharing_group_id'] = $sharingGroupId;
                }
            }
            if (empty($attribute['sharing_group_id'])) {
                $attribute_short = (isset($attribute['category']) ? $attribute['category'] : 'N/A') . '/' . (isset($attribute['type']) ? $attribute['type'] : 'N/A') . ' ' . (isset($attribute['value']) ? $attribute['value'] : 'N/A');
                $this->loadLog()->createLogEntry($user, 'edit', 'Attribute', 0,
                    'Attribute dropped due to invalid sharing group for Event ' . $eventId . ' failed: ' . $attribute_short,
                    'Validation errors: ' . json_encode($this->validationErrors) . ' Full Attribute: ' . json_encode($attribute)
                );
                return true;
            }
        } else if (!isset($attribute['distribution'])) {
            $attribute['distribution'] = $this->defaultDistribution();
        }

        // This is somewhat dangerous, fast_update assumes that you are just updating an existing attribute's
        // non uniqueness modifying fields (first/last seen, comment, tags, timestamp, etc)
        // By ignoring this warning, you are introducing potential duplicates.
        if ($this->fast_update) {
            $saveOptions['skipAuditLog'] = true;
        }
        return $attribute;
    }

    public function editAttributeBulk($attributes, $event, $user, $server = null)
    {
        $fieldList = self::EDITABLE_FIELDS;
        $addableFieldList = array('event_id', 'type', 'uuid', 'object_id', 'object_relation');
        $fieldList = array_merge($fieldList, $addableFieldList);
        $saveOptions = [
            'fieldList' => $fieldList,
            'parentEvent' => $event,
            'atomic' => true,
            'validate' => 'only'
        ];

        // run the before validation massage at this point so we can skip validation in round 2
        foreach ($attributes as $k => $attribute) {
            unset($attribute[$this->alias]);
            $attributes[$k] = $this->beforeValidateMassage($attribute);
        }

        // validation only so we can cull the problematic attributes
        $this->saveAll($attributes, $saveOptions);
        if (!empty($this->validationErrors)) {
            foreach ($this->validationErrors as $key => $validationError) {
                $this->logDropped($user, $attributes[$key], 'edit', $validationError);
                unset($this->updateLookupTable[$attributes[$key]['uuid']]);
                unset($attributes[$key]);
            }
        }
        $saveOptions['validate'] = false;
        // actual save, though we still need to validate in order for the beforeValidate massaging scripts to fire.
        if (!empty($attributes)) {
            $primed = $this->primeValues($attributes, true);
            try {
                $this->saveMany($attributes, $saveOptions);
            } finally {
                $this->releaseValues($primed);
            }
        }
        return $this->editAttributePostProcessing($attributes, $event, $user, $server);
    }

    public function editAttributePostProcessing($attributes, $event, $user, $server)
    {
        $eventId = $event['Event']['id'];
        $tagActions = [];
        foreach ($attributes as $attribute) {
            if (!isset($this->updateLookupTable[$attribute['uuid']])) {
                continue;
            }
            $attributeId = $this->updateLookupTable[$attribute['uuid']];
            if (!empty($attribute['Sighting'])) {
                $this->Sighting->captureSightings($attribute['Sighting'], $attributeId, $eventId, $user);
            }
            $this->Event->captureAnalystData($user, $attribute, 'Attribute', $attribute['uuid']);
            if ($user['Role']['perm_tagger']) {
                /*
                    We should unwrap the line below and remove the server option in the future once we have tag soft-delete
                    A solution to still keep the behavior for previous instance could be to not soft-delete the Tag if the remote instance
                    has a version below x
                */
                if (
                    (isset($server) && isset($server['Server']['remove_missing_tags']) && $server['Server']['remove_missing_tags']) ||
                    ($user['Role']['perm_sync'] && !empty($user['Role']['perm_sync_authoritative']))
                ) {
                    $existingGlobalTags = $this->AttributeTag->find('all', [
                        'recursive' => -1,
                        'conditions' => [
                            'attribute_id' => $attributeId,
                            'local' => 0,
                        ],
                        'contain' => array(
                            'Tag' => array('fields' => array('Tag.id', 'Tag.name'))
                        )
                    ]);
                    $this->AttributeTag->pruneOutdatedAttributeTagsFromSync(isset($attribute['Tag']) ? $attribute['Tag'] : array(), $existingGlobalTags);
                }
                $tag_id_store = [];
                if (isset($attribute['Tag'])) {
                    foreach ($attribute['Tag'] as $tag) {
                        if (empty($tag_id_store[$tag['name']])) {
                            $tag_id = $this->AttributeTag->Tag->captureTag($tag, $user);
                            if ($tag_id) {
                                $tag_id_store[$tag['name']] = $tag_id;
                            }
                        } else {
                            $tag_id = $tag_id_store[$tag['name']];
                        }
                        if ($tag_id) {
                            $tag['id'] = $tag_id;
                            // fix the IDs here
                            $tag_result = $this->AttributeTag->handleAttributeTag($attributeId, $attribute['event_id'], $tag, true);
                            if (isset($tag_result['attach'])) {
                                $tagActions['attach'][$attributeId . '-' . $tag_id] = $tag_result['attach'];
                            } else if(isset($tag_result['detach'])) {
                                $tagActions['detach'][] = $tag_result['detach'];
                            }
                        } else {
                            // If we couldn't attach the tag it is most likely because we couldn't create it - which could have many reasons
                            // However, if a tag couldn't be added, it could also be that the user is a tagger but not a tag editor
                            // In which case if no matching tag is found, no tag ID is returned. Logging these is pointless as it is the correct behaviour.
                            if ($user['Role']['perm_tag_editor']) {
                                $this->loadLog()->createLogEntry($user, 'edit', 'Attribute', $attributeId, 'Failed create or attach Tag ' . $tag['name'] . ' to the attribute.');
                            }
                        }
                    }
                }
            }
        }
        if (!empty($tagActions['attach'])) {
            foreach ($tagActions['attach'] as $k => $attach) {
                $existingAssociation = $this->AttributeTag->find('first', [
                    'conditions' => [
                        'tag_id' => $attach['tag_id'],
                        'attribute_id' => $attach['attribute_id']
                    ],
                    'recursive' => -1
                ]);
                if (!empty($existingAssociation)) {
                    $attach['id'] = $existingAssociation['AttributeTag']['id'];
                    if ($attach['local'] == $existingAssociation['AttributeTag']['local'] && $attach['relationship_type'] == $existingAssociation['AttributeTag']['relationship_type']) {
                        unset($tagActions['attach'][$k]);
                    }
                }
            }
            if (!empty($tagActions['attach'])) {
                $this->AttributeTag->saveMany($tagActions['attach']);
            }

        }
        if (!empty($tagActions['detach'])) {
            foreach ($tagActions['detach'] as $detach) {
                $conditions = [
                    'attribute_id' => $detach['attribute_id'],
                    'tag_id' => $detach['tag_id']
                ];
                $this->AttributeTag->deleteAll($conditions, false);
            }
        }
        if ($this->fast_update) {
            // Let's recorrelate the event
            foreach ($attributes as $attribute) {
                if (!empty($attribute['_materialChange'])) {
                    $this->Correlation->generateCorrelation(false, $event['Event']['id'], $attributeId);
                }
            }
            // Instead of incrementing / decrementing the event
            $attribute_count = $this->find('count', [
                'conditions' => [
                    'Attribute.event_id' => $event['Event']['id'],
                    'Attribute.deleted' => 0
                ],
                'recursive' => -1
            ]);
            $temp_event = [
                'id' => $event['Event']['id'],
                'attribute_count' => $attribute_count
            ];
            $this->Event->save($temp_event);
            $this->__alterAttributeCount($event['Event']['id']);
        }
        return true;
    }


    /**
     * @param int $id Attribute ID
     * @param array $user
     * @param bool $hard
     * @return bool
     * @throws Exception
     */
    public function deleteAttribute($id, array $user, $hard = false)
    {
        $attribute = $this->find('first', [
            'conditions' => ['Attribute.id' => $id],
            'contain' => ['Event'],
            'recursive' => -1,
        ]);
        if (empty($attribute)) {
            throw new NotFoundException(__('Invalid attribute'));
        }

        // check for permissions
        if (!$user['Role']['perm_site_admin']) {
            if ($attribute['Event']['locked']) {
                if ($user['org_id'] != $attribute['Event']['org_id'] || !$user['Role']['perm_sync']) {
                    throw new ForbiddenException(__('You do not have permission to do that.'));
                }
            } else {
                if ($user['org_id'] != $attribute['Event']['orgc_id']) {
                    throw new ForbiddenException(__('You do not have permission to do that.'));
                }
            }
        }
        $this->Event->assertNotProtectedFromSyncUser($user, $attribute);
        if ($hard) {
            $save = $this->delete($id);
        } else {
            if (Configure::read('Security.sanitise_attribute_on_delete')) {
                $attribute['Attribute']['category'] = 'Other';
                $attribute['Attribute']['type'] = 'comment';
                $attribute['Attribute']['value'] = 'deleted';
                $attribute['Attribute']['comment'] = '';
                $attribute['Attribute']['to_ids'] = 0;
            }
            $attribute['Attribute']['deleted'] = 1;
            $attribute['Attribute']['timestamp'] = time();
            $save = $this->save($attribute);
            $object_refs = $this->Object->ObjectReference->find('all', array(
                'conditions' => array(
                    'ObjectReference.referenced_type' => 0,
                    'ObjectReference.referenced_id' => $id,
                ),
                'recursive' => -1
            ));
            foreach ($object_refs as $ref) {
                $ref['ObjectReference']['deleted'] = 1;
                $this->Object->ObjectReference->save($ref);
            }
        }
        // attachment will be deleted with the beforeDelete() function in the Model
        if ($save) {
            // We have just deleted the attribute, let's also check if there are any shadow attributes that were attached to it and delete them
            $this->Event->ShadowAttribute->deleteAll(array('ShadowAttribute.old_id' => $id), false);

            // remove the published flag from the event
            $this->Event->unpublishEvent($attribute);
            return true;
        }
        return false;
    }

    public function attachValidationWarnings($adata)
    {
        if (!$this->__fTool) {
            $this->__fTool = new FinancialTool();
        }
        if (!$this->__fTool->validateRouter($adata['type'], $adata['value'])) {
            $adata['validationIssue'] = true;
        }
        return $adata;
    }

    public function buildFilterConditions(array $user, array &$params, $skipBuildConditions = false)
    {
        // in some cases we'll build the user ACL conditions elsewhere,
        // for example when calling this function via restsearch
        if ($skipBuildConditions) {
            $conditions = [];
        } else {
            $conditions = $this->buildConditions($user);
        }
        if (isset($params['wildcard'])) {
            $temp = array();
            $options = array(
                'filter' => 'wildcard',
                'scope' => 'Attribute',
                'pop' => false,
                'context' => 'Event'
            );
            $conditions['AND'][] = array('OR' => $this->Event->set_filter_wildcard_attributes($params, $temp, $options));
        } else {
            if (isset($params['ignore'])) {
                unset($params['to_ids']);
                unset($params['published']);
            }
            $simple_params = array(
                'Attribute' => array(
                    'sharinggroup' => array('function' => 'set_filter_sharing_group'),
                    'value' => array('function' => 'set_filter_value'),
                    'value_cidr' => array('function' => 'set_filter_value_cidr'),
                    'value_search' => array('function' => 'set_filter_value_search'),
                    'value1' => array('function' => 'set_filter_simple_attribute'),
                    'value2' => array('function' => 'set_filter_simple_attribute'),
                    'category' => array('function' => 'set_filter_simple_attribute'),
                    'type' => array('function' => 'set_filter_type'),
                    'object_relation' => array('function' => 'set_filter_simple_attribute'),
                    'tags' => array('function' => 'set_filter_tags', 'pop' => true),
                    'uuid' => array('function' => 'set_filter_uuid'),
                    'deleted' => array('function' => 'set_filter_deleted'),
                    'timestamp' => array('function' => 'set_filter_timestamp', 'pop' => true),
                    'attribute_timestamp' => array('function' => 'set_filter_timestamp'),
                    'attribute_created' => array('function' => 'set_filter_timestamp'),
                    'first_seen' => array('function' => 'set_filter_seen'),
                    'last_seen' => array('function' => 'set_filter_seen'),
                    'to_ids' => array('function' => 'set_filter_to_ids'),
                    'comment' => array('function' => 'set_filter_comment')
                ),
                'Event' => array(
                    'sharinggroup' => array('function' => 'set_filter_sharing_group'),
                    'eventid' => array('function' => 'set_filter_eventid'),
                    'eventinfo' => array('function' => 'set_filter_eventinfo'),
                    'ignore' => array('function' => 'set_filter_ignore'),
                    'from' => array('function' => 'set_filter_timestamp'),
                    'to' => array('function' => 'set_filter_timestamp'),
                    'date' => array('function' => 'set_filter_date'),
                    'tags' => array('function' => 'set_filter_tags'),
                    'last' => array('function' => 'set_filter_timestamp', 'pop' => true),
                    'timestamp' => array('function' => 'set_filter_timestamp', 'pop' => true),
                    'event_timestamp' => array('function' => 'set_filter_timestamp', 'pop' => true),
                    'publish_timestamp' => array('function' => 'set_filter_timestamp'),
                    'first_publication' => array('function' => 'set_filter_timestamp'),
                    'org' => array('function' => 'set_filter_org'),
                    'published' => array('function' => 'set_filter_published'),
                    'threat_level_id' => array('function' => 'set_filter_threat_level_id')
                ),
                'Object' => array(
                    'object_name' => array('function' => 'set_filter_object_name')
                )
            );
            // Read ahead, the filters below consume them
            $valueFiltered = !empty($params['value']) || !empty($params['value1']) || !empty($params['value2']) || !empty($params['value_search']);
            foreach ($params as $param => $paramData) {
                foreach ($simple_params as $scope => $simple_param_scoped) {
                    if (isset($simple_param_scoped[$param]) && isset($params[$param]) && $params[$param] !== false) {
                        $options = array(
                            'filter' => $param,
                            'scope' => $scope,
                            'pop' => !empty($simple_param_scoped[$param]['pop']),
                            'context' => 'Attribute',
                            'user' => $user
                        );
                        $conditions = $this->Event->{$simple_param_scoped[$param]['function']}($params, $conditions, $options);
                    }
                }
            }
            $eventIds = $valueFiltered ? $this->Event->eventIdBound($params) : null;
            if ($eventIds !== null) {
                // Repeats the eventid condition on the attribute itself, where it bounds a value pattern
                $conditions['AND'][] = ['Attribute.event_id' => $eventIds];
            }
        }
        return $conditions;
    }

    /**
     * @param array $user
     * @param string $returnFormat
     * @param array $filters
     * @param bool $paramsOnly
     * @param int $jobId Not used
     * @param int $elementCounter
     * @param bool $renderView
     * @param array|null $complexQuery the `query` tree, checked and passed only by AppController::restSearch()
     * @return array|TmpFileTool Array when $paramsOnly is true
     * @throws Exception
     */
    public function restSearch(array $user, $returnFormat, $filters, $paramsOnly = false, $jobId = false, &$elementCounter = 0, &$renderView = false, &$skippedElementsCounter = 0, $complexQuery = null)
    {
        // other callers (sightings/add, ...) pass filters straight from the request
        if (isset($filters['query'])) {
            throw new BadRequestException(__('The query parameter is only accepted by the restSearch endpoints.'));
        }
        if (!isset($this->validFormats[$returnFormat][1])) {
            throw new NotFoundException('Invalid output format.');
        }
        $className = $this->validFormats[$returnFormat][1];
        App::uses($className, 'Export');
        $exportTool = new $className();
        if (method_exists($exportTool, 'setDefaultFilters')) {
            $exportTool->setDefaultFilters($filters);
        }
        if (empty($exportTool->non_restrictive_export)) {
            if (!isset($filters['to_ids'])) {
                $filters['to_ids'] = 1;
            }
            if (!isset($filters['published'])) {
                $filters['published'] = 1;
            }
            $filters['allow_proposal_blocking'] = 1;
        }
        if (!empty($filters['quickFilter'])) {
            $filters['searchall'] = $filters['quickFilter'];
            if (!empty($filters['value'])) {
                unset($filters['value']);
            }
        }
        if (!empty($exportTool->renderView)) {
            $renderView = $exportTool->renderView;
        }
        if (isset($filters['searchall'])) {
            if (!empty($filters['value'])) {
                $filters['wildcard'] = $filters['value'];
                unset($filters['value']);
            } else {
                $filters['wildcard'] = $filters['searchall'];
            }
        }
        $subqueryElements = $this->Event->harvestSubqueryElements($filters);
        $filters = $this->Event->addFiltersFromSubqueryElements($filters, $subqueryElements, $user);
        $filters = $this->Event->addFiltersFromUserSettings($user, $filters);
        $conditions = $this->buildFilterConditions($user, $filters, !$paramsOnly);
        if ($complexQuery !== null) {
            App::uses('ComplexQueryTool', 'Tools');
            $complexQueryTool = new ComplexQueryTool($this, ComplexQueryTool::limitsFromConfig());
            if (!empty($filters['order'])) {
                $complexQueryTool->validateOrder($filters['order'], self::REST_SEARCH_ORDER_FIELDS);
            }
            $conditions['AND'][] = $complexQueryTool->conditions($complexQuery);
        }
        $params = array(
            'conditions' => $conditions,
            'fields' => array('Attribute.*', 'Event.org_id', 'Event.distribution', 'Event.publish_timestamp'),
            'withAttachments' => !empty($filters['withAttachments']) ? $filters['withAttachments'] : 0,
            'enforceWarninglist' => !empty($filters['enforceWarninglist']) ? $filters['enforceWarninglist'] : 0,
            'includeAllTags' => !empty($filters['includeAllTags']) ? $filters['includeAllTags'] : 0,
            'flatten' => 1,
            'includeEventUuid' => !empty($filters['includeEventUuid']) ? $filters['includeEventUuid'] : 0,
            'includeEventTags' => !empty($filters['includeEventTags']) ? $filters['includeEventTags'] : 0,
            'includeProposals' => !empty($filters['includeProposals']) ? $filters['includeProposals'] : 0,
            'includeWarninglistHits' => !empty($filters['includeWarninglistHits']) ? $filters['includeWarninglistHits'] : 0,
            'includeContext' => !empty($filters['includeContext']) ? $filters['includeContext'] : 0,
            'includeSightings' => !empty($filters['includeSightings']) ? $filters['includeSightings'] : 0,
            'includeSightingdb' => !empty($filters['includeSightingdb']) ? $filters['includeSightingdb'] : 0,
            'includeCorrelations' => !empty($filters['includeCorrelations']) ? $filters['includeCorrelations'] : 0,
            'includeDecayScore' => !empty($filters['includeDecayScore']) ? $filters['includeDecayScore'] : 0,
            'includeFullModel' => !empty($filters['includeFullModel']) ? $filters['includeFullModel'] : 0,
            'allow_proposal_blocking' => !empty($filters['allow_proposal_blocking']) ? $filters['allow_proposal_blocking'] : 0
        );

        if (!empty($filters['attackGalaxy'])) {
            $params['attackGalaxy'] = $filters['attackGalaxy'];
        }
        if (isset($filters['include_event_uuid'])) {
            $params['includeEventUuid'] = $filters['include_event_uuid'];
        }
        if (isset($filters['limit'])) {
            $params['limit'] = $filters['limit'];
            if (!isset($filters['page'])) {
                // only with a limit: without one, fetchAttributes (paramsOnly callers) loops by page
                if ((int)$filters['limit'] > 0 && isset($filters['offset'])) {
                    $params['offset'] = $this->restSearchOffset($filters, (int)$filters['limit']);
                } else {
                    $filters['page'] = 1;
                }
            }
        }
        if (isset($filters['page'])) {
            $params['page'] = $filters['page'];
        }
        if (!empty($filters['deleted'])) {
            $params['deleted'] = $filters['deleted'];
        }
        if (!empty($filters['excludeDecayed'])) {
            $params['excludeDecayed'] = $filters['excludeDecayed'];
            $params['includeDecayScore'] = 1;
        }
        if (!empty($filters['decayingModel'])) {
            $params['decayingModel'] = $filters['decayingModel'];
        }
        if (!empty($filters['modelOverrides'])) {
            $params['modelOverrides'] = $filters['modelOverrides'];
        }
        if (!empty($filters['score'])) {
            $params['score'] = $filters['score'];
        }
        if (!empty($filters['order'])) {
            $params['order'] = $this->findOrder(
                $filters['order'],
                'Attribute',
                self::REST_SEARCH_ORDER_FIELDS
            );
            // id breaks ties, in the last key's direction so an index ending in id
            // still serves the order. No default order: sorting every page is too slow
            if (!empty($params['order']) && !preg_grep('/^Attribute\.id /', $params['order'])) {
                $params['order'][] = 'Attribute.id ' . explode(' ', end($params['order']))[1];
            }
        }
        if ($paramsOnly) {
            return $params;
        }
        if ($complexQuery !== null && $returnFormat === 'count') {
            // A complex count covers all matches, independent of page and role limit.
            unset($params['limit'], $params['page']);
            // Rows dropped after the fetch can only be counted by walking them
            $dropsRows = !empty($params['enforceWarninglist']) || !empty($params['excludeDecayed'])
                || (!empty($params['allow_proposal_blocking']) && Configure::read('MISP.proposals_block_attributes'));
            if (!$dropsRows) {
                $elementCounter = $this->fetchAttributes($user, ['count' => true] + $params);
                $tmpfile = new TmpFileTool();
                $tmpfile->write((string)$elementCounter);
                return $tmpfile;
            }
        }
        if (method_exists($exportTool, 'modify_params')) {
            $params = $exportTool->modify_params($user, $params);
        }
        $exportToolParams = array(
            'user' => $user,
            'params' => $params,
            'returnFormat' => $returnFormat,
            'scope' => 'Attribute',
            'filters' => $filters
        );
        if (!empty($exportTool->additional_params)) {
            $params = array_merge_recursive(
                $params,
                $exportTool->additional_params
            );
        }

        $tmpfile = new TmpFileTool();
        $tmpfile->write($exportTool->header($exportToolParams));
        $loop = false;
        $memoryInMb = $this->convert_to_memory_limit_to_mb(ini_get('memory_limit'));
        $default_attribute_memory_coefficient = Configure::check('MISP.default_attribute_memory_coefficient') ? Configure::read('MISP.default_attribute_memory_coefficient') : 50;
        $memoryScalingFactor = isset($exportTool->memory_scaling_factor) ? $exportTool->memory_scaling_factor : $default_attribute_memory_coefficient;
        $maxLimit = $memoryInMb * $memoryScalingFactor;
        if (empty($params['limit'])) {
            $params['limit'] = $maxLimit;
            $loop = true;
            $params['page'] = 1;
        } else {
            if (empty($params['page'])) {
                $params['page'] = 1;
            }
        }
        if (empty($exportTool->mock_query_only)) {
            $elementCounter = $this->__iteratedFetch($user, $params, $loop, $tmpfile, $exportTool, $exportToolParams, $maxLimit, $skippedElementsCounter);
        }
        $footer = $exportTool->footer($exportToolParams);
        if ($footer instanceof TmpFileTool) {
            return $footer; // export built the whole file itself
        }
        $tmpfile->write($footer);
        return $tmpfile;
    }

    /**
     * @param array $user
     * @param array $params
     * @param bool $loop If true, data are fetched in loop to keep memory usage low
     * @param TmpFileTool $tmpfile
     * @param object $exportTool
     * @param array $exportToolParams
     * @return int Number of all attributes that matches given conditions
     * @throws Exception
     */
    private function __iteratedFetch(array $user, array $params, $loop, TmpFileTool $tmpfile, $exportTool, array $exportToolParams, $maxLimit = null, &$skippedElementsCounter = 0)
    {
        $separator = $exportTool->separator($exportToolParams);
        $skippedElementsCounter = 0;
        $offset = ($params['limit'] * ($params['page'] - 1));
        // on page 1, $params['offset'] is the offset filter restSearch took, if any
        if ($params['page'] > 1) {
            $params['offset'] = $offset;
        }
        $requestedLimit = $loop ? null : $params['limit'];
        if ($maxLimit < $params['limit']) {
            $params['limit'] = $maxLimit;
            $loop = true;
        }
        unset($params['page']);
        // Resolved once for every page
        $params['conditions'] = $this->loadAttributeValue()->rewriteConditions($params['conditions'], $this->alias);
        // Use cursor-based (ID sliding window) pagination
        // when looping internally and no explicit sort order
        // was requested.  Instead of OFFSET N (which must scan
        // and discard N rows on every page), we filter on
        // Attribute.id > last_seen_id.  This gives O(1) page
        // cost regardless of depth.
        // When the user requested a specific order, fall back
        // to offset pagination to honour their sort.
        $useCursor = $loop && empty($params['order']);
        if ($useCursor) {
            $params['order'] = 'Attribute.id ASC';
        }
        $lastId = 0;
        $totalCount = 0;
        do {
            if ($requestedLimit !== null && ($totalCount + $params['limit']) > $requestedLimit) {
                $params['limit'] = $requestedLimit - $totalCount;
                $loop = false;
            }
            if ($useCursor && $lastId > 0) {
                $params['conditions']['Attribute.id >'] = $lastId;
                unset($params['offset']);
            }
            $incrementTotalBy = $loop ? 0 : 1;
            // Paging decides on the rows read, filtered or not: a batch the
            // filters thinned is not the end, and the cursor skips what they dropped
            $readCount = 0;
            $skippedCount = 0;
            $results = $this->fetchAttributes($user, $params, $readCount, false, $skippedCount, $lastId);
            $totalCount += $readCount;
            $skippedElementsCounter += $skippedCount;
            if ($readCount === 0) {
                break; // nothing found, skip rest
            }
            if ($params['includeSightingdb'] && !empty($results)) {
                $this->Sightingdb = ClassRegistry::init('Sightingdb');
                $results = $this->Sightingdb->attachToAttributes($results, $user);
            }
            foreach ($results as $attribute) {
                $handlerResult = $exportTool->handler($attribute, $exportToolParams);
                if ($handlerResult !== '') {
                    $tmpfile->writeWithSeparator($handlerResult, $separator);
                }
            }
            if ($readCount < $params['limit']) {
                $incrementTotalBy = 0;
                if ($loop) {
                    break; // do not continue if we received fewer results than limit
                }
            }
            if ($requestedLimit !== null && $totalCount >= $requestedLimit) {
                break;
            }
            if (!$useCursor) {
                $params['offset'] = (empty($params['offset']) ? 0 : $params['offset']) + $params['limit'];
            }
        } while ($loop);
        return $totalCount + $incrementTotalBy;
    }

    public function bro($user, $type, $tags = false, $eventId = false, $from = false, $to = false, $last = false, $enforceWarninglist = false, $skipHeader = false)
    {
        App::uses('BroExport', 'Export');
        $export = new BroExport();
        if ($type == 'all') {
            $types = array_keys($export->mispTypes);
        } else {
            $types = array($type);
        }
        $intel = array();
        foreach ($types as $type) {
            //restricting to non-private or same org if the user is not a site-admin.
            $conditions['AND'] = array('Attribute.to_ids' => 1, 'Event.published' => 1);
            if ($from) {
                $conditions['AND']['Event.date >='] = $from;
            }
            if ($to) {
                $conditions['AND']['Event.date <='] = $to;
            }
            if ($last) {
                $conditions['AND']['Event.publish_timestamp >='] = $last;
            }
            if ($eventId !== false) {
                $temp = array();
                $args = $this->dissectArgs($eventId);
                foreach ($args[0] as $accepted) {
                    $temp['OR'][] = array('Event.id' => $accepted);
                }
                $conditions['AND'][] = $temp;
                $temp = array();
                foreach ($args[1] as $rejected) {
                    $temp['AND'][] = array('Event.id !=' => $rejected);
                }
                $conditions['AND'][] = $temp;
            }
            if ($tags !== false) {
                // If we sent any tags along, load the associated tag names for each attribute
                $args = $this->dissectArgs($tags);
                $tagArray = $this->Event->EventTag->fetchEventTagIds($args[0], $args[1]);
                $temp = array();
                foreach ($tagArray[0] as $accepted) {
                    $temp['OR'][] = array('Event.id' => $accepted);
                }
                $conditions['AND'][] = $temp;
                $temp = array();
                foreach ($tagArray[1] as $rejected) {
                    $temp['AND'][] = array('Event.id !=' => $rejected);
                }
                $conditions['AND'][] = $temp;
            }
            $instanceString = 'MISP';
            if (Configure::read('MISP.host_org_id') && Configure::read('MISP.host_org_id') > 0) {
                $this->Event->Orgc->id = Configure::read('MISP.host_org_id');
                if ($this->Event->Orgc->exists()) {
                    $instanceString = $this->Event->Orgc->field('name') . ' MISP';
                }
            }
            $mispTypes = $export->getMispTypes($type);
            foreach ($mispTypes as $mispType) {
                $conditions['AND']['Attribute.type'] = $mispType[0];
                $intel = array_merge($intel, $this->__bro($user, $conditions, $mispType[1], $export, $instanceString, $enforceWarninglist));
            }
        }
        natsort($intel);
        $intel = array_unique($intel);
        if (empty($skipHeader)) {
            array_unshift($intel, $export->header);
        }
        return $intel;
    }

    private function __bro($user, $conditions, $valueField, $export, $instanceString, $enforceWarninglist)
    {
        $attributes = $this->fetchAttributes(
            $user,
            array(
                'conditions' => $conditions, // array of conditions
                'recursive' => -1, // int
                'fields' => array('Attribute.id', 'Attribute.event_id', 'Attribute.type', 'Attribute.category', 'Attribute.comment', 'Attribute.to_ids'),
                'contain' => array('Event' => array('fields' => array('Event.id', 'Event.threat_level_id', 'Event.orgc_id', 'Event.uuid', 'Event.info'))),
                'enforceWarninglist' => $enforceWarninglist,
                'allow_proposal_blocking' => true,
                'flatten' => 1
            )
        );
        $orgs = $this->Event->Orgc->find('list', array(
            'fields' => array('Orgc.id', 'Orgc.name')
        ));
        return $export->export($attributes, $orgs, $valueField, $instanceString);
    }

    private function id_to_uuid($id, $scope = 'Attribute')
    {
        if ($scope === 'Attribute') {
            $result = $this->find('first', array(
                'conditions' => array('Attribute.id' => $id),
                'fields' => array('Attribute.uuid'),
                'recursive' => -1
            ));
            if (!empty($result)) {
                return $result['Attribute']['uuid'];
            }
            return false;
        } else {
            $result = $this->{$scope}->find('first', array(
                'conditions' => array($scope . '.id' => $id),
                'fields' => array($scope . '.uuid', $scope . '.id'),
                'recursive' => -1
            ));
            if (!empty($result)) {
                return $result[$scope]['uuid'];
            }
            return false;
        }
    }

    private function ids_to_uuids($ids, $scope = 'Attribute')
    {
        $uuids = array();
        foreach ($ids as $id) {
            if (Validation::uuid($id)) {
                $uuids[] = $id;
            } else {
                $uuid = $this->id_to_uuid($id, $scope);
                if ($uuid !== false) {
                    $uuids[] = $uuid;
                } else {
                    $uuids[] = $id;
                }
            }
        }
        return $uuids;
    }

    public function set_filter_uuid(&$params, $conditions, $options)
    {
        if (!empty($params['uuid'])) {
            $params['uuid'] = $this->convert_filters($params['uuid']);
            if (!empty($params['uuid']['OR'])) {
                // We don't search for attributes by numeric ID, only events
                $attributeUuids = $params['uuid']['OR'];
                $eventUuids = $this->ids_to_uuids($params['uuid']['OR'], 'Event');
                if ($options['scope'] == 'Attribute') {
                    $subQuery = [
                        'conditions' => ['uuid' => $eventUuids],
                        'fields' => ['id']
                    ];
                    $pre_lookup = $this->Event->find('first', [
                        'conditions' => ['Event.uuid' => $eventUuids],
                        'recursive' => -1,
                        'fields' => ['Event.id']
                    ]);
                    if (empty($pre_lookup)) {
                        $conditions['AND'][] = array(
                            'OR' => array(
                                'Attribute.uuid' => $attributeUuids
                            )
                        );
                    } else {
                        $conditions['AND'][] = array(
                            'OR' => array(
                                $this->subQueryGenerator($this->Event, $subQuery, 'Attribute.event_id'),
                                'Attribute.uuid' => $attributeUuids
                            )
                        );
                    }

                } else {
                    $eventUuids = $this->ids_to_uuids($params['uuid']['OR'], 'Event');
                    // We don't search for attributes by numeric ID, only events
                    $attributeUuids = $params['uuid']['OR'];
                    $conditions['AND'][] = array(
                        'OR' => array(
                            'Event.uuid' => $eventUuids,
                            'Attribute.uuid' => $attributeUuids
                        )
                    );
                }
            }
            if (!empty($params['uuid']['NOT'])) {
                    $attributeUuids = $this->ids_to_uuids($params['uuid']['NOT'], 'Attribute');
                    $eventUuids = $this->ids_to_uuids($params['uuid']['OR'], 'Event');
                if ($options['scope'] == 'Attribute') {
                    $subQuery = [
                        'conditions' => ['uuid' => $eventUuids],
                        'fields' => ['id']
                    ];
                    $conditions['AND'][] = [
                        'NOT' => [
                            $this->subQueryGenerator($this->Event, $subQuery, 'Attribute.event_id'),
                            'Attribute.uuid' =>  $attributeUuids
                        ]
                    ];
                } else {
                    $conditions['AND'][] = array(
                        'NOT' => array(
                            'Event.uuid' => $eventUuids,
                            'Attribute.uuid' =>  $attributeUuids
                        )
                    );
                }
            }
        }
        return $conditions;
    }

    /**
     * @param array $attribute
     */
    public function removeGalaxyClusterTags(array &$attribute)
    {
        $galaxyTagIds = array();
        foreach ($attribute['Galaxy'] as $galaxy) {
            foreach ($galaxy['GalaxyCluster'] as $galaxyCluster) {
                $galaxyTagIds[$galaxyCluster['tag_id']] = true;
            }
        }

        if (empty($galaxyTagIds)) {
            return;
        }

        foreach ($attribute['AttributeTag'] as $k => $attributeTag) {
            $tagId = $attributeTag['Tag']['id'];
            if (isset($galaxyTagIds[$tagId])) {
                unset($attribute['AttributeTag'][$k]);
            }
        }
    }

    public function typeToCategoryMapping()
    {
        $typeCategoryMapping = array();
        foreach ($this->categoryDefinitions as $k => $cat) {
            foreach ($cat['types'] as $type) {
                $typeCategoryMapping[$type][$k] = $k;
            }
        }
        foreach ($typeCategoryMapping as $k => $v) {
            $typeCategoryMapping[$k] = array_values($v);
        }
        return $typeCategoryMapping;
    }

    /**
     * Fetch default distribution from `MISP.default_attribute_distribution` setting. If this setting is not defined,
     * default distribution is `5` (Inherit event)
     * @return int
     */
    public function defaultDistribution()
    {
        static $distribution;
        if ($distribution === null) {
            $distribution = Configure::read('MISP.default_attribute_distribution');
            if ($distribution === null || $distribution === 'event') {
                $distribution = 5;
            }
        }
        return $distribution;
    }

    /**
     * Log when attribute was dropped due to validation errors.
     *
     * @param array $user
     * @param array $attribute
     * @param string $action
     * @throws JsonException
     */
    public function logDropped(array $user, array $attribute, $action = 'add', $validationError = false)
    {
        $attribute_short = (isset($attribute['category']) ? $attribute['category'] : 'N/A') . '/' . (isset($attribute['type']) ? $attribute['type'] : 'N/A') . ' ' . (isset($attribute['value']) ? $attribute['value'] : 'N/A');
        if ($validationError === false) {
            $validationError = $this->validationErrors;
        }
        $eventId = $attribute['event_id'];
        $modelId = $action === 'add' ? 0 : $this->id;
        $this->loadLog()->createLogEntry($user, $action, 'Attribute',  $modelId,
            "Attribute dropped due to validation for Event $eventId failed: $attribute_short",
            'Validation errors: ' . JsonTool::encode($validationError) . ' Full Attribute: ' . JsonTool::encode($attribute)
        );
    }

    public function __isset($name)
    {
        if ($name === 'typeDefinitions' || $name === 'categoryDefinitions') {
            return true;
        }
        return parent::__isset($name);
    }

    public function __get($name)
    {
        if ($name === 'typeDefinitions') {
            $this->typeDefinitions = $this->generateTypeDefinitions();
            return $this->typeDefinitions;
        } else if ($name === 'categoryDefinitions') {
            $this->categoryDefinitions = $this->generateCategoryDefinitions();
            return $this->categoryDefinitions;
        }
        return parent::__get($name);
    }

    /**
     * Generate just when really need
     * NOTE WHEN MODIFYING: please ensure to run the script 'tools/gen_misp_types_categories.py' to update the new definitions everywhere. (docu, website, RFC, ... )
     * @return array[]
     */
    private function generateCategoryDefinitions()
    {
        return array(
            'Internal reference' => array(
                'desc' => __('Reference used by the publishing party (e.g. ticket number)'),
                'types' => array('text', 'link', 'comment', 'other', 'hex', 'anonymised', 'git-commit-id')
            ),
            'Targeting data' => array(
                'desc' => __('Internal Attack Targeting and Compromise Information'),
                'formdesc' => __('Targeting information to include recipient email, infected machines, department, and or locations.'),
                'types' => array('target-user', 'target-email', 'target-machine', 'target-org', 'target-location', 'target-external', 'comment', 'anonymised')
            ),
            'Antivirus detection' => array(
                'desc' => __('All the info about how the malware is detected by the antivirus products'),
                'formdesc' => __('List of anti-virus vendors detecting the malware or information on detection performance (e.g. 13/43 or 67%). Attachment with list of detection or link to VirusTotal could be placed here as well.'),
                'types' => array('link', 'comment', 'text', 'hex', 'attachment', 'other', 'anonymised')
            ),
            'Payload delivery' => array(
                'desc' => __('Information about how the malware is delivered'),
                'formdesc' => __('Information about how the malware payload is initially delivered, for example information about the email or web-site, vulnerability used, originating IP etc. Malware sample itself should be attached here.'),
                'types' => array('md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'sha512/224', 'sha512/256', 'sha3-224', 'sha3-256', 'sha3-384', 'sha3-512', 'ssdeep', 'imphash', 'telfhash', 'impfuzzy', 'authentihash', 'vhash', 'pehash', 'tlsh', 'cdhash', 'filename', 'filename|md5', 'filename|sha1', 'filename|sha224', 'filename|sha256', 'filename|sha384', 'filename|sha512', 'filename|sha512/224', 'filename|sha512/256', 'filename|sha3-224', 'filename|sha3-256', 'filename|sha3-384', 'filename|sha3-512', 'filename|authentihash', 'filename|vhash', 'filename|ssdeep', 'filename|tlsh', 'filename|imphash','filename|impfuzzy', 'filename|pehash', 'mac-address', 'mac-eui-64', 'ip-src', 'ip-dst', 'ip-dst|port', 'ip-src|port', 'hostname', 'domain', 'email', 'email-src', 'email-dst', 'email-subject', 'email-attachment', 'email-body', 'url', 'user-agent', 'AS', 'pattern-in-file', 'pattern-in-traffic', 'filename-pattern', 'stix2-pattern', 'yara', 'sigma', 'mime-type', 'attachment', 'malware-sample', 'link', 'malware-type', 'comment', 'text', 'hex', 'vulnerability', 'cpe', 'purl', 'weakness', 'x509-fingerprint-sha1', 'x509-fingerprint-md5', 'x509-fingerprint-sha256', 'ja3-fingerprint-md5', 'jarm-fingerprint', 'hassh-md5', 'hasshserver-md5', 'other', 'hostname|port', 'email-dst-display-name', 'email-src-display-name', 'email-header', 'email-reply-to', 'email-x-mailer', 'email-mime-boundary', 'email-thread-index', 'email-message-id', 'azure-application-id', 'mobile-application-id', 'chrome-extension-id', 'edge-extension-id', 'whois-registrant-email', 'anonymised', 'onion-address')
            ),
            'Artifacts dropped' => array(
                'desc' => __('Any artifact (files, registry keys etc.) dropped by the malware or other modifications to the system'),
                'types' => array('md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'sha512/224', 'sha512/256', 'sha3-224', 'sha3-256', 'sha3-384', 'sha3-512', 'ssdeep', 'imphash', 'telfhash', 'impfuzzy', 'authentihash', 'vhash', 'cdhash', 'filename', 'filename|md5', 'filename|sha1', 'filename|sha224', 'filename|sha256', 'filename|sha384', 'filename|sha512', 'filename|sha512/224', 'filename|sha512/256', 'filename|sha3-224', 'filename|sha3-256', 'filename|sha3-384', 'filename|sha3-512', 'filename|authentihash', 'filename|vhash', 'filename|ssdeep', 'filename|tlsh', 'filename|imphash', 'filename|impfuzzy','filename|pehash', 'regkey', 'regkey|value', 'pattern-in-file', 'pattern-in-memory', 'filename-pattern', 'pdb', 'stix2-pattern', 'yara', 'sigma', 'attachment', 'malware-sample', 'named pipe', 'mutex', 'process-state','windows-scheduled-task', 'windows-service-name', 'windows-service-displayname', 'comment', 'text', 'hex', 'x509-fingerprint-sha1', 'x509-fingerprint-md5', 'x509-fingerprint-sha256', 'other', 'cookie', 'gene', 'kusto-query', 'mime-type', 'anonymised', 'pgp-public-key', 'pgp-private-key')
            ),
            'Payload installation' => array(
                'desc' => __('Info on where the malware gets installed in the system'),
                'formdesc' => __('Location where the payload was placed in the system and the way it was installed. For example, a filename|md5 type attribute can be added here like this: c:\\windows\\system32\\malicious.exe|41d8cd98f00b204e9800998ecf8427e.'),
                'types' => array('md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'sha512/224', 'sha512/256', 'sha3-224', 'sha3-256', 'sha3-384', 'sha3-512', 'ssdeep', 'imphash', 'telfhash', 'impfuzzy', 'authentihash', 'vhash', 'pehash', 'tlsh', 'cdhash', 'filename', 'filename|md5', 'filename|sha1', 'filename|sha224', 'filename|sha256', 'filename|sha384', 'filename|sha512', 'filename|sha512/224', 'filename|sha512/256', 'filename|sha3-224', 'filename|sha3-256', 'filename|sha3-384', 'filename|sha3-512', 'filename|authentihash', 'filename|vhash', 'filename|ssdeep', 'filename|tlsh', 'filename|imphash', 'filename|impfuzzy', 'filename|pehash', 'pattern-in-file', 'pattern-in-traffic', 'pattern-in-memory', 'filename-pattern', 'stix2-pattern', 'yara', 'sigma', 'vulnerability', 'cpe', 'purl','weakness', 'attachment', 'malware-sample', 'malware-type', 'comment', 'text', 'hex', 'x509-fingerprint-sha1', 'x509-fingerprint-md5', 'x509-fingerprint-sha256', 'azure-application-id', 'mobile-application-id', 'chrome-extension-id', 'edge-extension-id', 'other', 'mime-type', 'anonymised')
            ),
            'Persistence mechanism' => array(
                'desc' => __('Mechanisms used by the malware to start at boot'),
                'formdesc' => __('Mechanisms used by the malware to start at boot. This could be a registry key, legitimate driver modification, LNK file in startup'),
                'types' => array('filename', 'regkey', 'regkey|value', 'comment', 'text', 'other', 'hex', 'anonymised')
            ),
            'Network activity' => array(
                'desc' => __('Information about network traffic generated by the malware'),
                'types' => array('ip-src', 'ip-dst', 'ip-dst|port', 'ip-src|port', 'port', 'hostname', 'domain', 'domain|ip', 'mac-address', 'mac-eui-64', 'email', 'email-dst', 'email-src', 'eppn', 'url', 'uri', 'user-agent', 'http-method', 'AS', 'snort', 'suricata', 'pattern-in-file', 'filename-pattern','stix2-pattern', 'pattern-in-traffic', 'attachment', 'comment', 'text', 'x509-fingerprint-md5', 'x509-fingerprint-sha1', 'x509-fingerprint-sha256', 'ja3-fingerprint-md5', 'jarm-fingerprint', 'hassh-md5', 'hasshserver-md5', 'other', 'hex', 'cookie', 'hostname|port', 'bro', 'zeek', 'anonymised', 'community-id', 'email-subject', 'favicon-mmh3', 'dkim', 'dkim-signature', 'ssh-fingerprint', 'dom-hash', 'onion-address')
            ),
            'Payload type' => array(
                'desc' => __('Information about the final payload(s)'),
                'formdesc' => __('Information about the final payload(s). Can contain a function of the payload, e.g. keylogger, RAT, or a name if identified, such as Poison Ivy.'),
                'types' => array('comment', 'text', 'other', 'anonymised')
            ),
            'Attribution' => array(
                'desc' => __('Identification of the group, organisation, or country behind the attack'),
                'types' => array('threat-actor', 'campaign-name', 'campaign-id', 'whois-registrant-phone', 'whois-registrant-email', 'whois-registrant-name', 'whois-registrant-org', 'whois-registrar', 'whois-creation-date','comment', 'text', 'x509-fingerprint-sha1','x509-fingerprint-md5', 'x509-fingerprint-sha256', 'other', 'dns-soa-email', 'anonymised', 'email')
            ),
            'External analysis' => array(
                'desc' => __('Any other result from additional analysis of the malware like tools output'),
                'formdesc' => __('Any other result from additional analysis of the malware like tools output Examples: pdf-parser output, automated sandbox analysis, reverse engineering report.'),
                'types' => array('md5', 'sha1', 'sha256', 'sha3-224', 'sha3-256', 'sha3-384', 'sha3-512', 'filename', 'filename|md5', 'filename|sha1', 'filename|sha256', 'filename|sha3-224', 'filename|sha3-256', 'filename|sha3-384', 'filename|sha3-512', 'ip-src', 'ip-dst', 'ip-dst|port', 'ip-src|port', 'mac-address', 'mac-eui-64', 'hostname', 'domain', 'domain|ip', 'url', 'user-agent', 'regkey', 'regkey|value', 'AS', 'snort', 'suricata', 'bro', 'zeek', 'pattern-in-file', 'pattern-in-traffic', 'pattern-in-memory', 'filename-pattern','vulnerability', 'cpe', 'purl', 'weakness', 'attachment', 'malware-sample', 'link', 'comment', 'text', 'x509-fingerprint-sha1', 'x509-fingerprint-md5', 'x509-fingerprint-sha256', 'ja3-fingerprint-md5', 'jarm-fingerprint', 'hassh-md5', 'hasshserver-md5', 'github-repository', 'other', 'cortex', 'anonymised', 'community-id', 'dom-hash', 'onion-address')
            ),
            'Financial fraud' => array(
                'desc' => __('Financial Fraud indicators'),
                'formdesc' => __('Financial Fraud indicators, for example: IBAN Numbers, BIC codes, Credit card numbers, etc.'),
                'types' => array('btc', 'dash', 'xmr', 'iban', 'bic', 'bank-account-nr', 'aba-rtn', 'bin', 'cc-number', 'prtn', 'phone-number', 'comment', 'text', 'other', 'hex', 'anonymised'),
            ),
            'Support Tool' => array(
                'desc' => __('Tools supporting analysis or detection of the event'),
                'types' => array('link', 'text', 'attachment', 'comment', 'other', 'hex', 'anonymised')
            ),
            'Social network' => array(
                'desc' => __('Social networks and platforms'),
                // email-src and email-dst or should we go with a new email type that is neither / both?
                'types' => array('github-username', 'github-repository', 'github-organisation', 'jabber-id', 'twitter-id', 'email', 'email-src', 'email-dst', 'eppn','comment', 'text', 'other', 'whois-registrant-email', 'anonymised', 'pgp-public-key', 'pgp-private-key')
            ),
            'Person' => array(
                'desc' => __('A human being - natural person'),
                'types' => array('first-name', 'middle-name', 'last-name', 'full-name', 'date-of-birth', 'place-of-birth', 'gender', 'passport-number', 'passport-country', 'passport-expiration', 'redress-number', 'nationality', 'visa-number', 'issue-date-of-the-visa', 'primary-residence', 'country-of-residence', 'special-service-request', 'frequent-flyer-number', 'travel-details', 'payment-details', 'place-port-of-original-embarkation', 'place-port-of-clearance', 'place-port-of-onward-foreign-destination', 'passenger-name-record-locator-number', 'comment', 'text', 'other', 'phone-number', 'identity-card-number', 'anonymised', 'email', 'pgp-public-key', 'pgp-private-key')
            ),
            'Other' => array(
                'desc' => __('Attributes that are not part of any other category or are meant to be used as a component in MISP objects'),
                'types' => array('comment', 'text', 'other', 'size-in-bytes', 'counter', 'integer', 'datetime', 'cpe', 'purl', 'port', 'float', 'hex', 'phone-number', 'boolean', 'anonymised', 'pgp-public-key', 'pgp-private-key', 'uuid')
            )
        );
    }

    /**
     * Generate just when really need
     * NOTE WHEN MODIFYING: please ensure to run the script 'tools/gen_misp_types_categories.py' to update the new definitions everywhere. (docu, website, RFC, ... )
     * @return array[]
     */
    public function generateTypeDefinitions()
    {
        return array(
            'md5' => array('desc' => __('A checksum in MD5 format'), 'formdesc' => __("A checksum in MD5 format. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'sha1' => array('desc' => __('A checksum in SHA1 format'), 'formdesc' => __("A checksum in SHA1 format. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'sha256' => array('desc' => __('A checksum in SHA256 format'), 'formdesc' => __("A checksum in SHA256 format. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename' => array('desc' => __('Filename'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'pdb' => array('desc' => __('Microsoft Program database (PDB) path information'), 'default_category' => 'Artifacts dropped', 'to_ids' => 0),
            'filename|md5' => array('desc' => __('A filename and an MD5 hash separated by a |'), 'formdesc' => __("A filename and an md5 hash separated by a | (no spaces)"), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|sha1' => array('desc' => __('A filename and an SHA1 hash separated by a |'), 'formdesc' => __("A filename and a sha1 hash separated by a | (no spaces)"), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|sha256' => array('desc' => __('A filename and an SHA256 hash separated by a |'), 'formdesc' => __("A filename and a sha256 hash separated by a | (no spaces)"), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'ip-src' => array('desc' => __("A source IP address of the attacker"), 'default_category' => 'Network activity', 'to_ids' => 1),
            'ip-dst' => array('desc' => __('A destination IP address of the attacker or C&C server'), 'formdesc' => __("A destination IP address of the attacker or C&C server. Also set the IDS flag on when this IP is hardcoded in malware"), 'default_category' => 'Network activity', 'to_ids' => 1),
            'hostname' => array('desc' => __('A full host/dnsname of an attacker'), 'formdesc' => __("A full host/dnsname of an attacker. Also set the IDS flag on when this hostname is hardcoded in malware"), 'default_category' => 'Network activity', 'to_ids' => 1),
            'domain' => array('desc' => __('A domain name used in the malware'), 'formdesc' => __("A domain name used in the malware. Use this instead of hostname when the upper domain is important or can be used to create links between events."), 'default_category' => 'Network activity', 'to_ids' => 1),
            'domain|ip' => array('desc' => __('A domain name and its IP address (as found in DNS lookup) separated by a |'),'formdesc' => __("A domain name and its IP address (as found in DNS lookup) separated by a | (no spaces)"), 'default_category' => 'Network activity', 'to_ids' => 1),
            'email' => array('desc' => ('An email address'), 'default_category' => 'Social network', 'to_ids' => 1),
            'email-src' => array('desc' => __("The source email address. Used to describe the sender when describing an e-mail."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'eppn' => array('desc' => __("eduPersonPrincipalName - eppn - the NetId of the person for the purposes of inter-institutional authentication. Should be stored in the form of user@univ.edu, where univ.edu is the name of the local security domain."), 'default_category' => 'Network activity', 'to_ids' => 1),
            'email-dst' => array('desc' => __("The destination email address. Used to describe the recipient when describing an e-mail."), 'default_category' => 'Network activity', 'to_ids' => 1),
            'email-subject' => array('desc' => __("The subject of the email"), 'default_category' => 'Payload delivery', 'to_ids' => 0),
            'email-attachment' => array('desc' => __("File name of the email attachment."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'email-body' => array('desc' => __('Email body'), 'default_category' => 'Payload delivery', 'to_ids' => 0),
            'float' => array('desc' => __("A floating point value."), 'default_category' => 'Other', 'to_ids' => 0),
            'git-commit-id' => array('desc' => __("A Git commit ID."), 'default_category' => 'Internal reference', 'to_ids' => 0),
            'url' => array('desc' => __('Uniform Resource Locator'), 'default_category' => 'Network activity', 'to_ids' => 1),
            'http-method' => array('desc' => __("HTTP method used by the malware (e.g. POST, GET, ...)."), 'default_category' => 'Network activity', 'to_ids' => 0),
            'user-agent' => array('desc' => __("The user-agent used by the malware in the HTTP request."), 'default_category' => 'Network activity', 'to_ids' => 0),
            'ja3-fingerprint-md5' => array('desc' => __("JA3 is a method for creating SSL/TLS client fingerprints that should be easy to produce on any platform and can be easily shared for threat intelligence."), 'default_category' => 'Network activity', 'to_ids' => 1),
            'jarm-fingerprint' => array('desc' => __("JARM is a method for creating SSL/TLS server fingerprints."), 'default_category' => 'Network activity', 'to_ids' => 1),
            'favicon-mmh3' => array('desc' => __("favicon-mmh3 is the murmur3 hash of a favicon as used in Shodan."), 'default_category' => 'Network activity', 'to_ids' => 1),
            'hassh-md5' => array('desc' => __("hassh is a network fingerprinting standard which can be used to identify specific Client SSH implementations. The fingerprints can be easily stored, searched and shared in the form of an MD5 fingerprint."), 'default_category' => 'Network activity', 'to_ids' => 1),
            'hasshserver-md5' => array('desc' => __("hasshServer is a network fingerprinting standard which can be used to identify specific Server SSH implementations. The fingerprints can be easily stored, searched and shared in the form of an MD5 fingerprint."), 'default_category' => 'Network activity', 'to_ids' => 1),
            'regkey' => array('desc' => __("Registry key or value"), 'default_category' => 'Persistence mechanism', 'to_ids' => 1),
            'regkey|value' => array('desc' => __("Registry value + data separated by |"), 'default_category' => 'Persistence mechanism', 'to_ids' => 1),
            'AS' => array('desc' => __('Autonomous system'), 'default_category' => 'Network activity', 'to_ids' => 0),
            'snort' => array('desc' => __('An IDS rule in Snort rule-format'), 'formdesc' => __("An IDS rule in Snort rule-format. This rule will be automatically rewritten in the NIDS exports."), 'default_category' => 'Network activity', 'to_ids' => 1),
            'suricata' => array('desc' => __('An IDS rule in Suricata rule-format'), 'formdesc' => __("An IDS rule in Suricata rule-format. This rule will be automatically rewritten in the NIDS exports."), 'default_category' => 'Network activity', 'to_ids' => 1),
            'bro' => array('desc' => __('An NIDS rule in the Bro rule-format'), 'formdesc' => __("An NIDS rule in the Bro rule-format."), 'default_category' => 'Network activity', 'to_ids' => 1),
            'zeek' => array('desc' => __('An NIDS rule in the Zeek rule-format'), 'formdesc' => __("An NIDS rule in the Zeek rule-format."), 'default_category' => 'Network activity', 'to_ids' => 1),
            'community-id' => array('desc' => __('A community ID flow hashing algorithm to map multiple traffic monitors into common flow id'), 'formdesc' => __("a community ID flow hashing algorithm to map multiple traffic monitors into common flow id"), 'default_category' => 'Network activity', 'to_ids' => 1),
            'dom-hash' => array('desc' => __('A dom-hash algorithm is a structural fingerprint of an HTML Document Object Model where all tag names are contained in a single string separated by a pipe. The truncated SHA252 value by the first 32-character serves as fingerprint.'), 'formdesc' => __("A dom-hash value is a structural fingerprint to uniquely identify an HTML Document Object Model."), 'default_category' => 'Network activity', 'to_ids' => 1),
            'pattern-in-file' => array('desc' => __('Pattern in file that identifies the malware'), 'default_category' => 'Payload installation', 'to_ids' => 1),
            'pattern-in-traffic' => array('desc' => __('Pattern in network traffic that identifies the malware'), 'default_category' => 'Network activity', 'to_ids' => 1),
            'pattern-in-memory' => array('desc' => __('Pattern in memory dump that identifies the malware'), 'default_category' => 'Payload installation', 'to_ids' => 1),
            'filename-pattern' => array('desc' => __('A pattern in the name of a file'), 'default_category' => 'Payload installation', 'to_ids' => 1),
            'pgp-public-key' => array('desc' => __('A PGP public key'), 'default_category' => 'Person', 'to_ids' => 0),
            'pgp-private-key' => array('desc' => __('A PGP private key'), 'default_category' => 'Person', 'to_ids' => 0),
            'ssh-fingerprint' => array('desc' => __('A fingerprint of SSH key material'), 'default_category' => 'Network activity', 'to_ids' => 0),
            'yara' => array('desc' => __('YARA signature'), 'default_category' => 'Payload installation', 'to_ids' => 1),
            'stix2-pattern' => array('desc' => __('STIX 2 pattern'), 'default_category' => 'Payload installation', 'to_ids' => 1),
            'sigma' => array('desc' => __('Sigma - Generic Signature Format for SIEM Systems'), 'default_category' => 'Payload installation', 'to_ids' => 1),
            'gene' => array('desc' => __('GENE - Go Evtx sigNature Engine'), 'default_category' => 'Artifacts dropped', 'to_ids' => 0),
            'kusto-query' => array('desc' => __('Kusto query - Kusto from Microsoft Azure is a service for storing and running interactive analytics over Big Data.'), 'default_category' => 'Artifacts dropped', 'to_ids' => 0),
            'mime-type' => array('desc' => __('A media type (also MIME type and content type) is a two-part identifier for file formats and format contents transmitted on the Internet'), 'default_category' => 'Artifacts dropped', 'to_ids' => 0),
            'identity-card-number' => array('desc' => __('Identity card number'), 'default_category' => 'Person', 'to_ids' => 0),
            'cookie' => array('desc' => __('HTTP cookie as often stored on the user web client. This can include authentication cookie or session cookie.'), 'default_category' => 'Network activity', 'to_ids' => 0),
            'vulnerability' => array('desc' => __('A reference to the vulnerability (examples: GCVE id, CVE id, GHSA id, etc)'), 'default_category' => 'External analysis', 'to_ids' => 0),
            'cpe' => array('desc' => __('Common Platform Enumeration - structured naming scheme for information technology systems, software, and packages.'), 'default_category' => 'External analysis', 'to_ids' => 0),
            'purl' => array('desc' => __('Package URL identifying a software package, optionally at a specific version.'), 'default_category' => 'External analysis', 'to_ids' => 0),
            'weakness' => array('desc'=> __('A reference to the weakness (CWE) used in the exploit'), 'default_category' => 'External analysis', 'to_ids' => 0),
            'attachment' => array('desc' => __('Attachment with external information'), 'formdesc' => __("Please upload files using the <em>Upload Attachment</em> button."), 'default_category' => 'External analysis', 'to_ids' => 0),
            'malware-sample' => array('desc' => __('Attachment containing encrypted malware sample'), 'formdesc' => __("Please upload files using the <em>Upload Attachment</em> button."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'link' => array('desc' => __('Link to an external information'), 'default_category' => 'External analysis', 'to_ids' => 0),
            'comment' => array('desc' => __('Comment or description in a human language'), 'formdesc' => __('Comment or description in a human language.  This will not be correlated with other attributes'), 'default_category' => 'Other', 'to_ids' => 0),
            'text' => array('desc' => __('Name, ID or a reference'), 'default_category' => 'Other', 'to_ids' => 0),
            'hex' => array('desc' => __('A value in hexadecimal format'), 'default_category' => 'Other', 'to_ids' => 0),
            'other' => array('desc' => __('Other attribute'), 'default_category' => 'Other', 'to_ids' => 0),
            'named pipe' => array('desc' => __('Named pipe, use the format \\.\pipe\<PipeName>'), 'default_category' => 'Artifacts dropped', 'to_ids' => 0),
            'mutex' => array('desc' => __('Mutex, use the format \BaseNamedObjects\<Mutex>'), 'default_category' => 'Artifacts dropped', 'to_ids' => 1),
            'process-state' => array('desc' => __('State of a process'), 'default_category' => 'Artifacts dropped', 'to_ids' => 0),
            'target-user' => array('desc' => __('Attack Targets Username(s)'), 'default_category' => 'Targeting data', 'to_ids' => 0),
            'target-email' => array('desc' => __('Attack Targets Email(s)'), 'default_category' => 'Targeting data', 'to_ids' => 0),
            'target-machine' => array('desc' => __('Attack Targets Machine Name(s)'), 'default_category' => 'Targeting data', 'to_ids' => 0),
            'target-org' => array('desc' => __('Attack Targets Department or Organization(s)'), 'default_category' => 'Targeting data', 'to_ids' => 0),
            'target-location' => array('desc' => __('Attack Targets Physical Location(s)'), 'default_category' => 'Targeting data', 'to_ids' => 0),
            'target-external' => array('desc' => __('External Target Organizations Affected by this Attack'), 'default_category' => 'Targeting data', 'to_ids' => 0),
            'btc' => array('desc' => __('Bitcoin Address'), 'default_category' => 'Financial fraud', 'to_ids' => 1),
            'dash' => array('desc' => __('Dash Address'), 'default_category' => 'Financial fraud', 'to_ids' => 1),
            'xmr' => array('desc' => __('Monero Address'), 'default_category' => 'Financial fraud', 'to_ids' => 1),
            'iban' => array('desc' => __('International Bank Account Number'), 'default_category' => 'Financial fraud', 'to_ids' => 1),
            'bic' => array('desc' => __('Bank Identifier Code Number also known as SWIFT-BIC, SWIFT code or ISO 9362 code'), 'default_category' => 'Financial fraud', 'to_ids' => 1),
            'bank-account-nr' => array('desc' => __('Bank account number without any routing number'), 'default_category' => 'Financial fraud', 'to_ids' => 1),
            'aba-rtn' => array('desc' => __('ABA routing transit number'), 'default_category' => 'Financial fraud', 'to_ids' => 1),
            'bin' => array('desc' => __('Bank Identification Number'), 'default_category' => 'Financial fraud', 'to_ids' => 1),
            'cc-number' => array('desc' => __('Credit-Card Number'), 'default_category' => 'Financial fraud', 'to_ids' => 1),
            'prtn' => array('desc' => __('Premium-Rate Telephone Number'), 'default_category' => 'Financial fraud', 'to_ids' => 1),
            'phone-number' => array('desc' => __('Telephone Number'), 'default_category' => 'Person', 'to_ids' => 0),
            'threat-actor' => array('desc' => __('A string identifying the threat actor'), 'default_category' => 'Attribution', 'to_ids' => 0),
            'campaign-name' => array('desc' => __('Associated campaign name'), 'default_category' => 'Attribution', 'to_ids' => 0),
            'campaign-id' => array('desc' => __('Associated campaign ID'), 'default_category' => 'Attribution', 'to_ids' => 0),
            'malware-type' => array('desc' => '', 'default_category' => 'Payload delivery', 'to_ids' => 0),
            'uri' => array('desc' => __('Uniform Resource Identifier'), 'default_category' => 'Network activity', 'to_ids' => 1),
            'authentihash' => array('desc' => __('Authenticode executable signature hash'), 'formdesc' => __("Authenticode executable signature hash. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'vhash' => array('desc' => __('A VirusTotal checksum'), 'formdesc' => __("A checksum from VirusTotal. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'ssdeep' => array('desc' => __('A checksum in ssdeep format'), 'formdesc' => __("A checksum in the SSDeep format. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'imphash' => array('desc' => __('Import hash - a hash created based on the imports in the sample.'), 'formdesc' => __("A hash created based on the imports in the sample. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'telfhash' => array('desc' => __('telfhash is symbol hash for ELF files, just like imphash is imports hash for PE files.'), 'formdesc' => __("You are encouraged to use a file object with telfhash"), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'pehash' => array('desc' => __('peHash - a hash calculated based of certain pieces of a PE executable file'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'impfuzzy' => array('desc' => __('A fuzzy hash of import table of Portable Executable format'), 'formdesc' => __("A fuzzy hash created based on the imports in the sample. Use the pe object template to group this hash with other Portable Executable metadata."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'sha224' => array('desc' => __('A checksum in SHA-224 format'), 'formdesc' => __("A checksum in sha224 format. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'sha384' => array('desc' => __('A checksum in SHA-384 format'), 'formdesc' => __("A checksum in sha384 format. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'sha512' => array('desc' => __('A checksum in SHA-512 format'), 'formdesc' => __("A checksum in sha512 format. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'sha512/224' => array('desc' => __('A checksum in the SHA-512/224 format'), 'formdesc' => __("A checksum in sha512/224 format. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'sha512/256' => array('desc' => __('A checksum in the SHA-512/256 format'), 'formdesc' => __("A checksum in sha512/256 format. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'sha3-224' => array('desc' => __('A checksum in SHA3-224 format'), 'formdesc' => __("A checksum in sha3-224 format. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'sha3-256' => array('desc' => __('A checksum in SHA3-256 format'), 'formdesc' => __("A checksum in sha3-256 format. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'sha3-384' => array('desc' => __('A checksum in SHA3-384 format'), 'formdesc' => __("A checksum in sha3-384 format. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'sha3-512' => array('desc' => __('A checksum in SHA3-512 format'), 'formdesc' => __("A checksum in sha3-512 format. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'tlsh' => array('desc' => __('A checksum in the Trend Micro Locality Sensitive Hash format'), 'formdesc' => __("A checksum in the Trend Micro Locality Sensitive Hash format. Use the file object template to group this hash with a filename and other file metadata when available."), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'cdhash' => array('desc' => __('An Apple Code Directory Hash, identifying a code-signed Mach-O executable file'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|authentihash' => array('desc' => __('A filename and Authenticode executable signature hash'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|vhash' => array('desc' => __('A filename and a VirusTotal hash separated by a |'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|ssdeep' => array('desc' => __('A checksum in ssdeep format'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|imphash' => array('desc' => __('Import hash - a hash created based on the imports in the sample.'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|impfuzzy' => array('desc' => __('Import fuzzy hash - a fuzzy hash created based on the imports in the sample.'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|pehash' => array('desc' => __('A filename and a peHash separated by a |'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|sha224' => array('desc' => __('A filename and a SHA-224 hash separated by a |'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|sha384' => array('desc' => __('A filename and a SHA-384 hash separated by a |'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|sha512' => array('desc' => __('A filename and a SHA-512 hash separated by a |'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|sha512/224' => array('desc' => __('A filename and a SHa-512/224 hash separated by a |'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|sha512/256' => array('desc' => __('A filename and a SHA-512/256 hash separated by a |'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|sha3-224' => array('desc' => __('A filename and an SHA3-224 hash separated by a |'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|sha3-256' => array('desc' => __('A filename and an SHA3-256 hash separated by a |'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|sha3-384' => array('desc' => __('A filename and an SHA3-384 hash separated by a |'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|sha3-512' => array('desc' => __('A filename and an SHA3-512 hash separated by a |'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'filename|tlsh' => array('desc' => __('A filename and a Trend Micro Locality Sensitive Hash separated by a |'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'windows-scheduled-task' => array('desc' => __('A scheduled task in windows'), 'default_category' => 'Artifacts dropped', 'to_ids' => 0),
            'windows-service-name' => array('desc' => __('A windows service name. This is the name used internally by windows. Not to be confused with the windows-service-displayname.'), 'default_category' => 'Artifacts dropped', 'to_ids' => 0),
            'windows-service-displayname' => array('desc' => __('A windows service\'s displayname, not to be confused with the windows-service-name. This is the name that applications will generally display as the service\'s name in applications.'), 'default_category' => 'Artifacts dropped', 'to_ids' => 0),
            'whois-registrant-email' => array('desc' => __('The e-mail of a domain\'s registrant, obtained from the WHOIS information.'), 'default_category' => 'Attribution', 'to_ids' => 0),
            'whois-registrant-phone' => array('desc' => __('The phone number of a domain\'s registrant, obtained from the WHOIS information.'), 'default_category' => 'Attribution', 'to_ids' => 0),
            'whois-registrant-name' => array('desc' => __('The name of a domain\'s registrant, obtained from the WHOIS information.'), 'default_category' => 'Attribution', 'to_ids' => 0),
            'whois-registrant-org' => array('desc' => __('The org of a domain\'s registrant, obtained from the WHOIS information.'), 'default_category' => 'Attribution', 'to_ids' => 0),
            'whois-registrar' => array('desc' => __('The registrar of the domain, obtained from the WHOIS information.'), 'default_category' => 'Attribution', 'to_ids' => 0),
            'whois-creation-date' => array('desc' => __('The date of domain\'s creation, obtained from the WHOIS information.'), 'default_category' => 'Attribution', 'to_ids' => 0),
            // 'targeted-threat-index' => array('desc' => ''), // currently not mapped!
            // 'mailslot' => array('desc' => 'MailSlot interprocess communication'), // currently not mapped!
            // 'pipe' => array('desc' => 'Pipeline (for named pipes use the attribute type "named pipe")'), // currently not mapped!
            // 'ssl-cert-attributes' => array('desc' => 'SSL certificate attributes'), // currently not mapped!
            'x509-fingerprint-sha1' => array('desc' => __('X509 fingerprint in SHA-1 format'), 'default_category' => 'Network activity', 'to_ids' => 1),
            'x509-fingerprint-md5' => array('desc' => __('X509 fingerprint in MD5 format'), 'default_category' => 'Network activity', 'to_ids' => 1),
            'x509-fingerprint-sha256' => array('desc' => __('X509 fingerprint in SHA-256 format'), 'default_category' => 'Network activity', 'to_ids' => 1),
            'dns-soa-email' => array('desc' => __('RFC 1035 mandates that DNS zones should have a SOA (Statement Of Authority) record that contains an email address where a PoC for the domain could be contacted. This can sometimes be used for attribution/linkage between different domains even if protected by whois privacy'), 'default_category' => 'Attribution', 'to_ids' => 0),
            'size-in-bytes' => array('desc' => __('Size expressed in bytes'), 'default_category' => 'Other', 'to_ids' => 0),
            'counter' => array('desc' => __('An integer counter, generally to be used in objects'), 'default_category' => 'Other', 'to_ids' => 0),
            'integer' => array('desc' => __('A generic integer generally to be used in objects'), 'default_category' => 'Other', 'to_ids' => 0),
            'datetime' => array('desc' => __('Datetime in the ISO 8601 format'), 'default_category' => 'Other', 'to_ids' => 0),
            'port' => array('desc' => __('Port number'), 'default_category' => 'Network activity', 'to_ids' => 0),
            'ip-dst|port' => array('desc' => __('IP destination and port number separated by a |'), 'default_category' => 'Network activity', 'to_ids' => 1),
            'ip-src|port' => array('desc' => __('IP source and port number separated by a |'), 'default_category' => 'Network activity', 'to_ids' => 1),
            'hostname|port' => array('desc' => __('Hostname and port number separated by a |'), 'default_category' => 'Network activity', 'to_ids' => 1),
            'mac-address' => array('desc' => __('MAC address'), 'default_category' => 'Network activity', 'to_ids' => 0),
            'mac-eui-64' => array('desc' => __('MAC EUI-64 address'), 'default_category' => 'Network activity', 'to_ids' => 0),
            // verify IDS flag defaults for these
            'email-dst-display-name' => array('desc' => __('Email destination display name'), 'default_category' => 'Payload delivery', 'to_ids' => 0),
            'email-src-display-name' => array('desc' => __('Email source display name'), 'default_category' => 'Payload delivery', 'to_ids' => 0),
            'email-header' => array('desc' => __('Email header'), 'default_category' => 'Payload delivery', 'to_ids' => 0),
            'email-reply-to' => array('desc' => __('Email reply to header'), 'default_category' => 'Payload delivery', 'to_ids' => 0),
            'email-x-mailer' => array('desc' => __('Email x-mailer header'), 'default_category' => 'Payload delivery', 'to_ids' => 0),
            'email-mime-boundary' => array('desc' => __('The email mime boundary separating parts in a multipart email'), 'default_category' => 'Payload delivery', 'to_ids' => 0),
            'email-thread-index' => array('desc' => __('The email thread index header'), 'default_category' => 'Payload delivery', 'to_ids' => 0),
            'email-message-id' => array('desc' => __('The email message ID'), 'default_category' => 'Payload delivery', 'to_ids' => 0),
            'github-username' => array('desc' => __('A GitHub user name'), 'default_category' => 'Social network', 'to_ids' => 0),
            'github-repository' => array('desc' => __('A GitHub repository'), 'default_category' => 'Social network', 'to_ids' => 0),
            'github-organisation' => array('desc' => __('A GitHub organisation'), 'default_category' => 'Social network', 'to_ids' => 0),
            'jabber-id' => array('desc' => __('Jabber ID'), 'default_category' => 'Social network', 'to_ids' => 0),
            'twitter-id' => array('desc' => __('Twitter ID'), 'default_category' => 'Social network', 'to_ids' => 0),
            'dkim' => array('desc' => __('DKIM public key'), 'default_category' => 'Network activity', 'to_ids' => 0),
            'dkim-signature'=> array('desc' => __('DKIM signature'), 'default_category' => 'Network activity', 'to_ids' => 0),
            'first-name' => array('desc' => __('First name of a natural person'), 'default_category' => 'Person', 'to_ids' => 0),
            'middle-name' => array('desc' => __('Middle name of a natural person'), 'default_category' => 'Person', 'to_ids' => 0),
            'last-name' => array('desc' => __('Last name of a natural person'), 'default_category' => 'Person', 'to_ids' => 0),
            'full-name' => array('desc' => __('Full name of a natural person'), 'default_category' => 'Person', 'to_ids' => 0),
            'date-of-birth' => array('desc' => __('Date of birth of a natural person (in YYYY-MM-DD format)'), 'default_category' => 'Person', 'to_ids' => 0),
            'place-of-birth' => array('desc' => __('Place of birth of a natural person'), 'default_category' => 'Person', 'to_ids' => 0),
            'gender' => array('desc' => __('The gender of a natural person (Male, Female, Other, Prefer not to say)'), 'default_category' => 'Person', 'to_ids' => 0),
            'passport-number' => array('desc' => __('The passport number of a natural person'), 'default_category' => 'Person', 'to_ids' => 0),
            'passport-country' => array('desc' => __('The country in which the passport was issued'), 'default_category' => 'Person', 'to_ids' => 0),
            'passport-expiration' => array('desc' => __('The expiration date of a passport'), 'default_category' => 'Person', 'to_ids' => 0),
            'redress-number' => array('desc' => __('The Redress Control Number is the record identifier for people who apply for redress through the DHS Travel Redress Inquiry Program (DHS TRIP). DHS TRIP is for travelers who have been repeatedly identified for additional screening and who want to file an inquiry to have erroneous information corrected in DHS systems'), 'default_category' => 'Person', 'to_ids' => 0),
            'nationality' => array('desc' => __('The nationality of a natural person'), 'default_category' => 'Person', 'to_ids' => 0),
            'visa-number' => array('desc' => __('Visa number'), 'default_category' => 'Person', 'to_ids' => 0),
            'issue-date-of-the-visa' => array('desc' => __('The date on which the visa was issued'), 'default_category' => 'Person', 'to_ids' => 0),
            'primary-residence' => array('desc' => __('The primary residence of a natural person'), 'default_category' => 'Person', 'to_ids' => 0),
            'country-of-residence' => array('desc' => __('The country of residence of a natural person'), 'default_category' => 'Person', 'to_ids' => 0),
            'special-service-request' => array('desc' => __('A Special Service Request is a function to an airline to provide a particular facility for A Passenger or passengers. '), 'default_category' => 'Person', 'to_ids' => 0),
            'frequent-flyer-number' => array('desc' => __('The frequent flyer number of a passenger'), 'default_category' => 'Person', 'to_ids' => 0),
            // Do we really need remarks? Or just use comment/text for this?
            //'remarks' => array('desc' => '', 'default_category' => 'Person', 'to_ids' => 0),
            'travel-details' => array('desc' => __('Travel details'), 'default_category' => 'Person', 'to_ids' => 0),
            'payment-details' => array('desc' => __('Payment details'), 'default_category' => 'Person', 'to_ids' => 0),
            'place-port-of-original-embarkation' => array('desc' => __('The original port of embarkation'), 'default_category' => 'Person', 'to_ids' => 0),
            'place-port-of-clearance' => array('desc' => __('The port of clearance'), 'default_category' => 'Person', 'to_ids' => 0),
            'place-port-of-onward-foreign-destination' => array('desc' => __('A Port where the passenger is transiting to'), 'default_category' => 'Person', 'to_ids' => 0),
            'passenger-name-record-locator-number' => array('desc' => __('The Passenger Name Record Locator is a key under which the reservation for a trip is stored in the system. The PNR contains, among other data, the name, flight segments and address of the passenger. It is defined by a combination of five or six letters and numbers.'), 'default_category' => 'Person', 'to_ids' => 0),
            'mobile-application-id' => array('desc' => __('The application id of a mobile application'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'azure-application-id' => array('desc' => __('Azure Application ID.'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'chrome-extension-id' => array('desc' => __('Chrome extension id'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'edge-extension-id' => array('desc' => __('Edge extension id'), 'default_category' => 'Payload delivery', 'to_ids' => 1),
            'cortex' => array('desc' => __('Cortex analysis result'), 'default_category' => 'External analysis', 'to_ids' => 0),
            'boolean' => array('desc' => __('Boolean value - to be used in objects'), 'default_category' => 'Other', 'to_ids' => 0),
            'uuid' => array('desc' => __('UUID - to be used in objects'), 'default_category' => 'Other', 'to_ids' => 0),
            'anonymised' => array('desc' => __('Anonymised value - described with the anonymisation object via a relationship'),  'formdesc' => __('Anonymised value - described with the anonymisation object via a relationship.'), 'default_category' => 'Other', 'to_ids' => 0),
            'onion-address' => array('desc' => __('Onion service (formerly known as "hidden service") address'), 'default_category' => 'Network activity', 'to_ids' => 1)
            // Not convinced about this.
            //'url-regex' => array('desc' => '', 'default_category' => 'Person', 'to_ids' => 0),
        );
    }

    private function findAttributeByValue(array $attribute)
    {
        if (!isset($attribute['value']) || !is_scalar($attribute['value'])) {
            return [];
        }
        $type = $attribute['type'];
        $parts = $this->valueParts($type, (string)$attribute['value']);
        if (empty($parts)) {
            return [];
        }
        $ids = $this->loadAttributeValue()->idsOf($parts);
        // A value the dictionary does not hold is stored on no attribute
        if (count($ids) < count(array_unique($parts))) {
            return [];
        }
        $conditions = [
            'Attribute.event_id' => $attribute['event_id'],
            'Attribute.type' => $type,
            'Attribute.deleted' => 0,
            'Attribute.object_id' => 0,
            'Attribute.value1_id' => $ids[$parts[0]],
        ];

        if (isset($attribute['category'])) {
            $conditions['Attribute.category'] = $attribute['category'];
        }

        if (in_array($type, $this->getCompositeTypes(), true)) {
            $conditions['Attribute.value2_id'] = isset($parts[1]) ? $ids[$parts[1]] : null;
        }

        if (isset($attribute['id'])) {
            $conditions['Attribute.id !='] = $attribute['id'];
        }

        return $this->find('first', [
            'recursive' => -1,
            'conditions' => $conditions,
            'fields' => ['Attribute.id', 'Attribute.uuid']
        ]);
    }

    public function enrichmentRouter($options)
    {
        if (Configure::read('MISP.background_jobs')) {

            /** @var Job $job */
            $job = ClassRegistry::init('Job');
            $jobId = $job->createJob(
                $options['user'],
                Job::WORKER_PRIO,
                'enrichment',
                'Attribute ID: ' . $options['id'] . ' modules: ' . json_encode($options['modules']),
                'Enriching attribute.'
            );

            $this->getBackgroundJobsTool()->enqueue(
                BackgroundJobsTool::PRIO_QUEUE,
                BackgroundJobsTool::CMD_EVENT,
                [
                    'attribute_enrichment',
                    $options['user']['id'],
                    $options['id'],
                    json_encode($options['modules']),
                    $jobId
                ],
                true,
                $jobId
            );
            return __('Job queued (job ID: %s).', $jobId);
        } else {
            $tagsRemoved = 0;
            $result = $this->enrichment($options, $tagsRemoved);
            $message = __('#' . $result . ' attributes have been created during the enrichment process.');
            if ($tagsRemoved) {
                $message .= ' ' . __n('%s tag removed.', '%s tags removed.', $tagsRemoved, $tagsRemoved);
            }
            return $message;
        }
    }

    public function enrichment($params, &$tagsRemoved = 0)
    {
        $option_fields = ['user', 'id', 'modules'];
        foreach ($option_fields as $option_field) {
            if (empty($params[$option_field])) {
                throw new MethodNotAllowedException(__('%s not set', $option_field));
            }
        }
        $attribute = $this->fetchAttributes($params['user'], [
            'conditions' => [
                'Attribute.id' => $params['id'],
            ],
            'withAttachments' => 1,
            'flatten' => 1
        ]);
        if (empty($attribute)) {
            throw new MethodNotAllowedException('Invalid attribute.');
        }
        $attribute = $attribute[0]['Attribute'];
        $this->Module = ClassRegistry::init('Module');
        $enabledModules = $this->Module->getEnabledModules($params['user']);
        if (empty($enabledModules) || is_string($enabledModules)) {
            return true;
        }
        $options = array();
        foreach ($enabledModules['modules'] as $k => $temp) {
            $enabledModules['modules'][$k]['config'] = $this->Module->getModuleConfig($temp, 'Enrichment', $params['user']);
        }
        $attributes_added = 0;
        $tagsRemoved = 0;
        $initial_objects = array();
        $event_id = $attribute['event_id'];
        $event = $this->Event->find('first', ['conditions' => ['Event.id' => $event_id], 'recursive' => -1]);
        if (empty($event)) {
            throw new MethodNotAllowedException('Invalid event.');
        }
        $object_id = $attribute['object_id'];
        if ($object_id != '0' && empty($initial_objects[$object_id])) {
            $initial_objects[$object_id] = $this->Event->fetchInitialObject($event_id, $object_id);
        }
        foreach ($enabledModules['modules'] as $module) {
            if (in_array($module['name'], $params['modules'])) {
                if (in_array($attribute['type'], $module['mispattributes']['input'])) {
                    $data = array('module' => $module['name'], 'event_id' => $event_id, 'attribute_uuid' => $attribute['uuid']);
                    if (!empty($module['config'])) {
                        $data['config'] = $module['config'];
                    }
                    if (!empty($module['mispattributes']['format']) && $module['mispattributes']['format'] == 'misp_standard') {
                        $data['attribute'] = $attribute;
                    } else {
                        $data[$attribute['type']] = $attribute['value'];
                    }
                    if ($object_id != '0' && !empty($initial_objects[$object_id])) {
                        $attribute['Object'] = $initial_objects[$object_id]['Object'];
                    }
                    $triggerData = $event;
                    $triggerData['Attribute'] = [$attribute];
                    $result = $this->Module->queryModuleServer($data, false, 'Enrichment', false, $triggerData);
                    if ($result === false) {
                        throw new MethodNotAllowedException(h($module['name']) . ' service not reachable.');
                    } else if (!is_array($result) || !isset($result['results'])) {
                        // A module error only applies to this lookup.
                        continue;
                    }
                    if (!empty($module['mispattributes']['format']) && $module['mispattributes']['format'] == 'misp_standard') {
                        if ($object_id != '0' && !empty($initial_objects[$object_id])) {
                            $result['initialObject'] = $initial_objects[$object_id];
                        }
                        $default_comment = $attribute['value'] . ': enriched via the ' . $module['name'] . ' module.';
                        $attributes_added += $this->Event->processModuleResultsData($params['user'], $result['results'], $event_id, $default_comment, false, false, true);
                    } else {
                        $attributes = $this->Event->handleModuleResult($result, $event_id);
                        foreach ($attributes as $a) {
                            $a['type'] = empty($a['default_type']) ? $a['types'][0] : $a['default_type'];
                            // The row may ask for tags to come off the attribute the event
                            // already holds for this value. When it does hold one, the row
                            // changes that attribute's tags instead of creating anything.
                            if (!empty($a['remove_tags'])) {
                                $removal = $this->Event->applyModuleTagChanges($params['user'], $event_id, $a['type'], $a['value'], $a['remove_tags'], empty($a['tags']) ? array() : $a['tags']);
                                $tagsRemoved += $removal['removed'];
                                if ($removal['matched']) {
                                    continue;
                                }
                            }
                            $this->create();
                            $a['distribution'] = $attribute['distribution'];
                            $a['sharing_group_id'] = $attribute['sharing_group_id'];
                            $comment = 'Attribute #' . $attribute['id'] . ' enriched by ' . $module['name'] . '.';
                            if (!empty($a['comment'])) {
                                $a['comment'] .= PHP_EOL . $comment;
                            } else {
                                $a['comment'] = $comment;
                            }
                            $result = $this->save($a);
                            if ($result) {
                                $attributes_added++;
                            }
                        }
                    }
                }
            }
        }
        return $attributes_added;
    }

    public function describeTypes()
    {
        $result = array();
        foreach ($this->typeDefinitions as $key => $value) {
            $result['sane_defaults'][$key] = array('default_category' => $value['default_category'], 'to_ids' => $value['to_ids']);
        }
        $result['types'] = array_keys($this->typeDefinitions);
        $result['categories'] = array_keys($this->categoryDefinitions);
        foreach ($this->categoryDefinitions as $cat => $data) {
            $result['category_type_mappings'][$cat] = $data['types'];
        }
        return $result;
    }
}
