<?php

abstract class NidsExport
{
    public $rules = array();

    public $classtype = 'bad-unknown';

    protected $format;   // suricata (default), snort

    public $additional_params = array(
        'contain' => array(
            'Event' => array(
                'fields' => array('threat_level_id')
            )
        ),
    );

    public function handler($data, $options = array())
    {
        $excludeCrafted = !empty($options['filters']['exclude_crafted']);
        if ($options['scope'] === 'Attribute') {
            if ($excludeCrafted && $data['Attribute']['type'] === 'snort') {
                return '';
            }
            $this->export(
                array($data),
                $options['user']['nids_sid']
            );
        } else if ($options['scope'] === 'Event') {
            if ($excludeCrafted) {
                $data = self::withoutCraftedRules($data);
            }
            if (!empty($data['EventTag'])) {
                $data['Event']['EventTag'] = $data['EventTag'];
            }
            if (!empty($data['Attribute'])) {
                $this->convertFromEventFormat($data['Attribute'], $data, $options);
            }
            if (!empty($data['Object'])) {
                $this->convertFromEventFormatObject($data['Object'], $data, $options);
            }
        }
        return '';
    }

    // exclude_crafted: only the rules MISP generates, none a contributor wrote (snort attributes)
    private static function withoutCraftedRules(array $event)
    {
        $generated = function (array $attributes) {
            return array_values(array_filter($attributes, function ($attribute) {
                return $attribute['type'] !== 'snort';
            }));
        };
        if (!empty($event['Attribute'])) {
            $event['Attribute'] = $generated($event['Attribute']);
        }
        foreach ($event['Object'] ?? [] as $k => $object) {
            if (!empty($object['Attribute'])) {
                $event['Object'][$k]['Attribute'] = $generated($object['Attribute']);
            }
        }
        return $event;
    }

    private function convertFromEventFormat($attributes, $event, $options = array())
    {
        $rearranged = array();
        foreach ($attributes as $attribute) {
            $attributeTag = array();
            if (!empty($attribute['AttributeTag'])) {
                $attributeTag = $attribute['AttributeTag'];
                unset($attribute['AttributeTag']);
            }
            $rearranged[] = array(
                'Attribute' => $attribute,
                'AttributeTag' => $attributeTag,
                'Event' => $event['Event']
            );
        }
        $this->export(
            $rearranged,
            $options['user']['nids_sid']
        );
        return true;
    }

    private function convertFromEventFormatObject($objects, $event, $options = array())
    {
        $rearranged = array();
        foreach ($objects as $object) {
            if (empty($object['Attribute'])) {
                continue; // skip empty objects
            }

            if ($object['name'] === 'network-connection' || $object['name'] === 'ddos') {
                $objectTag = array();
                foreach ($object['Attribute'] as $attribute) {
                    if (!empty($attribute['AttributeTag'])) {
                        $objectTag = array_merge($objectTag, $attribute['AttributeTag']);
                        unset($attribute['AttributeTag']);
                    }
                }

                $rearranged[] = array(
                    'Attribute' => $object, // Using 'Attribute' instead of 'Object' to comply with function export
                    'AttributeTag' => $objectTag, // Using 'AttributeTag' instead of 'ObjectTag' to comply with function export
                    'Event' => $event['Event']
                );
            } else { // In case no custom export exists for the object, the approach falls back to the attribute case
                $this->convertFromEventFormat($object['Attribute'], $event, $options);
            }
        }

        $this->export(
            $rearranged,
            $options['user']['nids_sid']
        );
        return true;
    }

    public function header()
    {
        $this->explain();
        return '';
    }

    public function footer()
    {
        return implode ("\n", $this->rules);
    }

    public function separator()
    {
        return '';
    }

    protected function explain()
    {
        $this->rules[] = '# MISP export of IDS rules - optimized for '.$this->format;
        $this->rules[] = '#';
        $this->rules[] = '# These NIDS rules contain some variables that need to exist in your configuration.';
        $this->rules[] = '# Make sure you have set:';
        $this->rules[] = '#';
        $this->rules[] = '# $HOME_NET     - Your internal network range';
        $this->rules[] = '# $EXTERNAL_NET - The network considered as outside';
        $this->rules[] = '# $SMTP_SERVERS - All your internal SMTP servers';
        $this->rules[] = '# $HTTP_PORTS   - The ports used to contain HTTP traffic (not required with suricata export)';
        $this->rules[] = '# ';
    }

    protected function export($items, $startSid)
    {
        // generate the rules
        foreach ($items as $item) {
            // retrieve all tags for this item to add them to the msg
            $tagsArray = [];
            if (!empty($item['AttributeTag'])) {
                foreach ($item['AttributeTag'] as $tag_attr) {
                    if (array_key_exists('name', $tag_attr['Tag'])) {
                        $tagsArray[] = self::escapeMsgText($tag_attr['Tag']['name']);
                    }
                }
            }
            if (!empty($item['Event']['EventTag'])) {
                foreach ($item['Event']['EventTag'] as $tag_event) {
                    if (array_key_exists('name', $tag_event['Tag'])) {
                        $tagsArray[] = self::escapeMsgText($tag_event['Tag']['name']);
                    }
                }
            }
            $ruleFormatMsgTags = implode(",", $tagsArray);

            # proto src_ip src_port direction dst_ip dst_port msg rule_content tag sid rev
            $ruleFormatMsg = 'msg: "MISP e' . $item['Event']['id'] . ' [' . $ruleFormatMsgTags . '] %s"';
            $ruleFormatReference = 'reference:url,' . Configure::read('MISP.baseurl') . '/events/view/' . $item['Event']['id'];
            $ruleFormat = '%salert %s %s %s %s %s %s (' . $ruleFormatMsg . '; %s %s classtype:' . $this->classtype . '; sid:%d; rev:%d; priority:' . $item['Event']['threat_level_id'] . '; ' . $ruleFormatReference . ';) ';

            $sid = $startSid + ($item['Attribute']['id'] * 10); // leave 9 possible rules per attribute type
            $sid++;

            if (!empty($item['Attribute']['type'])) { // item is an 'Attribute'
                switch ($item['Attribute']['type']) {
                    // LATER nids - test all the snort attributes
                    // LATER nids - add the tag keyword in the rules to capture network traffic
                    // LATER nids - sanitize every $attribute['value'] to not conflict with snort
                    case 'ip-dst':
                    case 'ip-dst|port':
                        $this->ipDstRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'ip-src':
                    case 'ip-src|port':
                        $this->ipSrcRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'email':
                        $this->emailSrcRule($ruleFormat, $item['Attribute'], $sid);
			            $sid++;
                        $this->emailDstRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'email-src':
                        $this->emailSrcRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'email-dst':
                        $this->emailDstRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'email-subject':
                        $this->emailSubjectRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'email-attachment':
                        $this->emailAttachmentRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'domain':
                        $this->domainRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'domain|ip':
                        $this->domainIpRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'hostname':
                        $this->hostnameRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'url':
                        $this->urlRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'user-agent':
                        $this->userAgentRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'ja3-fingerprint-md5':
                        $this->ja3Rule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'ja3s-fingerprint-md5': // Attribute type doesn't exists yet (2020-12-10) but ready when created.
                        $this->ja3sRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'snort':
                        $this->snortRule($item['Attribute'], $sid, $ruleFormatMsg, $ruleFormatReference);
                        // no break
                    default:
                        break;
                }

            } else if (!empty($item['Attribute']['name'])) { // Item is an 'Object'

                switch ($item['Attribute']['name']) {
                    case 'network-connection':
                        $this->networkConnectionRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    case 'ddos':
                        $this->ddosRule($ruleFormat, $item['Attribute'], $sid);
                        break;
                    default:
                        break;
                }

            }
        }
    }

    protected function networkConnectionRule($ruleFormat, $object, &$sid)
    {
        $header = self::objectRuleHeader(NidsExport::getObjectAttributes($object), 'layer4-protocol');
        if ($header === null) {
            return;
        }
        list($protocol, $srcIp, $srcPort, $dstIp, $dstPort) = $header;
        $this->rules[] = sprintf(
            $ruleFormat,
            false,
            $protocol,                                          // proto
            $srcIp,                                             // src_ip
            $srcPort,                                           // src_port
            '->',                                               // direction
            $dstIp,                                             // dst_ip
            $dstPort,                                           // dst_port
            'Network connection between ' . self::escapeMsgArg($srcIp) . ' and ' . self::escapeMsgArg($dstIp), // msg
            '',                                                 // rule_content
            '',                                                 // tag
            $sid,                                               // sid
            1                                                   // rev
            );
    }

    protected function ddosRule($ruleFormat, $object, &$sid)
    {
        $header = self::objectRuleHeader(NidsExport::getObjectAttributes($object), 'protocol');
        if ($header === null) {
            return;
        }
        list($protocol, $srcIp, $srcPort, $dstIp, $dstPort) = $header;
        $this->rules[] = sprintf(
            $ruleFormat,
            false,
            $protocol,                                          // proto
            $srcIp,                                             // src_ip
            $srcPort,                                           // src_port
            '->',                                               // direction
            $dstIp,                                             // dst_ip
            $dstPort,                                           // dst_port
            'DDOS attack detected between ' . self::escapeMsgArg($srcIp) . ' and ' . self::escapeMsgArg($dstIp), // msg
            '',                                                 // rule_content
            '',                                                 // tag
            $sid,                                               // sid
            1                                                   // rev
            );
    }

    /**
     * Protocol, source ip and port, destination ip and port of an object's rule; null when
     * a value fails its check, as a raw value could end the header and add rules of its own.
     */
    protected static function objectRuleHeader(array $attributes, $protocolRelation)
    {
        $protocol = strtolower((string)($attributes[$protocolRelation] ?? 'ip'));
        if (!in_array($protocol, ['ip', 'tcp', 'udp', 'icmp'], true)) {
            return null;
        }
        $header = [$protocol];
        $defaults = ['ip-src' => '$HOME_NET', 'src-port' => 'any', 'ip-dst' => '$HOME_NET', 'dst-port' => 'any'];
        foreach ($defaults as $relation => $default) {
            if (!array_key_exists($relation, $attributes)) {
                $header[] = $default;
                continue;
            }
            $value = (string)$attributes[$relation];
            $valid = substr($relation, -4) === 'port' ? self::isPort($value) : self::isIpOrCidr($value);
            if (!$valid) {
                return null;
            }
            $header[] = $value;
        }
        return $header;
    }

    protected static function isPort($value)
    {
        return ctype_digit($value) && strlen($value) <= 5 && (int)$value <= 65535;
    }

    protected static function isIpOrCidr($value)
    {
        $parts = explode('/', $value, 2);
        if (filter_var($parts[0], FILTER_VALIDATE_IP) === false) {
            return false;
        }
        if (!isset($parts[1])) {
            return true;
        }
        $bits = strpos($parts[0], ':') === false ? 32 : 128;
        return ctype_digit($parts[1]) && strlen($parts[1]) <= 3 && (int)$parts[1] <= $bits;
    }

    protected static function getObjectAttributes($object)
    {
        $attributes = array();
        
        foreach ($object['Attribute'] as $attribute) {
            $attributes[$attribute['object_relation']] = $attribute['value'];
        }
        
        return $attributes;
    }

    protected function domainIpRule($ruleFormat, $attribute, &$sid)
    {
        $values = explode('|', $attribute['value']);
        $attributeCopy = $attribute;
        $attributeCopy['value'] = $values[0];
        $this->domainRule($ruleFormat, $attributeCopy, $sid);
        $sid++;
        $attributeCopy['value'] = $values[1];
        $this->ipDstRule($ruleFormat, $attributeCopy, $sid);
        $sid++;
        $this->ipSrcRule($ruleFormat, $attributeCopy, $sid);
    }

    protected function ipDstRule($ruleFormat, $attribute, &$sid)
    {
        $overruled = $this->checkWhitelist($attribute['value']);
        $ipport = NidsExport::getIpPort($attribute);
        $this->rules[] = sprintf(
            $ruleFormat,
                ($overruled) ? '#OVERRULED BY WHITELIST# ' : '',
                'ip',                           // proto
                '$HOME_NET',                    // src_ip
                'any',                          // src_port
                '->',                           // direction
                $ipport[0],         // dst_ip
                $ipport[1],                         // dst_port
                'Outgoing To IP: ' . self::escapeMsgArg($attribute['value']),       // msg
                'flow:not_established,to_server; flowbits:isnotset,outbound_ioc; flowbits:set,outbound_ioc;',                             // rule_content
                '',                             // tag
                $sid,                           // sid
                1                               // rev
                );
    }

    protected function ipSrcRule($ruleFormat, $attribute, &$sid)
    {
        $overruled = $this->checkWhitelist($attribute['value']);
        $ipport = NidsExport::getIpPort($attribute);
        $this->rules[] = sprintf(
            $ruleFormat,
                ($overruled) ? '#OVERRULED BY WHITELIST# ' : '',
                'ip',                           // proto
                $ipport[0],         // src_ip
                $ipport[1],                         // src_port
                '->',                           // direction
                '$HOME_NET',                    // dst_ip
                'any',                          // dst_port
                'Incoming From IP: ' . self::escapeMsgArg($attribute['value']),     // msg
                '',                             // rule_content
                '',                             // tag
                $sid,                           // sid
                1                               // rev
                );
    }

    protected function emailSrcRule($ruleFormat, $attribute, &$sid)
    {
        $overruled = $this->checkWhitelist($attribute['value']);
        $attribute['value'] = NidsExport::replaceIllegalChars($attribute['value']);  // substitute chars not allowed in rule
        $content = 'flow:established,to_server; content:"MAIL FROM|3a|"; nocase; content:"' . $attribute['value'] . '"; fast_pattern; nocase; content:"|0D 0A 0D 0A|"; within:8192;';
        $this->rules[] = sprintf(
            $ruleFormat,
                ($overruled) ? '#OVERRULED BY WHITELIST# ' : '',
                'tcp',                          // proto
                '$EXTERNAL_NET',                // src_ip
                'any',                          // src_port
                '->',                           // direction
                '$SMTP_SERVERS',                // dst_ip
                '25',                           // dst_port
                'Source Email Address: ' . self::escapeMsgArg($attribute['value']),     // msg
                $content,                       // rule_content
                'tag:session,600,seconds;',     // tag
                $sid,                           // sid
                1                               // rev
                );
    }

    protected function emailDstRule($ruleFormat, $attribute, &$sid)
    {
        $overruled = $this->checkWhitelist($attribute['value']);
        $attribute['value'] = NidsExport::replaceIllegalChars($attribute['value']);  // substitute chars not allowed in rule
        $content = 'flow:established,to_server; content:"RCPT TO|3a|"; nocase; content:"' . $attribute['value'] . '"; fast_pattern; nocase; content:"|0D 0A 0D 0A|"; within:8192;';
        $this->rules[] = sprintf(
            $ruleFormat,
                ($overruled) ? '#OVERRULED BY WHITELIST# ' : '',
                'tcp',                          // proto
                '$EXTERNAL_NET',                // src_ip
                'any',                          // src_port
                '->',                           // direction
                '$SMTP_SERVERS',                // dst_ip
                '25',                           // dst_port
                'Destination Email Address: ' . self::escapeMsgArg($attribute['value']),    // msg
                $content,                       // rule_content
                'tag:session,600,seconds;',     // tag
                $sid,                           // sid
                1                               // rev
                );
    }

    protected function emailSubjectRule($ruleFormat, $attribute, &$sid)
    {
        // LATER nids - email-subject rule might not match because of line-wrapping
        $overruled = $this->checkWhitelist($attribute['value']);
        $attribute['value'] = NidsExport::replaceIllegalChars($attribute['value']);  // substitute chars not allowed in rule
        $content = 'flow:established,to_server; content:"Subject|3a|"; nocase; content:"' . $attribute['value'] . '"; fast_pattern; nocase; content:"|0D 0A 0D 0A|"; within:8192;';
        $this->rules[] = sprintf(
            $ruleFormat,
                ($overruled) ? '#OVERRULED BY WHITELIST# ' : '',
                'tcp',                          // proto
                '$EXTERNAL_NET',                // src_ip
                'any',                          // src_port
                '->',                           // direction
                '$SMTP_SERVERS',                // dst_ip
                '25',                           // dst_port
                'Bad Email Subject',            // msg
                $content,                       // rule_content
                'tag:session,600,seconds;',     // tag
                $sid,                           // sid
                1                               // rev
                );
    }

    protected function emailAttachmentRule($ruleFormat, $attribute, &$sid)
    {
        // LATER nids - email-attachment rule might not match because of line-wrapping
        $overruled = $this->checkWhitelist($attribute['value']);
        $attribute['value'] = NidsExport::replaceIllegalChars($attribute['value']);  // substitute chars not allowed in rule
        $content = 'flow:established,to_server; content:"Content-Disposition|3a| attachment|3b| filename|3d 22|"; content:"' . $attribute['value'] . '|22|"; fast_pattern; content:"|0D 0A 0D 0A|"; within:8192;';
        $this->rules[] = sprintf(
            $ruleFormat,
                ($overruled) ? '#OVERRULED BY WHITELIST# ' : '',
                'tcp',                          // proto
                '$EXTERNAL_NET',                // src_ip
                'any',                          // src_port
                '->',                           // direction
                '$SMTP_SERVERS',                // dst_ip
                '25',                           // dst_port
                'Bad Email Attachment',         // msg
                $content,                       // rule_content // LATER nids - test and finetune this snort rule https://secure.wikimedia.org/wikipedia/en/wiki/MIME#Content-Disposition
                'tag:session,600,seconds;',     // tag
                $sid,                           // sid
                1                               // rev
                );
    }

    protected function hostnameRule($ruleFormat, $attribute, &$sid)
    {
        $overruled = $this->checkWhitelist($attribute['value']);
        $attribute['value'] = NidsExport::replaceIllegalChars($attribute['value']);  // substitute chars not allowed in rule
        $content = 'content:"|01 00 00 01 00 00 00 00 00 01|"; depth:10; offset:2; content:"' . NidsExport::dnsNameToRawFormat($attribute['value'], 'hostname') . '"; fast_pattern; nocase;';
        $this->rules[] = sprintf(
            $ruleFormat,
                ($overruled) ? '#OVERRULED BY WHITELIST# ' : '',
                'udp',                          // proto
                'any',                          // src_ip
                'any',                          // src_port
                '->',                           // direction
                'any',                          // dst_ip
                '53',                           // dst_port
                'Hostname: ' . self::escapeMsgArg($attribute['value']),     // msg
                $content,                       // rule_content
                '',                             // tag
                $sid,                           // sid
                1                               // rev
        );
        $sid++;
        $this->rules[] = sprintf(
            $ruleFormat,
                ($overruled) ? '#OVERRULED BY WHITELIST# ' : '',
                'tcp',                          // proto
                'any',                          // src_ip
                'any',                          // src_port
                '->',                           // direction
                'any',                          // dst_ip
                '53',                           // dst_port
                'Hostname: ' . self::escapeMsgArg($attribute['value']),     // msg
                $content. ' flow:established;',         // rule_content
                '',                             // tag
                $sid,                           // sid
                1                               // rev
        );
        $sid++;
        // also do http requests
        $content = 'flow:to_server,established; content: "Host|3a| ' . $attribute['value'] . '"; nocase; http_header; pcre: "/(^|[^A-Za-z0-9-\.])' . preg_quote($attribute['value']) . '[^A-Za-z0-9-\.]/H";';
        $this->rules[] = sprintf(
            $ruleFormat,
            ($overruled) ? '#OVERRULED BY WHITELIST# ' : '',
                'tcp',                      // proto
                '$HOME_NET',                    // src_ip
                'any',                          // src_port
                '->',                           // direction
                '$EXTERNAL_NET',                // dst_ip
                '$HTTP_PORTS',                  // dst_port
                'Outgoing HTTP Hostname: ' . self::escapeMsgArg($attribute['value']),       // msg
                $content,                       // rule_content
                'tag:session,600,seconds;',     // tag
                $sid,                           // sid
                1                               // rev
        );
    }

    protected function domainRule($ruleFormat, $attribute, &$sid)
    {
        $overruled = $this->checkWhitelist($attribute['value']);
        $attribute['value'] = NidsExport::replaceIllegalChars($attribute['value']);  // substitute chars not allowed in rule
        $content = 'content:"|01 00 00 01 00 00 00 00 00 01|"; depth:10; offset:2; content:"' . NidsExport::dnsNameToRawFormat($attribute['value']) . '"; fast_pattern; nocase;';
        $this->rules[] = sprintf(
            $ruleFormat,
                ($overruled) ? '#OVERRULED BY WHITELIST# ' : '',
                'udp',                          // proto
                'any',                          // src_ip
                'any',                          // src_port
                '->',                           // direction
                'any',                          // dst_ip
                '53',                           // dst_port
                'Domain: ' . self::escapeMsgArg($attribute['value']),       // msg
                $content,                       // rule_content
                '',                             // tag
                $sid,                           // sid
                1                               // rev
                );
        $sid++;
        $this->rules[] = sprintf(
            $ruleFormat,
                ($overruled) ? '#OVERRULED BY WHITELIST# ' : '',
                'tcp',                          // proto
                'any',                          // src_ip
                'any',                          // src_port
                '->',                           // direction
                'any',                          // dst_ip
                '53',                           // dst_port
                'Domain: ' . self::escapeMsgArg($attribute['value']),       // msg
                $content. ' flow:established;',         // rule_content
                '',                             // tag
                $sid,                           // sid
                1                               // rev
                );
        $sid++;
        // also do http requests,
        $content = 'flow:to_server,established; content: "Host|3a|"; nocase; http_header; content:"' . $attribute['value'] . '"; fast_pattern; nocase; http_header; pcre: "/(^|[^A-Za-z0-9-])' . preg_quote($attribute['value']) . '[^A-Za-z0-9-\.]/H";';
        $this->rules[] = sprintf(
            $ruleFormat,
            ($overruled) ? '#OVERRULED BY WHITELIST# ' : '',
                'tcp',                      // proto
                '$HOME_NET',                    // src_ip
                'any',                          // src_port
                '->',                           // direction
                '$EXTERNAL_NET',                // dst_ip
                '$HTTP_PORTS',                  // dst_port
                'Outgoing HTTP Domain: ' . self::escapeMsgArg($attribute['value']),     // msg
                $content,                       // rule_content
                'tag:session,600,seconds;',     // tag
                $sid,                           // sid
                1                               // rev
        );
    }

    protected function urlRule($ruleFormat, $attribute, &$sid)
    {
        // TODO in hindsight, an url should not be excluded given a host or domain name.
        //$hostpart = parse_url($attribute['value'], PHP_URL_HOST);
        //$overruled = $this->checkNames($hostpart);
        $overruled = $this->checkWhitelist($attribute['value']);
        $attribute['value'] = NidsExport::replaceIllegalChars($attribute['value']);  // substitute chars not allowed in rule
        $content = 'flow:to_server,established; content:"' . $attribute['value'] . '"; nocase; http_uri;';
        $this->rules[] = sprintf(
            $ruleFormat,
                ($overruled) ? '#OVERRULED BY WHITELIST# ' : '',
                'tcp',                          // proto
                '$HOME_NET',                    // src_ip
                'any',                          // src_port
                '->',                           // direction
                '$EXTERNAL_NET',                // dst_ip
                '$HTTP_PORTS',                  // dst_port
                'Outgoing HTTP URL: ' . self::escapeMsgArg($attribute['value']),        // msg
                $content,                       // rule_content
                'tag:session,600,seconds;',     // tag
                $sid,                           // sid
                1                               // rev
                );
    }

    protected function userAgentRule($ruleFormat, $attribute, &$sid)
    {
        $overruled = $this->checkWhitelist($attribute['value']);
        $attribute['value'] = NidsExport::replaceIllegalChars($attribute['value']);  // substitute chars not allowed in rule
        $content = 'flow:to_server,established; content:"' . $attribute['value'] . '"; http_header;';
        $this->rules[] = sprintf(
            $ruleFormat,
                ($overruled) ? '#OVERRULED BY WHITELIST# ' : '',
                'tcp',                      // proto
                '$HOME_NET',                    // src_ip
                'any',                          // src_port
                '->',                           // direction
                '$EXTERNAL_NET',                // dst_ip
                '$HTTP_PORTS',                  // dst_port
                'Outgoing User-Agent: ' . self::escapeMsgArg($attribute['value']),      // msg
                $content,                       // rule_content
                'tag:session,600,seconds;',     // tag
                $sid,                           // sid
                1                               // rev
        );
    }

    protected function ja3Rule($ruleFormat, $attribute, &$sid)
    {
        //Empty because Snort doesn't support JA3 Rules
    }

    protected function ja3sRule($ruleFormat, $attribute, &$sid)
    {
        //Empty because Snort doesn't support JA3S Rules
    }

    protected function snortRule($attribute, &$sid, $ruleFormatMsg, $ruleFormatReference)
    {
        // LATER nids - test using lots of snort rules, some rules don't contain all the necessary to be a valid rule.

        // store the value in the rule, but also strip out the newlines
        $tmpRule = str_replace(array("\r","\n"), " ", $attribute['value']);

        // rebuild the rule by overwriting the different keywords using preg_replace()
        //   sid       - '/sid\s*:\s*[0-9]+\s*;/'
        //   rev       - '/rev\s*:\s*[0-9]+\s*;/'
        //   classtype - '/classtype:[a-zA-Z_-]+;/'
        //   msg       - '/msg\s*:\s*".*?"\s*;/'
        //   reference - '/reference\s*:\s*.+?;/'
        //   tag       - '/tag\s*:\s*.+?;/'
        $replaceCount = array();
        $tmpRule = preg_replace('/sid\s*:\s*[0-9]+\s*;/', 'sid:' . $sid . ';', $tmpRule, -1, $replaceCount['sid']);
        if (null === $tmpRule) {
            return false;
        }   // don't output the rule on error with the regex
        $tmpRule = preg_replace('/rev\s*:\s*[0-9]+\s*;/', 'rev:1;', $tmpRule, -1, $replaceCount['rev']);
        if (null === $tmpRule) {
            return false;
        }   // don't output the rule on error with the regex
        $tmpRule = preg_replace('/classtype:[a-zA-Z_-]+;/', 'classtype:' . $this->classtype . ';', $tmpRule, -1, $replaceCount['classtype']);
        if (null === $tmpRule) {
            return false;
        }   // don't output the rule on error with the regex
        $tmpRule = preg_replace('/msg\s*:\s*"(.*?)"\s*;/', sprintf($ruleFormatMsg, 'snort-rule | $1') . ';', $tmpRule, -1, $replaceCount['msg']);
        if (null === $tmpRule) {
            return false;
        }   // don't output the rule on error with the regex
        $tmpRule = preg_replace('/reference\s*:\s*.+?;/', $ruleFormatReference . ';', $tmpRule, -1, $replaceCount['reference']);
        if (null === $tmpRule) {
            return false;
        }   // don't output the rule on error with the regex
        $tmpRule = preg_replace('/reference\s*:\s*.+?;/', $ruleFormatReference . ';', $tmpRule, -1, $replaceCount['reference']);
        if (null === $tmpRule) {
            return false;
        }   // don't output the rule on error with the regex
        // FIXME nids -  implement priority overwriting

        // some values were not replaced, so we need to add them ourselves, and insert them in the rule
        $extraForRule = "";
        if (0 === $replaceCount['sid']) {
            $extraForRule .= 'sid:' . $sid . ';';
        }
        if (0 === $replaceCount['rev']) {
            $extraForRule .= 'rev:1;';
        }
        if (0 === $replaceCount['classtype']) {
            $extraForRule .= 'classtype:' . $this->classtype . ';';
        }
        if (0 === $replaceCount['msg']) {
            $extraForRule .= $ruleFormatMsg . ';';
        }
        if (0 === $replaceCount['reference']) {
            $extraForRule .= $ruleFormatReference . ';';
        }
        $tmpRule = preg_replace('/;\s*\)/', '; ' . $extraForRule . ')', $tmpRule);
        // finally the rule is cleaned up and can be outputted
        $this->rules[] = $tmpRule;
        return true;
    }

    /**
     * Converts a DNS name to a raw format usable in NIDS like Snort.
     *   example host: foobar.com becomes |01||06|foobar|03|com|00|
     *   example domain: foobar.com becomes |06|foobar|03|com|00|
     * @param string $name dns name to be converted
     * @param string $type the type of dns name - domain (default) or hostname
     * @return string raw snort compatible format of the dns name
     */
    protected static function dnsNameToRawFormat($name, $type='domain')
    {
        $rawName = "";
        if ('hostname' == $type) {
            $rawName = '|01|';
        }
        // explode using the dot
        $explodedNames = explode('.', $name);
        // for each part
        foreach ($explodedNames as $explodedName) {
            // count the length of the part, and add |length| before
            $length = strlen($explodedName);
            if ($length > 255) {
                CakeLog::notice('WARNING: DNS name is too long for RFC: '.$name);
            }
            $hexLength = dechex($length);
            if (1 == strlen($hexLength)) {
                $hexLength = '0' . $hexLength;
            }
            $rawName .= '|' . $hexLength . '|' . $explodedName;
        }
        // put all together
        $rawName .= '|00|';
        // and append |00| to terminate the name
        return $rawName;
    }

    /**
     * Converts a DNS name to a MS DNS log format.
     * Practical usage is to use these strings to search in logfiles
     *   example: foobar.com becomes (6)foobar(3)com(0)
     * @param string $name dns name to be converted
     * @return string raw snort compatible format of the dns name
     */
    protected static function dnsNameToMSDNSLogFormat($name)
    {
        $rawName = "";
        // in MS DNS log format we can't use (0) to distinguish between hostname and domain (including subdomains)
        // explode using the dot
        $explodedNames = explode('.', $name);
        // for each part
        foreach ($explodedNames as $explodedName) {
            // count the length of the part, and add |length| before
            $length = strlen($explodedName);
            if ($length > 255) {
                CakeLog::notice('WARNING: DNS name is too long for RFC: '.$name);
            }
            $hexLength = dechex($length);
            $rawName .= '(' . $hexLength . ')' . $explodedName;
        }
        // put all together
        $rawName .= '(0)';
        // and append (0) to terminate the name
        return $rawName;
    }

    // Text for msg: control characters become _, then \ " and ; are backslash escaped
    protected static function escapeMsgArg($value)
    {
        $value = preg_replace('/[\x00-\x1F\x7F]/', '_', (string)$value);
        return strtr($value, array('\\' => '\\\\', '"' => '\\"', ';' => '\\;'));
    }

    // Same for text embedded in the sprintf format itself, where % has to be doubled
    protected static function escapeMsgText($value)
    {
        return str_replace('%', '%%', self::escapeMsgArg($value));
    }

    /**
     * Replaces characters that are not allowed in a signature.
     *   example: " is converted to |22|
     * @param string $value
     */
    protected static function replaceIllegalChars($value)
    {
        $replace_pairs = array(
            '|' => '|7c|', // Needs to stay on top !
            '"' => '|22|',
            ';' => '|3b|',
            ':' => '|3a|',
            '\\' => '|5c|',
            '0x' => '|30 78|'
        );
        $value = strtr($value, $replace_pairs);
        // control characters last, so the |hh| they produce is not escaped again
        return preg_replace_callback('/[\x00-\x1F\x7F]/', function ($m) {
            return '|' . sprintf('%02x', ord($m[0])) . '|';
        }, $value);
    }

    /**
     * @deprecated
     * @param $value
     * @return false
     */
    protected function checkWhitelist($value)
    {
        return false;
    }

    protected static function getProtocolPort($protocol, $customPort)
    {
        if ($customPort == null) {
            switch ($protocol) {
            case "http":
                return '$HTTP_PORTS';
            case "https":
                return '443';
            case "ssh":
                return '22';
            case "ftp":
                return '[20,21]';
            default:
                return 'any';
            }
        } else {
            return $customPort;
        }
    }

    protected static function getCustomIP($customIP)
    {
        if (filter_var($customIP, FILTER_VALIDATE_IP)) {
            return $customIP;
        } else {
            return '$EXTERNAL_NET';
        }
    }

    /**
     * @param array $attribute
     * @return array|string[]
     */
    protected static function getIpPort($attribute)
    {
        if (strpos($attribute['type'], 'port') !== false) {
            return explode('|', $attribute['value']);
        } else {
            return [$attribute['value'], 'any'];
        }
    }
}
