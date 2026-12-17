<?php

App::uses('Component', 'Controller');

class RestSearchComponent extends Component
{
    // Scopes whose model applies the offset filter: list one only once it does, the header claims it
    const OFFSET_SCOPES = ['Attribute', 'Event', 'Object', 'GalaxyCluster', 'EventReport', 'Note', 'Opinion', 'Relationship', 'Collection', 'Tag', 'Organisation'];

    //This array determines the order for ordered_url_params, as a result it is not advised to remove or change existing values
    public $paramArray = array(
        'Attribute' => [
            'returnFormat',
            'value',
            'value_cidr',
            'value_search',
            'value1',
            'value2',
            'type',
            'category',
            'org',
            'org_id',
            'orgc_id',
            'tags',
            'searchall',
            'from',
            'to',
            'last',
            'eventid',
            'withAttachments',
            'uuid',
            'publish_timestamp',
            'published',
            'timestamp',
            'enforceWarninglist',
            'to_ids',
            'deleted',
            'includeEventUuid',
            'event_timestamp',
            'threat_level_id',
            'includeEventTags',
            'includeProposals',
            'limit',
            'page',
            'requested_attributes',
            'includeContext',
            'headerless',
            'includeWarninglistHits',
            'attackGalaxy',
            'object_relation',
            'includeSightings',
            'includeCorrelations',
            'includeDecayScore',
            'decayingModel',
            'excludeDecayed',
            'modelOverrides',
            'includeFullModel',
            'score',
            'attribute_timestamp',
            'first_seen',
            'last_seen',
            'eventinfo',
            'sharinggroup',
            'allow_proposal_blocking',
            'flatten',
            'list',
            'event_ids',
            'includeAllTags',
            'includeAttributeUuid',
            'includeGalaxy',
            'order',
            'policy',
            'walled_garden',
            'ns',
            'email',
            'serial',
            'refresh',
            'retry',
            'expiry',
            'minimum_ttl',
            'ttl',
            'hash_type',
            'escape_formulas_literal',
            'attribute_created',
            'query',
            'exclude_crafted'
        ],
        'Event' => [
            'returnFormat',
            'value',
            'value_cidr',
            'value_search',
            'type',
            'category',
            'org',
            'org_id',
            'orgc_id',
            'tags',
            'searchall',
            'from',
            'to',
            'last',
            'eventid',
            'withAttachments',
            'is_extended',
            'is_extension',
            'metadata',
            'uuid',
            'publish_timestamp',
            'timestamp',
            'event_timestamp', // redundant, but kept for backwards compatibility
            'event_tags',
            'published',
            'enforceWarninglist',
            'sgReferenceOnly',
            'limit',
            'page',
            'requested_attributes',
            'includeContext',
            'headerless',
            'includeWarninglistHits',
            'attackGalaxy',
            'to_ids',
            'deleted',
            'excludeLocalTags',
            'date',
            'includeSightingdb',
            'tag',
            'object_relation',
            'threat_level_id',
            'eventinfo',
            'sharinggroup',
            'idList',
            'includeAllTags',
            'includeAttachments',
            'event_uuid',
            'distribution',
            'sharing_group_id',
            'disableSiteAdmin',
            'flatten',
            'blockedAttributeTags',
            'eventsExtendingUuid',
            'is_extended',
            'extensionList',
            'excludeGalaxy',
            'includeAnalystData',
            'includeRelatedTags',
            'includeDecayScore',
            'includeScoresOnEvent',
            'includeFeedCorrelations',
            'includeServerCorrelations',
            'noEventReports',
            'noShadowAttributes',
            'order',
            'protected',
            'includeGranularCorrelations',
            'policy',
            'walled_garden',
            'ns',
            'email',
            'serial',
            'refresh',
            'retry',
            'expiry',
            'minimum_ttl',
            'ttl',
            'org.sector',
            'org.local',
            'org.nationality',
            'galaxy.*',
            'attackGalaxy',
            'hash_type',
            'escape_formulas_literal',
            'query',
            'exclude_crafted'
        ],
        'Object' => [
            'returnFormat',
            'value',
            'value_cidr',
            'value_search',
            'type',
            'category',
            'org',
            'tags',
            'first_seen',
            'last_seen',
            'from',
            'to',
            'last',
            'eventid',
            'withAttachments',
            'uuid',
            'publish_timestamp',
            'published',
            'timestamp',
            'enforceWarninglist',
            'to_ids',
            'deleted',
            'includeEventUuid',
            'event_timestamp',
            'limit',
            'page',
            'includeWarninglistHits',
            'object_relation',
            'metadata',
            'includeAllTags',
            'includeSightingdb',
            'object_name',
            'object_template_uuid',
            'object_template_version',
            'order',
            'query'
        ],
        'Sighting' => [
            'context',
            'returnFormat',
            'id',
            'uuid',
            'type',
            'from',
            'to',
            'last',
            'org_id',
            'source',
            'includeAttribute',
            'includeEvent',
            'includeUuid',
            'escape_formulas_literal',
        ],
        'GalaxyCluster' => [
            'page',
            'limit',
            'id',
            'uuid',
            'galaxy_id',
            'galaxy_uuid',
            'version',
            'distribution',
            'org_id',
            'orgc_id',
            'tag_name',
            'custom',
            'sgReferenceOnly',
            'minimal',
            'list',
            'first',
            'count',
            'order',
            'elements',
            'value',
            'type',
            'returnFormat',
            'query'
        ],
        'EventReport' => [
            'page',
            'limit',
            'order',
            'returnFormat',
            'query'
        ],
        'Note' => [
            'page',
            'limit',
            'order',
            'returnFormat',
            'query'
        ],
        'Opinion' => [
            'page',
            'limit',
            'order',
            'returnFormat',
            'query'
        ],
        'Relationship' => [
            'page',
            'limit',
            'order',
            'returnFormat',
            'query'
        ],
        'Collection' => [
            'page',
            'limit',
            'order',
            'returnFormat',
            'query'
        ],
        'Tag' => [
            'page',
            'limit',
            'order',
            'returnFormat',
            'query'
        ],
        'Organisation' => [
            'page',
            'limit',
            'order',
            'returnFormat',
            'query'
        ],
    );

    /**
     * Checks the offset filter, run once the role's limit has replaced a missing one. The offset
     * stays in $filters, cast, only where the model applies it: not next to page, not for a count.
     *
     * @param array $filters
     * @param string $scope
     * @param string $returnFormat
     * @return int|null the offset applied, for X-Result-Offset
     * @throws BadRequestException
     */
    public function offset(array &$filters, $scope, $returnFormat)
    {
        if (!isset($filters['offset'])) {
            return null;
        }
        $offset = $filters['offset'];
        unset($filters['offset']);
        if (isset($filters['page'])) {
            return null;
        }
        if (!(is_int($offset) && $offset >= 0) && !(is_string($offset) && ctype_digit($offset))) {
            throw new BadRequestException(__('The offset must be a non-negative integer.'));
        }
        // the models' own cast: a limit of "abc" is no limit
        if ((int)($filters['limit'] ?? 0) <= 0) {
            throw new BadRequestException(__('The offset needs a limit.'));
        }
        if ($returnFormat === 'count' || !in_array($scope, self::OFFSET_SCOPES, true)) {
            return null;
        }
        $filters['offset'] = (int)$offset;
        return $filters['offset'];
    }

    public function getFilename($filters, $scope, $responseType)
    {
        $filename = false;
        if ($scope === 'Event') {
            $filename = 'misp.event.';
            if (!empty($filters['eventid']) && !is_array($filters['eventid'])) {
                if (Validation::uuid(trim($filters['eventid']))) {
                    $filename .= trim($filters['eventid']);
                } else if (!empty(intval(trim($filters['eventid'])))) {
                    $filename .= intval(trim($filters['eventid']));
                }
            } else {
                $filename .= 'list';
            }
        } else {
            $filename = 'misp.' . Inflector::tableize($scope) . '_search.' . $filters['returnFormat'] . '.' . time();
        }
        if ($filename !== false) {
            $filename .= '.' . $responseType;
        }
        return $filename;
    }
}
