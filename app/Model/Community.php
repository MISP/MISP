<?php
App::uses('AppModel', 'Model');
class Community extends AppModel
{
    public $useTable = false;

    /**
     * @param string $context
     * @param string|null $value
     * @param bool $allContexts list vetted and unvetted communities alike
     * @return array
     */
    public function getCommunityList($context, $value, $allContexts = false)
    {
        try {
            $community_list = FileAccessTool::readJsonFromFile(APP . 'files/community-metadata/defaults.json');
        } catch (Exception $e) {
            throw new NotFoundException(__('Default community list not in the expected format.'));
        }

        $fieldsToCheck = ['name', 'uuid', 'description', 'url', 'sector', 'nationality', 'type', 'org_uuid', 'org_name'];
        foreach ($community_list as $k => $v) {
            if ($allContexts || $v['misp_project_vetted'] === ($context === 'vetted')) {
                $community_list[$k]['id'] = $k + 1;
                $community_list[$k]['Org'] = array('uuid' => $v['org_uuid'], 'name' => $v['org_name']);
            } else {
                unset($community_list[$k]);
                continue;
            }
            if (!empty($value)) {
                $value = mb_strtolower($value);
                $found = false;
                foreach ($fieldsToCheck as $field) {
                    if (strpos(mb_strtolower($v[$field]), $value) !== false) {
                        $found = true;
                        break;
                    }
                }
                if (!$found) {
                    unset($community_list[$k]);
                }
            }
        }
        return array_values($community_list);
    }

    /**
     * The organisations of this instance that host the given communities.
     *
     * @param array $communities As getCommunityList() returns them
     * @return array lowercase org uuid => Organisation id, uuid, name
     */
    public function hostOrgs(array $communities)
    {
        $uuids = [];
        foreach ($communities as $community) {
            if (!empty($community['org_uuid']) && Validation::uuid($community['org_uuid'])) {
                $uuids[] = strtolower($community['org_uuid']);
            }
        }
        if (empty($uuids)) {
            return [];
        }
        $orgs = ClassRegistry::init('Organisation')->find('all', [
            'recursive' => -1,
            'fields' => ['Organisation.id', 'Organisation.uuid', 'Organisation.name'],
            'conditions' => ['Organisation.uuid' => array_values(array_unique($uuids))],
        ]);
        $hosts = [];
        foreach ($orgs as $org) {
            $hosts[strtolower($org['Organisation']['uuid'])] = $org['Organisation'];
        }
        return $hosts;
    }

    /**
     * The country of each nationality the given communities state. The list
     * names some by their adjective ("Slovak"): one that starts exactly one
     * country's name stands for it.
     *
     * @param array $communities As getCommunityList() returns them
     * @return array nationality => ISO 3166-1 alpha-2 code, or null
     */
    public function countryCodes(array $communities)
    {
        $Organisation = ClassRegistry::init('Organisation');
        $codes = [];
        foreach ($communities as $community) {
            $name = trim((string)($community['nationality'] ?? ''));
            if ($name === '' || array_key_exists($name, $codes)) {
                continue;
            }
            $code = $Organisation->getCountryCode($name);
            if ($code === null && mb_strlen($name) >= 4) {
                $matches = array_filter($Organisation->getCountries(), function ($country) use ($name) {
                    return mb_stripos($country, $name) === 0;
                });
                if (count($matches) === 1) {
                    $code = $Organisation->getCountryCode(reset($matches));
                }
            }
            $codes[$name] = $code;
        }
        return $codes;
    }

    /**
     * @param int|string $id Community ID or UUID
     * @return array
     */
    public function getCommunity($id)
    {
        try {
            $community_list = FileAccessTool::readJsonFromFile(APP . 'files/community-metadata/defaults.json');
        } catch (Exception $e) {
            throw new NotFoundException(__('Default community list not in the expected format.'));
        }

        foreach ($community_list as $k => $v) {
            $community_list[$k]['id'] = $k + 1;
            $community_list[$k]['Org'] = array('uuid' => $v['org_uuid'], 'name' => $v['org_name']);
        }

        $lookupField = Validation::uuid($id) ? 'uuid' : 'id';
        foreach ($community_list as $s) {
            if ($s[$lookupField === 'uuid' ? 'uuid' : 'id'] == $id) {
                return $s;
            }
        }
        throw new NotFoundException(__('Community not found.'));
    }
}
