<?php
App::uses('AppHelper', 'View/Helper');

/**
 * A proposal (ShadowAttribute) as the proposals index draws it, in its table
 * and in its card (ShadowAttributes/index_card): what it proposes, what it
 * changes in the attribute it is about, and who proposed it. Styled by
 * proposals-index.css (.prp-*).
 */
class ProposalProfileHelper extends AppHelper
{
    /**
     * @return string 'add' (a new attribute), 'change' or 'delete'
     */
    public function kind(array $proposal)
    {
        if (!empty($proposal['proposal_to_delete'])) {
            return 'delete';
        }
        return empty($proposal['old_id']) ? 'add' : 'change';
    }

    public function kindPill(array $proposal)
    {
        $kinds = [
            'add' => ['fas fa-plus', __('New attribute'), __('Proposes adding this attribute to the event')],
            'change' => ['fas fa-pen', __('Proposed change'), __('Proposes changing attribute #%s', $proposal['old_id'] ?? '')],
            'delete' => ['fas fa-trash', __('Deletion proposed'), __('Proposes removing attribute #%s', $proposal['old_id'] ?? '')],
        ];
        $kind = $this->kind($proposal);
        [$icon, $label, $title] = $kinds[$kind];
        return sprintf(
            '<span class="prp-kind is-%s" title="%s"><i class="%s" aria-hidden="true"></i>%s</span>',
            $kind,
            h($title),
            $icon,
            h($label)
        );
    }

    /**
     * What a change proposal changes in its attribute, as attribute_value
     * lists it under the attribute: label, current value, proposed value.
     *
     * @param array $proposal
     * @param array|null $current the attribute as it stands
     * @return array[]
     */
    public function changes(array $proposal, $current)
    {
        if (empty($current)) {
            return [];
        }
        $changes = [];
        foreach (['category' => __('Category'), 'type' => __('Type'), 'value' => __('Value'), 'comment' => __('Comment')] as $key => $label) {
            if ((string)($proposal[$key] ?? '') !== (string)($current[$key] ?? '')) {
                $changes[] = [$label, (string)($current[$key] ?? ''), (string)($proposal[$key] ?? '')];
            }
        }
        if (!empty($proposal['to_ids']) !== !empty($current['to_ids'])) {
            $changes[] = [
                __('IDS'),
                empty($current['to_ids']) ? __('no') : __('yes'),
                empty($proposal['to_ids']) ? __('no') : __('yes'),
            ];
        }
        return $changes;
    }

    /**
     * The card's facts for a change: each field it changes, from its current
     * value to the proposed one; for a deletion or a change whose attribute
     * is gone, that it is gone. Label => markup, as the attribute card's
     * facts.
     */
    public function changeFacts(array $proposal, $current)
    {
        $kind = $this->kind($proposal);
        if ($kind === 'add') {
            return [];
        }
        if (empty($current)) {
            return [__('Attribute') => sprintf(
                '<span class="prp-gone"><i class="fas fa-circle-question" aria-hidden="true"></i>%s</span>',
                h(__('#%s is gone', $proposal['old_id']))
            )];
        }
        if ($kind === 'delete') {
            return [];
        }
        $changes = $this->changes($proposal, $current);
        if (empty($changes)) {
            return [__('Change') => '<span class="prp-same">' . h(__('Same as the attribute')) . '</span>'];
        }
        $facts = [];
        foreach ($changes as [$label, $was, $now]) {
            $facts[$label] = sprintf(
                '<span class="prp-diff" title="%s"><del>%s</del><i class="fas fa-arrow-right" aria-hidden="true"></i><b>%s</b></span>',
                h(__('%s → %s', $was === '' ? '∅' : $was, $now === '' ? '∅' : $now)),
                $was === '' ? '∅' : h($was),
                $now === '' ? '∅' : h($now)
            );
        }
        return $facts;
    }

    /**
     * The organisation that proposed it.
     */
    public function proposer(array $row)
    {
        $org = (array)($row['Org'] ?? []);
        if (empty($org['name'])) {
            return '';
        }
        $org['id'] = $row['ShadowAttribute']['org_id'] ?? null;
        return $this->_View->element('genericElementsBS5/Badges/organisation', [
            'org' => $org,
            'orgTitle' => __('Proposed by %s', $org['name']),
        ]);
    }
}
