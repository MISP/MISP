<?php
include_once APP . 'Model/WorkflowModules/WorkflowBaseModule.php';

class Module_event_tag_before_save extends WorkflowBaseTriggerModule
{
    public $id = 'event-tag-before-save';
    public $scope = 'tag';
    public $name = 'Event Tag Before Save';
    public $description = 'Check an event tag before saving it. Use IF :: Generic on EventTag.name_lower, EventTag.locality, Event.initiator or Event.local_tags.{n}. Stop execution prevents the save.';
    public $icon = 'tags';
    public $blocking = true;
    public $trigger_overhead = self::OVERHEAD_HIGH;

    public function __construct()
    {
        parent::__construct();
        $this->trigger_overhead_message = __('This workflow runs synchronously for each event tag save, including imports and synchronisation.');
    }

    public function normalizeData(array $data)
    {
        $link = $data['EventTag'] ?? [];
        if (empty($link['event_id']) || empty($link['tag_id'])) {
            return false;
        }
        $eventTag = ClassRegistry::init('EventTag');
        $name = $eventTag->Tag->field('name', ['Tag.id' => $link['tag_id']]);
        $creator = $eventTag->Event->field('user_id', ['Event.id' => $link['event_id']]);
        if (!is_string($name) || $name === '' || $creator === false) {
            return false;
        }

        // Compare the initiating account, not the privileged workflow execution user.
        $initiator = (int)Configure::read('CurrentUserId');
        $relation = 'unknown';
        if ($initiator > 0 && (int)$creator > 0) {
            $relation = $initiator === (int)$creator ? 'creator' : 'different';
        }
        $conditions = ['EventTag.event_id' => $link['event_id'], 'EventTag.local' => 1];
        if (!empty($link['id'])) {
            // An association being replaced cannot satisfy its own prerequisite.
            $conditions['EventTag.id !='] = $link['id'];
        }
        $localTags = $eventTag->find('column', [
            'conditions' => $conditions,
            'contain' => ['Tag'],
            'fields' => ['Tag.name'],
            'recursive' => -1,
        ]);

        return [
            'EventTag' => [
                'tag_id' => $link['tag_id'],
                'name' => $name,
                'name_lower' => mb_strtolower($name),
                'locality' => empty($link['local']) ? 'global' : 'local',
            ],
            'Event' => [
                'id' => $link['event_id'],
                'initiator' => $relation,
                'local_tags' => array_map('mb_strtolower', $localTags),
            ],
        ];
    }
}
