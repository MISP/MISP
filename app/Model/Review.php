<?php
App::uses('AppModel', 'Model');
App::uses('CollectionElement', 'Model');

/**
 * A record an organisation has reviewed, by the record's uuid. Local to this
 * instance: never synchronised or exported.
 */
class Review extends AppModel
{
    public $actsAs = ['Containable'];

    // What can be reviewed; the uuid alone identifies the record
    const TYPES = ['Event', 'EventReport', 'Object', 'Attribute', 'Note'];

    /**
     * Reviewing again renews the review. The caller has checked that the
     * user can see the record.
     *
     * @param array $user
     * @param string $uuid
     * @return bool
     */
    public function mark(array $user, string $uuid): bool
    {
        $review = [
            'uuid' => strtolower($uuid),
            'org_id' => (int)$user['org_id'],
            'user_id' => (int)$user['id'],
            'created' => time(),
        ];
        $existing = $this->find('first', [
            'recursive' => -1,
            'fields' => ['Review.id'],
            'conditions' => ['Review.uuid' => $review['uuid'], 'Review.org_id' => $review['org_id']],
        ]);
        if ($existing) {
            $review['id'] = $existing['Review']['id'];
        }
        $this->create();
        try {
            return (bool)$this->save(['Review' => $review]);
        } catch (PDOException $e) {
            // A colleague reviewed it at the same moment
            if (!CollectionElement::isDuplicate($e)) {
                throw $e;
            }
            return true;
        }
    }

    /**
     * @param array $user
     * @param string $uuid
     * @return bool
     */
    public function unmark(array $user, string $uuid): bool
    {
        return $this->deleteAll([
            'Review.uuid' => strtolower($uuid),
            'Review.org_id' => (int)$user['org_id'],
        ], false);
    }

    /**
     * Drop every organisation's review of records that are gone or, for those
     * without a unix timestamp to compare with, changed.
     *
     * @param string|string[] $uuids
     * @return void
     */
    public function forget($uuids)
    {
        foreach (array_chunk(array_filter((array)$uuids), 1000) as $chunk) {
            $this->deleteAll(['Review.uuid' => $chunk], false);
        }
    }

    /**
     * Drop the reviews of an event and everything in it. Call it while its
     * rows still exist. Driven by the event's rows, not by all reviews.
     *
     * @param array $event the Event fields, id and uuid at least
     * @return void
     */
    public function forgetEvent(array $event)
    {
        $uuids = [$event['uuid'] ?? null];
        foreach (['MispAttribute', 'MispObject', 'EventReport'] as $name) {
            $model = ClassRegistry::init($name);
            $alias = $model->alias;
            $uuids = array_merge($uuids, $model->find('column', [
                'recursive' => -1,
                'callbacks' => false,
                'fields' => [$alias . '.uuid'],
                'conditions' => [$alias . '.event_id' => (int)$event['id']],
                'joins' => [[
                    'table' => 'reviews',
                    'alias' => 'Review',
                    'type' => 'INNER',
                    'conditions' => ['Review.uuid = ' . $alias . '.uuid'],
                ]],
            ]));
        }
        $this->forget(array_unique($uuids));
    }
}
