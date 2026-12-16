<?php
/**
 * An event named by its id: the id and icon open the event, and on hover
 * its peek (Events/peek_link).
 *
 * @var array $event id and, optionally, info
 */
echo $this->element('Events/peek_link', array(
    'id' => $event['id'] ?? 0,
    'info' => $event['info'] ?? null,
));
