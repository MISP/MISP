<?php
/**
 * The body of the summary's ranking cards: the shared ranking, rows only.
 *
 * @var array $card RailCard::element(), its data ['rows', 'colours']
 */
echo $this->element('genericElementsBS5/Rail/ranking', [
    'lede' => false,
    'rows' => $card['data']['rows'],
    'colours' => $card['data']['colours'],
    'all' => null,
]);
