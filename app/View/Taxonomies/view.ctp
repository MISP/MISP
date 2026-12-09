<?php
    $railCards = $railCards ?? [];
    $this->set('headerTitle', $taxonomy['namespace'] ?? '');
    $this->set('headerTitleHtml', sprintf(
        '%s<span class="min-w-0">%s</span>',
        $this->element('Taxonomies/tile', [
            'namespace' => $taxonomy['namespace'] ?? '',
            'palette' => $palette ?? [],
            'size' => '1.4em',
            'class' => 'align-self-center me-3',
        ]),
        h($taxonomy['namespace'] ?? '')
    ));
    $this->set('headerIdentity', $taxonomy);

    echo $this->element('genericElements/assetLoader', [
        'css' => ['taxonomy-view'],
    ]);

    echo $this->element('genericElementsBS5/Layout/view_layout',
    [
        'data' => $taxonomy,
        'tabs' => [
            [
                'id' => 'general',
                'title' => __('General'),
                'icon' => 'fas fa-info-circle',

                // Content
                'left' => array_merge(
                    ['Taxonomies/View/taxonomies_general'],
                    $this->RailCard->rail($railCards, ['taxonomy-vocabulary'], 'general')
                ),
                'right' => array_merge([
                    'Taxonomies/View/taxonomies_actions',
                ], $this->RailCard->rail($railCards, [
                    'taxonomy-freshness', 'taxonomy-usage',
                ], 'general')),
            ],
            [
                'id' => 'tags',
                'title' => __('Tags'),
                'icon' => 'fas fa-tag',
                'count' => $tag_count ?? 0,

                // Content
                'left' => [
                    [
                        'ajax' => sprintf('%s/taxonomies/taxonomy_tags/%s', $baseurl, h($taxonomy['id']))
                    ]
                ],
            ]
        ]
    ]);
?>

