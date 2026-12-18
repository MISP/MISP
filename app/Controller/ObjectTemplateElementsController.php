<?php

App::uses('AppController', 'Controller');

class ObjectTemplateElementsController extends AppController
{
    public $components = array('RequestHandler', 'Session');

    /**
     * An object template's Elements tab: its attributes in the order its form
     * offers them, each with what an object needs of it, searchable by name,
     * type or description and filtered through the Filters panel
     * (ObjectTemplateElementFilters).
     *
     * @param int $id
     * @param string $context
     */
    public function viewElements($id, $context = 'all')
    {
        App::uses('CustomPaginationTool', 'Tools');
        App::uses('ObjectTemplateElementFilters', 'Tools');
        $template = ClassRegistry::init('ObjectTemplate')->find('first', [
            'recursive' => -1,
            'conditions' => ['ObjectTemplate.id' => (int)$id],
            'fields' => ['ObjectTemplate.id', 'ObjectTemplate.requirements'],
        ]);
        if (empty($template)) {
            throw new NotFoundException(__('Invalid object template.'));
        }
        $requirements = $template['ObjectTemplate']['requirements'] ?? [];
        $required = array_flip((array)($requirements['required'] ?? []));
        $oneOf = array_flip((array)($requirements['requiredOneOf'] ?? []));
        $typeDefinitions = ClassRegistry::init('MispAttribute')->typeDefinitions;

        $elements = $this->ObjectTemplateElement->find('all', [
            'recursive' => -1,
            'conditions' => ['ObjectTemplateElement.object_template_id' => (int)$id],
            'order' => ['ObjectTemplateElement.ui-priority DESC', 'ObjectTemplateElement.object_relation'],
        ]);
        $search = trim((string)($this->passedArgs['filter'] ?? ''));
        $rows = [];
        foreach ($elements as $position => $element) {
            $e = $element['ObjectTemplateElement'];
            $relation = (string)$e['object_relation'];
            if (isset($required[$relation])) {
                $e['requirement'] = 'required';
            } else if (isset($oneOf[$relation])) {
                $e['requirement'] = 'oneof';
            } else {
                $e['requirement'] = 'optional';
            }
            if ($search !== '' && mb_stripos($relation . "\n" . $e['type'] . "\n" . $e['description'], $search) === false) {
                continue;
            }
            $e['position'] = $position + 1;
            $e['need'] = array_search($e['requirement'], ObjectTemplateElementFilters::FACETS['requirement'], true) + 1;
            $e['categories'] = array_values((array)$e['categories']);
            $e['values_list'] = array_values((array)$e['values_list']);
            $e['sane_default'] = array_values((array)$e['sane_default']);
            $e['default_category'] = $typeDefinitions[$e['type']]['default_category'] ?? null;
            $rows[] = $e;
        }

        $panelFilters = ObjectTemplateElementFilters::fromParams($this->params['named']);
        $panel = ObjectTemplateElementFilters::apply(
            array_map([ObjectTemplateElementFilters::class, 'row'], $rows),
            $panelFilters
        );
        if ($panel['ids'] !== null) {
            $rows = array_values(array_intersect_key($rows, array_flip($panel['ids'])));
        }
        $this->set('panelCounts', $panel['counts']);
        $this->set('panelFilters', $panelFilters);
        $this->set('templateId', (int)$id);

        $customPagination = new CustomPaginationTool();
        $params = $customPagination->applyRulesOnArray($rows, $this->passedArgs, 'ObjectTemplateElement', 'position');
        $params['options'] = array_filter(['filter' => $search]) + $panelFilters;
        $this->params->params['paging'] = [$this->modelClass => $params];
        $this->set('list', $rows);
        $this->layout = false;
        $this->render('ajax/view_elements');
    }
}
