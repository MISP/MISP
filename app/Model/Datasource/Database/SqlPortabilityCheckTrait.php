<?php
App::uses('SqlPortabilityException', 'Model/Datasource/Database');

/**
 * In debug mode, refuses an ORM statement that runs on MySQL and fails on
 * PostgreSQL. Used by MysqlExtended and PostgresObserverExtended; with debug
 * off it costs one Configure::read() per statement.
 *
 * Class 1, unquoted alias: PostgreSQL folds an unquoted name to lower case,
 * so `Event.published` no longer matches the "Event" Cake declares. Only SQL
 * Cake passes on as written is scanned; string conditions, GROUP BY and
 * ORDER BY keys are quoted by Cake on both engines.
 * - The select list is checked in fields(), as written: MySQL's fields()
 *   quotes it differently from Postgres::fields(), in both directions.
 * - Fields handed straight to buildStatement() are not checked: such a
 *   subquery is usually embedded in a condition string, which Cake re-quotes.
 *   Used as a derived table it is not re-quoted, and the outer statement
 *   scans it.
 *
 * Class 2, ungrouped column, by PostgreSQL's rule rather than MariaDB's:
 * a column whose table's primary key is grouped counts as grouped. With
 * SELECT DISTINCT, ORDER BY may only name what is selected. Only plain
 * column references are checked; expressions and select aliases are
 * trusted.
 */
trait SqlPortabilityCheckTrait
{
    /**
     * @return bool
     */
    protected function portabilityCheckEnabled()
    {
        return Configure::read('debug') > 0;
    }

    /**
     * Called first in fields().
     *
     * @param Model $Model
     * @param array|string $fields The field list as written
     * @return void
     * @throws SqlPortabilityException
     */
    protected function checkFieldsPortability(Model $Model, $fields)
    {
        if (empty($fields) || !$this->portabilityCheckEnabled()) {
            return;
        }
        $unquoted = self::fieldsPostgresLeavesUnquoted($Model, $fields);
        foreach ($unquoted as list($written, $received)) {
            self::checkUnquotedAliases($received, $written, $Model);
        }
    }

    /**
     * Called first in buildStatement().
     *
     * @param array $query
     * @param Model $Model
     * @return void
     * @throws SqlPortabilityException
     */
    protected function checkStatementPortability(array $query, Model $Model)
    {
        if (!$this->portabilityCheckEnabled()) {
            return;
        }
        foreach (self::rawFragments($query) as $sql) {
            self::checkUnquotedAliases($sql, $sql, $Model);
        }
        self::checkGrouping($query, $Model);
    }

    /**
     * Class 2. In a query with GROUP BY, HAVING or an aggregate, a plain
     * column in the select list or ORDER BY has to be grouped, or belong to
     * a table whose primary key is. With SELECT DISTINCT, a plain column in
     * ORDER BY has to be selected.
     *
     * @param array $query
     * @param Model $Model
     * @return void
     * @throws SqlPortabilityException
     */
    private static function checkGrouping(array $query, Model $Model)
    {
        $fields = array();
        foreach ((array)($query['fields'] ?? array()) as $field) {
            if (self::isExpression($field)) {
                $field = $field->value;
            }
            if (is_string($field) && trim($field) !== '') {
                $fields[] = $field;
            }
        }
        $group = self::groupKeys($query['group'] ?? null, $Model);
        $order = self::orderKeys($query['order'] ?? null);
        $aggregates = !empty($group) || !empty($query['having']);
        foreach (array_merge($fields, array_column($order, 0)) as $sql) {
            $aggregates = $aggregates || self::hasAggregate($sql);
        }
        $distinct = false;
        foreach ($fields as $field) {
            $plain = self::plainSql($field);
            $distinct = $distinct || preg_match('/^\s*DISTINCT\s/i', $plain);
        }
        if (!$aggregates && !$distinct) {
            return;
        }
        $main = $query['alias'] ?? $Model->alias;
        $tables = self::statementTables($query, $Model);
        $grouped = self::groupedColumns($group, $tables, $main);
        $selectAliases = array();
        $selected = array();
        foreach ($fields as $field) {
            $plain = self::plainSql($field);
            $ref = self::columnRef($plain);
            if (preg_match('/\sAS\s+(\w+)\s*$/i', $plain, $as)) {
                $selectAliases[strtolower($as[1])] = true;
            }
            if ($ref !== null) {
                $selected[] = $ref;
            }
            if (
                $aggregates
                && $ref !== null
                && !self::isGrouped($ref, $grouped, $main)
            ) {
                throw SqlPortabilityException::ungroupedColumn(
                    self::refName($ref, $main),
                    'select list',
                    $field,
                    $Model->alias
                );
            }
        }
        foreach ($order as list($key, $isExpression)) {
            $ref = $isExpression ? null : self::columnRef(self::plainSql($key));
            if ($ref === null) {
                continue;
            }
            $selectAlias = strtolower($ref['column']);
            if ($ref['alias'] === null && isset($selectAliases[$selectAlias])) {
                continue;
            }
            $model = $tables[$ref['alias'] ?? $main]['model'] ?? null;
            if ($model !== null && $model->isVirtualField($key)) {
                continue;
            }
            if ($aggregates && !self::isGrouped($ref, $grouped, $main)) {
                throw SqlPortabilityException::ungroupedColumn(
                    self::refName($ref, $main),
                    'ORDER BY',
                    $key,
                    $Model->alias
                );
            }
            if ($distinct && !self::isSelected($ref, $selected, $main)) {
                throw SqlPortabilityException::orderNotSelected(
                    self::refName($ref, $main),
                    $key,
                    $Model->alias
                );
            }
        }
    }

    /**
     * Whether an ORDER BY column is in the select list: the same column,
     * its table's `*`, or, unqualified, a selected column of that name.
     *
     * @param array $ref From columnRef()
     * @param array $selected The select list's plain column references
     * @param string $main
     * @return bool
     */
    private static function isSelected(array $ref, array $selected, $main)
    {
        $alias = $ref['alias'] ?? $main;
        $column = strtolower($ref['column']);
        foreach ($selected as $field) {
            $fieldAlias = $field['alias'] ?? $main;
            $fieldColumn = strtolower($field['column']);
            if (
                ($fieldAlias === $alias || $ref['alias'] === null)
                && ($fieldColumn === $column || $fieldColumn === '*')
            ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Each alias of the statement: its table, its model where the statement
     * carries one, and its primary key (null for a derived table).
     *
     * @param array $query
     * @param Model $Model
     * @return array alias => ['table' => ?string, 'model' => ?Model,
     *     'primaryKey' => ?string]
     */
    private static function statementTables(array $query, Model $Model)
    {
        $main = $query['alias'] ?? $Model->alias;
        $tables = array(
            $main => self::tableEntry(
                $query['table'] ?? null,
                $Model->alias === $main ? $Model : null
            ),
        );
        foreach ((array)($query['joins'] ?? array()) as $join) {
            if (is_array($join) && !empty($join['alias'])) {
                $table = $join['table'] ?? null;
                $tables[$join['alias']] = self::tableEntry($table, null);
            } elseif (is_string($join)) {
                $sql = self::withoutSubqueries(self::plainSql($join));
                $pattern = '/\bJOIN\s+(\S+)\s+(?:AS\s+)?(\w+)/i';
                if (preg_match($pattern, $sql, $match)) {
                    $tables[$match[2]] = self::tableEntry($match[1], null);
                }
            }
        }
        return $tables;
    }

    /**
     * @param Model|string|null $table As the statement gives it
     * @param Model|null $Model
     * @return array
     */
    private static function tableEntry($table, ?Model $Model)
    {
        if ($table instanceof Model) {
            $Model = $table;
            $table = $Model->table;
        }
        if (!is_string($table) || $table === '' || $table[0] === '(') {
            return array(
                'table' => null,
                'model' => null,
                'primaryKey' => null,
            );
        }
        $name = explode('.', self::plainSql($table));
        return array(
            'table' => trim(end($name)),
            'model' => $Model,
            // Every MISP table's primary key is `id`.
            'primaryKey' => $Model !== null ? $Model->primaryKey : 'id',
        );
    }

    /**
     * GROUP BY keys as Cake's group() reads them, literals masked and
     * identifiers unquoted; a virtual field becomes its expression.
     *
     * @param mixed $group
     * @param Model $Model
     * @return array
     */
    private static function groupKeys($group, Model $Model)
    {
        $keys = array();
        foreach (array_filter((array)$group) as $key) {
            if (self::isExpression($key)) {
                $key = $key->value;
            }
            if (!is_string($key)) {
                continue;
            }
            if ($Model->isVirtualField($key)) {
                $key = '(' . $Model->getVirtualField($key) . ')';
            }
            foreach (self::splitTopLevel(self::plainSql($key)) as $part) {
                $keys[] = $part;
            }
        }
        return $keys;
    }

    /**
     * What is grouped: columns by alias, bare names (a column or a select
     * alias), and the aliases whose primary key is grouped.
     *
     * @param array $group From groupKeys()
     * @param array $tables From statementTables()
     * @param string $main The statement's own alias
     * @return array
     */
    private static function groupedColumns(array $group, array $tables, $main)
    {
        $grouped = array(
            'columns' => array(),
            'names' => array(),
            'tables' => array(),
        );
        foreach ($group as $key) {
            $ref = self::columnRef($key);
            if ($ref === null || $ref['column'] === '*') {
                continue;
            }
            $column = strtolower($ref['column']);
            if ($ref['alias'] === null) {
                $grouped['names'][$column] = true;
                continue;
            }
            $grouped['columns'][$ref['alias'] . '.' . $column] = true;
            $primaryKey = $tables[$ref['alias']]['primaryKey'] ?? null;
            if ($primaryKey !== null && strtolower($primaryKey) === $column) {
                $grouped['tables'][$ref['alias']] = true;
            }
        }
        $primaryKey = strtolower($tables[$main]['primaryKey'] ?? '');
        if ($primaryKey !== '' && isset($grouped['names'][$primaryKey])) {
            $grouped['tables'][$main] = true;
        }
        return $grouped;
    }

    /**
     * @param array $ref From columnRef()
     * @param array $grouped From groupedColumns()
     * @param string $main
     * @return bool
     */
    private static function isGrouped(array $ref, array $grouped, $main)
    {
        $alias = $ref['alias'] ?? $main;
        if (isset($grouped['tables'][$alias])) {
            return true;
        }
        if ($ref['column'] === '*') {
            return false;
        }
        $column = strtolower($ref['column']);
        $as = strtolower((string)$ref['as']);
        if (
            isset($grouped['columns'][$alias . '.' . $column])
            || isset($grouped['names'][$column])
            || ($as !== '' && isset($grouped['names'][$as]))
        ) {
            return true;
        }
        if ($ref['alias'] === null) {
            foreach (array_keys($grouped['columns']) as $name) {
                if (substr($name, strpos($name, '.') + 1) === $column) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * A plain column reference, `[DISTINCT] [Alias.]column [AS name]` or
     * `Alias.*`, from SQL passed through plainSql(); null for anything else.
     *
     * @param string $sql
     * @return array|null ['alias' => ?string, 'column' => string,
     *     'as' => ?string]
     */
    private static function columnRef($sql)
    {
        $name = '[A-Za-z_]\w*';
        $pattern = "/^\s*(?:DISTINCT\s+)?(?:($name)\s*\.\s*)?($name|\*)"
            . "(?:\s+AS\s+($name))?\s*$/i";
        if (!preg_match($pattern, $sql, $match)) {
            return null;
        }
        $alias = $match[1] !== '' ? $match[1] : null;
        $keyword = in_array(
            strtoupper($match[2]),
            array('*', 'NULL', 'TRUE', 'FALSE'),
            true
        );
        if ($alias === null && $keyword) {
            return null;
        }
        return array(
            'alias' => $alias,
            'column' => $match[2],
            'as' => isset($match[3]) && $match[3] !== '' ? $match[3] : null,
        );
    }

    /**
     * @param array $ref
     * @param string $main
     * @return string
     */
    private static function refName(array $ref, $main)
    {
        return ($ref['alias'] ?? $main) . '.' . $ref['column'];
    }

    /**
     * ORDER BY keys flattened as Cake's order() flattens them, each as
     * [key without its direction, whether it is an expression object].
     *
     * @param mixed $order
     * @return array
     */
    private static function orderKeys($order)
    {
        $keys = array_filter(is_array($order) ? $order : array($order));
        $result = array();
        while (!empty($keys)) {
            $key = key($keys);
            $direction = current($keys);
            array_shift($keys);
            if (is_numeric($key)) {
                $key = $direction;
            }
            if (
                is_string($key)
                && strpos($key, ',') !== false
                && !preg_match('/\(.+\,.+\)/', $key)
            ) {
                $key = array_map('trim', explode(',', $key));
            }
            if (is_array($key)) {
                foreach (array_reverse($key, true) as $k => $v) {
                    if (is_numeric($k)) {
                        array_unshift($keys, $v);
                    } else {
                        $keys = array($k => $v) + $keys;
                    }
                }
            } elseif (self::isExpression($key)) {
                $result[] = array((string)$key->value, true);
            } elseif (is_string($key)) {
                $key = trim(preg_replace('/\x20(ASC|DESC).*/i', '', $key));
                if ($key !== '') {
                    $result[] = array($key, false);
                }
            }
        }
        return $result;
    }

    /**
     * An aggregate call outside a subquery that is not a window function.
     *
     * @param string $sql
     * @return bool
     */
    private static function hasAggregate($sql)
    {
        $sql = self::withoutSubqueries(self::plainSql($sql));
        $pattern = '/\b(?:COUNT|SUM|MIN|MAX|AVG|GROUP_CONCAT|STRING_AGG'
            . '|ARRAY_AGG|JSONB?_AGG|JSON_ARRAYAGG|JSON_OBJECTAGG|BOOL_AND'
            . '|BOOL_OR|EVERY|BIT_AND|BIT_OR|BIT_XOR|STD|STDDEV|STDDEV_POP'
            . '|STDDEV_SAMP|VARIANCE|VAR_POP|VAR_SAMP)\s*\(/i';
        $offset = 0;
        $found = PREG_OFFSET_CAPTURE;
        while (preg_match($pattern, $sql, $match, $found, $offset)) {
            $open = $match[0][1] + strlen($match[0][0]) - 1;
            $close = self::closingParen($sql, $open);
            $after = $close === null ? '' : substr($sql, $close + 1);
            if ($close === null || !preg_match('/^\s*OVER\b/i', $after)) {
                return true;
            }
            $offset = $open + 1;
        }
        return false;
    }

    /**
     * Each parenthesised subquery replaced by `(?)`.
     *
     * @param string $sql From plainSql()
     * @return string
     */
    private static function withoutSubqueries($sql)
    {
        $subquery = '/\(\s*SELECT\b/i';
        while (preg_match($subquery, $sql, $match, PREG_OFFSET_CAPTURE)) {
            $open = $match[0][1];
            $close = self::closingParen($sql, $open);
            if ($close === null) {
                return substr($sql, 0, $open);
            }
            $sql = substr($sql, 0, $open) . '(?)' . substr($sql, $close + 1);
        }
        return $sql;
    }

    /**
     * @param string $sql
     * @param int $open Offset of an opening parenthesis
     * @return int|null Offset of its closing one
     */
    private static function closingParen($sql, $open)
    {
        $depth = 0;
        for ($i = $open, $length = strlen($sql); $i < $length; $i++) {
            if ($sql[$i] === '(') {
                $depth++;
            } elseif ($sql[$i] === ')' && --$depth === 0) {
                return $i;
            }
        }
        return null;
    }

    /**
     * @param string $sql From plainSql()
     * @return array The comma-separated parts outside parentheses
     */
    private static function splitTopLevel($sql)
    {
        $parts = array();
        $depth = 0;
        $start = 0;
        for ($i = 0, $length = strlen($sql); $i < $length; $i++) {
            if ($sql[$i] === '(') {
                $depth++;
            } elseif ($sql[$i] === ')') {
                $depth--;
            } elseif ($sql[$i] === ',' && $depth === 0) {
                $parts[] = trim(substr($sql, $start, $i - $start));
                $start = $i + 1;
            }
        }
        $parts[] = trim(substr($sql, $start));
        return array_values(array_filter($parts, 'strlen'));
    }

    /**
     * String literals and comments masked, quoted identifiers unquoted.
     *
     * @param string $sql
     * @return string
     */
    private static function plainSql($sql)
    {
        $quoted = '/\'(?:[^\'\\\\]|\\\\.|\'\')*\'|\/\*.*?\*\/'
            . '|`((?:[^`]|``)*)`|"((?:[^"]|"")*)"/s';
        return preg_replace_callback($quoted, function ($match) {
            switch ($match[0][0]) {
                case '`':
                    return $match[1];
                case '"':
                    return $match[2];
                default:
                    return ' ? ';
            }
        }, $sql);
    }

    /**
     * The fields Postgres::fields() does not quote whole, each as
     * [as written, as PostgreSQL receives it]. It quotes a plain name, and
     * in anything else only a parenthesised name list: FUNC(Alias.col),
     * FUNC(DISTINCT Alias.col). When the list opens with COUNT(*) it quotes
     * nothing at all.
     *
     * @param Model $Model
     * @param array|string $fields
     * @return array
     */
    private static function fieldsPostgresLeavesUnquoted(Model $Model, $fields)
    {
        if (!is_array($fields)) {
            $fields = CakeText::tokenize($fields);
        }
        $list = [];
        foreach (array_filter($fields) as $field) {
            if (self::isExpression($field)) {
                $field = $field->value;
            }
            if (is_string($field) && !$Model->isVirtualField($field)) {
                $list[] = $field;
            }
        }
        if (empty($list)) {
            return [];
        }
        $quotesNothing = (bool)preg_match('/^\s*COUNT\(\*/', $list[0]);
        $quoteNameList = function ($match) {
            // Postgres::_quoteFunctionField()'s constant test, as Cake has it.
            $constant = preg_match('/^\d+|NULL|FALSE|TRUE$/i', $match[1]);
            return $constant ? $match[0] : '(q)';
        };
        $unquoted = [];
        foreach ($list as $field) {
            if ($quotesNothing) {
                $unquoted[] = [$field, $field];
            } elseif (
                preg_match('/^.+\(.*\)/', $field)
                || preg_match('/\s+AS\s+/', $field)
            ) {
                $unquoted[] = [$field, preg_replace_callback(
                    '/\(([\s.\w]+)\)/',
                    $quoteNameList,
                    $field
                )];
            }
        }
        return $unquoted;
    }

    /**
     * SQL that reaches the engine as written: expression objects, and raw
     * subqueries given as the main or a join table, or as a whole join.
     *
     * @param array $query
     * @return array
     */
    private static function rawFragments(array $query)
    {
        $fragments = [];
        if (self::isRawTable($query['table'] ?? null)) {
            $fragments[] = $query['table'];
        }
        foreach ((array)($query['joins'] ?? []) as $join) {
            if (is_string($join)) {
                $fragments[] = $join;
            } elseif (is_array($join)) {
                if (self::isRawTable($join['table'] ?? null)) {
                    $fragments[] = $join['table'];
                }
                $conditions = $join['conditions'] ?? null;
                self::collectExpressions($conditions, $fragments);
            }
        }
        foreach (['conditions', 'having', 'order'] as $key) {
            self::collectExpressions($query[$key] ?? null, $fragments);
        }
        return $fragments;
    }

    /**
     * DboSource::buildJoinStatement()'s test: a table string opening with a
     * parenthesis is used as written.
     *
     * @param mixed $table
     * @return bool
     */
    private static function isRawTable($table)
    {
        return is_string($table) && strpos($table, '(') === 0;
    }

    /**
     * A $db->expression(), whose SQL Cake passes on as written.
     *
     * @param mixed $value
     * @return bool
     */
    private static function isExpression($value)
    {
        return is_object($value)
            && isset($value->type)
            && $value->type === 'expression';
    }

    /**
     * @param mixed $value
     * @param array $fragments
     * @return void
     */
    private static function collectExpressions($value, array &$fragments)
    {
        if (self::isExpression($value)) {
            $fragments[] = (string)$value->value;
        } elseif (is_array($value)) {
            foreach ($value as $item) {
                self::collectExpressions($item, $fragments);
            }
        }
    }

    /**
     * Class 1. Only a name with an upper-case letter changes when folded,
     * and one the fragment declares bare itself (`FROM tags AS Tag`) folds
     * alike at both ends.
     *
     * @param string $sql As PostgreSQL receives it
     * @param string $fragment As written, for the message
     * @param Model $Model
     * @return void
     * @throws SqlPortabilityException
     */
    private static function checkUnquotedAliases($sql, $fragment, Model $Model)
    {
        $sql = self::maskQuoted($sql);
        $qualifier = '/(?<![\w.$@:])([A-Za-z_]\w*)\.(?=[A-Za-z_])/';
        if (!preg_match_all($qualifier, $sql, $refs)) {
            return;
        }
        $name = '([A-Za-z_]\w*)';
        preg_match_all('/\bAS\s+' . $name . '/i', $sql, $as);
        $table = '/\b(?:FROM|JOIN)\s+[\w.]+\s+';
        preg_match_all($table . $name . '/i', $sql, $bare);
        $declared = array_merge($as[1], $bare[1]);
        $declared = array_flip(array_map('strtolower', $declared));
        foreach ($refs[1] as $alias) {
            $folded = strtolower($alias);
            if ($alias !== $folded && !isset($declared[$folded])) {
                throw SqlPortabilityException::unquotedAlias(
                    $alias,
                    $fragment,
                    $Model->alias
                );
            }
        }
    }

    /**
     * String literals and comments blanked, quoted identifiers replaced by a
     * bare lower-case one; backticks count as quotes, as $db->name() writes
     * them on MySQL.
     *
     * @param string $sql
     * @return string
     */
    private static function maskQuoted($sql)
    {
        $quoted = '/\'(?:[^\'\\\\]|\\\\.|\'\')*\''
            . '|"(?:[^"]|"")*"|`(?:[^`]|``)*`|\/\*.*?\*\//s';
        return preg_replace_callback($quoted, function ($match) {
            return in_array($match[0][0], ["'", '/'], true) ? ' ? ' : 'q';
        }, $sql);
    }
}
