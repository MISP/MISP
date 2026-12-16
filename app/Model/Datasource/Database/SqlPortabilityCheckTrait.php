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
 *
 * Class 3, boolean used as an integer: a boolean column compared to an
 * integer or inside MIN/MAX/SUM/AVG, or a condition inside one of those.
 * Boolean columns come from describe(), which reports MySQL's tinyint(1)
 * as boolean; string conditions are scanned too.
 * - MySQL renders Cake's own key => value condition on a flag as
 *   `Alias`.`flag` = 0 (MysqlExtended::value() leaves integers bare), and
 *   those reach the statement inside association joins and built
 *   subqueries. A quoted name compared to an integer is therefore skipped
 *   there; a built subquery was checked when it was built.
 *
 * Class 4, a function PostgreSQL does not have (IF, GROUP_CONCAT, YEAR, …)
 * or MySQL's two-argument COUNT(DISTINCT a, b). SqlDialect's MySQL
 * spellings are recorded on the connection and left alone, wherever they
 * are embedded.
 */
trait SqlPortabilityCheckTrait
{
    /**
     * Function => what to write instead, null where only a SqlDialect method
     * can spell it for both engines.
     */
    private const MYSQL_ONLY_FUNCTIONS = array(
        'IF' => 'CASE WHEN ... THEN ... ELSE ... END',
        'IFNULL' => 'COALESCE()',
        'ISNULL' => '... IS NULL',
        'GROUP_CONCAT' => null,
        'SUBSTRING_INDEX' => null,
        'FIND_IN_SET' => null,
        'FIELD' => null,
        'ELT' => null,
        'DATE_FORMAT' => 'SqlDialect::formatYearMonth()',
        'FROM_UNIXTIME' => 'SqlDialect::fromUnixtime()',
        'UNIX_TIMESTAMP' => 'SqlDialect::unixTimestamp()',
        'YEAR' => 'SqlDialect::yearOf()',
        'MONTH' => 'EXTRACT(MONTH FROM ...)',
        'DAY' => 'EXTRACT(DAY FROM ...)',
        'DAYOFMONTH' => 'EXTRACT(DAY FROM ...)',
        'HOUR' => 'EXTRACT(HOUR FROM ...)',
        'MINUTE' => 'EXTRACT(MINUTE FROM ...)',
        'DAYOFWEEK' => null,
        'DAYOFYEAR' => null,
        'WEEK' => null,
        'WEEKDAY' => null,
        'QUARTER' => null,
        'DATE_ADD' => null,
        'DATE_SUB' => null,
        'ADDDATE' => null,
        'SUBDATE' => null,
        'DATEDIFF' => null,
        'TIMESTAMPDIFF' => null,
        'TIMESTAMPADD' => null,
        'STR_TO_DATE' => null,
        'CURDATE' => 'CURRENT_DATE',
        'CURTIME' => 'CURRENT_TIME',
        'UTC_TIMESTAMP' => null,
        'LCASE' => 'LOWER()',
        'UCASE' => 'UPPER()',
        'MID' => 'SUBSTRING()',
        'LOCATE' => 'POSITION(... IN ...)',
        'INSTR' => 'POSITION(... IN ...)',
        'INET_ATON' => null,
        'INET_NTOA' => null,
        'INET6_ATON' => null,
        'INET6_NTOA' => null,
        'HEX' => null,
        'UNHEX' => null,
        'SHA1' => null,
        'SHA2' => null,
        'RAND' => null,
        'JSON_EXTRACT' => null,
        'JSON_UNQUOTE' => null,
        'JSON_CONTAINS' => null,
        'JSON_SEARCH' => null,
        'JSON_LENGTH' => null,
        'JSON_KEYS' => null,
    );

    /** @var array table => boolean column (lower case) => true */
    private $portabilityBooleans = array();

    /** @var array SqlDialect's MySQL spellings, sqlShape() => true */
    private $portabilityDialect = array();

    /**
     * @return bool
     */
    protected function portabilityCheckEnabled()
    {
        return Configure::read('debug') > 0;
    }

    /**
     * SqlDialect hands over each MySQL-only spelling it returns, for class 4
     * to leave alone. Kept as its shape, so the record stays as small as the
     * set of call sites.
     *
     * @param string $sql
     * @return void
     */
    public function recordDialectFragment($sql)
    {
        if ($this->portabilityCheckEnabled()) {
            $this->portabilityDialect[self::sqlShape($sql)] = true;
        }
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
        $this->checkBooleans($query, $Model);
        $this->checkFunctions($query, $Model);
    }

    /**
     * Class 4, the first MySQL-only call in each fragment.
     *
     * @param array $query
     * @param Model $Model
     * @return void
     * @throws SqlPortabilityException
     */
    private function checkFunctions(array $query, Model $Model)
    {
        $pattern = self::mysqlOnlyPattern();
        foreach (self::statementFragments($query) as list($sql)) {
            if (!preg_match($pattern, $sql)) {
                continue;
            }
            $use = $this->mysqlOnlyUse($sql, $pattern);
            if ($use !== null) {
                throw SqlPortabilityException::mysqlOnlyFunction(
                    $use[0],
                    $use[1],
                    $sql,
                    $Model->alias
                );
            }
        }
    }

    /**
     * @return string A MySQL-only function call, or COUNT(DISTINCT
     */
    private static function mysqlOnlyPattern()
    {
        static $pattern;
        if ($pattern === null) {
            $names = implode('|', array_keys(self::MYSQL_ONLY_FUNCTIONS));
            $pattern = '/(?<![\w.$@:])(?:(?<function>' . $names . ')\s*\('
                . '|COUNT\s*\(\s*DISTINCT\b)/i';
        }
        return $pattern;
    }

    /**
     * The first MySQL-only call in SQL outside the recorded SqlDialect
     * spellings, which are stripped longest first so that a nested one
     * goes with its caller.
     *
     * @param string $sql
     * @param string $pattern From mysqlOnlyPattern()
     * @return array|null [use, replacement]
     */
    private function mysqlOnlyUse($sql, $pattern)
    {
        $shape = self::sqlShape($sql);
        if (!empty($this->portabilityDialect)) {
            $recorded = array_keys($this->portabilityDialect);
            usort($recorded, function ($a, $b) {
                return strlen($b) - strlen($a);
            });
            $shape = str_ireplace($recorded, ' ? ', $shape);
        }
        $flags = PREG_SET_ORDER | PREG_OFFSET_CAPTURE;
        preg_match_all($pattern, $shape, $matches, $flags);
        foreach ($matches as $match) {
            if (($match['function'][1] ?? -1) >= 0) {
                $function = strtoupper($match['function'][0]);
                return array(
                    $function . '()',
                    self::MYSQL_ONLY_FUNCTIONS[$function],
                );
            }
            $open = strpos($shape, '(', $match[0][1]);
            $close = self::closingParen($shape, $open);
            if ($close === null) {
                continue;
            }
            $argument = substr($shape, $open + 1, $close - $open - 1);
            if (count(self::splitTopLevel($argument)) > 1) {
                $use = substr($shape, $match[0][1], $close - $match[0][1] + 1);
                return array($use, 'SqlDialect::countDistinctPair()');
            }
        }
        return null;
    }

    /**
     * SQL reduced to what a SqlDialect spelling and its embedding have in
     * common: literals and numbers masked, identifiers unquoted (Cake quotes
     * the select list), whitespace collapsed.
     *
     * @param string $sql
     * @return string
     */
    private static function sqlShape($sql)
    {
        $sql = self::plainSql($sql);
        $sql = preg_replace('/(?<![\w.])\d+(?:\.\d+)?(?![\w.])/', '?', $sql);
        return trim(preg_replace('/\s+/', ' ', $sql));
    }

    /**
     * Class 3, in the order the uses appear in each fragment.
     *
     * @param array $query
     * @param Model $Model
     * @return void
     * @throws SqlPortabilityException
     */
    private function checkBooleans(array $query, Model $Model)
    {
        $fragments = self::statementFragments($query);
        $scope = null;
        foreach ($fragments as list($sql, $trustQuoted)) {
            $uses = self::booleanUses(self::maskLiterals($sql), $trustQuoted);
            foreach ($uses as list($use, $ref)) {
                if ($ref !== null) {
                    if ($scope === null) {
                        $scope = self::booleanScope($query, $Model, $fragments);
                    }
                    if (!$this->isBooleanColumn($ref, $scope)) {
                        continue;
                    }
                }
                throw SqlPortabilityException::booleanAsInteger(
                    $use,
                    $sql,
                    $Model->alias
                );
            }
        }
    }

    /**
     * Every piece of SQL in the statement, each as [sql, whether quoted
     * names are Cake's]: the select list, GROUP BY and ORDER BY keys, string
     * conditions and the SQL in condition keys, expression objects, raw
     * tables and joins.
     *
     * @param array $query
     * @return array
     */
    private static function statementFragments(array $query)
    {
        $sql = array();
        if (self::isRawTable($query['table'] ?? null)) {
            $sql[] = array($query['table'], false);
        }
        $listed = function ($value) {
            return is_array($value) ? $value : array($value);
        };
        $items = array_merge(
            $listed($query['fields'] ?? array()),
            $listed($query['group'] ?? array()),
            array_column(self::orderKeys($query['order'] ?? null), 0)
        );
        foreach (array('conditions', 'having') as $key) {
            $conditions = self::conditionFragments($query[$key] ?? null);
            $items = array_merge($items, $conditions);
        }
        foreach ($items as $item) {
            $sql[] = array($item, false);
        }
        foreach ((array)($query['joins'] ?? array()) as $join) {
            if (!is_array($join)) {
                $sql[] = array($join, false);
                continue;
            }
            $table = $join['table'] ?? null;
            if (self::isRawTable($table)) {
                $sql[] = array($table, false);
            }
            $conditions = self::conditionFragments($join['conditions'] ?? null);
            foreach ($conditions as $condition) {
                $sql[] = array($condition, $table instanceof Model);
            }
        }
        $fragments = array();
        foreach ($sql as list($item, $trustQuoted)) {
            if (self::isExpression($item)) {
                $item = (string)$item->value;
            }
            if (is_string($item) && trim($item) !== '') {
                $fragments[] = array($item, $trustQuoted);
            }
        }
        return $fragments;
    }

    /**
     * The SQL in conditions as DboSource::conditionKeysToString() reads
     * them: string conditions, nested groups, keys (a name, or SQL such as
     * `COUNT(*) >`) and expression values. Plain values are data.
     *
     * @param mixed $conditions
     * @return array
     */
    private static function conditionFragments($conditions)
    {
        if (!is_array($conditions)) {
            return $conditions === null ? array() : array($conditions);
        }
        $bool = array(
            'and', 'or', 'not', 'and not', 'or not', 'xor', '||', '&&',
        );
        $fragments = array();
        foreach ($conditions as $key => $value) {
            $nested = is_numeric($key)
                || in_array(strtolower(trim($key)), $bool, true);
            if (!$nested) {
                $fragments[] = $key;
                if (!self::isExpression($value)) {
                    continue;
                }
            }
            $fragments = array_merge(
                $fragments,
                self::conditionFragments($value)
            );
        }
        return $fragments;
    }

    /**
     * Candidate uses in SQL from maskLiterals(), by offset: a name compared
     * to an integer or IN a list of them, a name inside MIN/MAX/SUM/AVG
     * (each [use, name parts], booleans only), and a condition inside one
     * of those ([use, null]).
     *
     * @param string $sql
     * @param bool $trustQuoted Quoted names in comparisons are Cake's
     * @return array
     */
    private static function booleanUses($sql, $trustQuoted)
    {
        $name = '(?:`[^`]*`|"[^"]*"|[A-Za-z_]\w*)';
        $ref = "$name(?:\s*\.\s*$name){0,2}";
        $start = '(?<![\w.$@:`"])';
        $op = '(?:<>|!=|<=|>=|=|<|>)';
        $int = '[-+]?\d+';
        $comparisons = array(
            "/$start($ref)\s*$op\s*$int(?![\w.])/i",
            "/$start$int\s*$op\s*($ref)(?![\w`\"]|\s*[.(])/i",
            "/$start($ref)\s+(?:NOT\s+)?IN\s*\(\s*$int(?:\s*,\s*$int)*\s*\)/i",
        );
        $aggregate = "/\b(?:MIN|MAX|SUM|AVG)\s*\(\s*(?:DISTINCT\s+)?($ref)"
            . '\s*\)/i';
        $subqueries = self::subquerySpans($sql);
        $uses = array();
        foreach (array_merge($comparisons, array($aggregate)) as $pattern) {
            $flags = PREG_SET_ORDER | PREG_OFFSET_CAPTURE;
            preg_match_all($pattern, $sql, $matches, $flags);
            foreach ($matches as $match) {
                list($use, $offset) = $match[0];
                $parts = preg_split('/\s*\.\s*/', $match[1][0]);
                $quoted = strpbrk(substr(end($parts), 0, 1), '`"') !== false;
                if (
                    $pattern !== $aggregate
                    && $quoted
                    && ($trustQuoted || self::inSpans($offset, $subqueries))
                ) {
                    continue;
                }
                $parts = array_map(function ($part) {
                    return trim($part, '`"');
                }, $parts);
                $uses[$offset] = array(self::unquoted($use), $parts);
            }
        }
        foreach (self::aggregatedConditions($sql) as $offset => $use) {
            $uses[$offset] = array($use, null);
        }
        ksort($uses);
        return array_values($uses);
    }

    /**
     * MIN/MAX/SUM/AVG of a condition, such as SUM(x IS NOT NULL), by offset.
     * CASE expressions and nested parentheses are left out of the test.
     *
     * @param string $sql From maskLiterals()
     * @return array offset => use
     */
    private static function aggregatedConditions($sql)
    {
        $call = '/\b(?:MIN|MAX|SUM|AVG)\s*\(/i';
        $condition = '/<>|!=|<=|>=|=|<|>|\b(?:IS|LIKE|IN|BETWEEN|NOT|AND|OR'
            . '|XOR|REGEXP|RLIKE)\b/i';
        preg_match_all($call, $sql, $matches, PREG_OFFSET_CAPTURE);
        $uses = array();
        foreach ($matches[0] as list($function, $offset)) {
            $open = $offset + strlen($function) - 1;
            $close = self::closingParen($sql, $open);
            if ($close === null) {
                continue;
            }
            $argument = substr($sql, $open + 1, $close - $open - 1);
            $argument = preg_replace('/`[^`]*`|"[^"]*"/', 'q', $argument);
            $argument = self::withoutCase(self::flattenParens($argument));
            $argument = str_replace(array('->>', '->'), ' ', $argument);
            if (preg_match($condition, $argument)) {
                $use = substr($sql, $offset, $close - $offset + 1);
                $uses[$offset] = self::unquoted($use);
            }
        }
        return $uses;
    }

    /**
     * @param string $sql
     * @return string Each parenthesised group's contents left out
     */
    private static function flattenParens($sql)
    {
        $flat = '';
        $depth = 0;
        for ($i = 0, $length = strlen($sql); $i < $length; $i++) {
            if ($sql[$i] === '(') {
                $flat .= $depth++ === 0 ? '(' : '';
            } elseif ($sql[$i] === ')') {
                $flat .= --$depth === 0 ? ')' : '';
            } elseif ($depth === 0) {
                $flat .= $sql[$i];
            }
        }
        return $flat;
    }

    /**
     * @param string $sql
     * @return string Each outermost CASE … END replaced by `?`
     */
    private static function withoutCase($sql)
    {
        $pattern = '/\b(?:CASE|END)\b/i';
        preg_match_all($pattern, $sql, $words, PREG_OFFSET_CAPTURE);
        $result = '';
        $depth = 0;
        $from = 0;
        foreach ($words[0] as list($word, $offset)) {
            if (strtoupper($word) === 'CASE') {
                if ($depth++ === 0) {
                    $result .= substr($sql, $from, $offset - $from);
                }
            } elseif ($depth > 0 && --$depth === 0) {
                $result .= ' ? ';
                $from = $offset + strlen($word);
            }
        }
        return $depth > 0 ? $result : $result . substr($sql, $from);
    }

    /**
     * @param string $sql
     * @return array [open, close] offsets of each parenthesised subquery
     */
    private static function subquerySpans($sql)
    {
        preg_match_all('/\(\s*SELECT\b/i', $sql, $matches, PREG_OFFSET_CAPTURE);
        $spans = array();
        foreach ($matches[0] as list(, $open)) {
            $close = self::closingParen($sql, $open);
            $spans[] = array($open, $close === null ? strlen($sql) : $close);
        }
        return $spans;
    }

    /**
     * @param int $offset
     * @param array $spans From subquerySpans()
     * @return bool
     */
    private static function inSpans($offset, array $spans)
    {
        foreach ($spans as list($open, $close)) {
            if ($offset > $open && $offset < $close) {
                return true;
            }
        }
        return false;
    }

    /**
     * Every name a column can be qualified with, lower case, and its
     * tables: the statement's aliases and tables, and those the SQL in it
     * declares (`FROM tags AS Tag`, `JOIN shadow_attributes`).
     *
     * @param array $query
     * @param Model $Model
     * @param array $fragments From statementFragments()
     * @return array qualifier => table => true
     */
    private static function booleanScope(
        array $query,
        Model $Model,
        array $fragments
    ) {
        $declared = array();
        foreach (self::statementTables($query, $Model) as $alias => $entry) {
            if ($entry['table'] !== null) {
                $declared[] = array($entry['table'], $alias);
            }
        }
        $pattern = '/\b(?:FROM|JOIN)\s+([A-Za-z_][\w.]*)'
            . '(?:\s+(?:AS\s+)?([A-Za-z_]\w*))?/i';
        $keywords = array(
            'WHERE', 'ON', 'USING', 'INNER', 'LEFT', 'RIGHT', 'FULL', 'OUTER',
            'CROSS', 'NATURAL', 'JOIN', 'STRAIGHT_JOIN', 'GROUP', 'ORDER',
            'HAVING', 'LIMIT', 'OFFSET', 'UNION', 'EXCEPT', 'INTERSECT',
            'WINDOW', 'FOR', 'LOCK', 'USE', 'FORCE', 'IGNORE', 'PARTITION',
        );
        foreach ($fragments as list($sql)) {
            $sql = self::plainSql($sql);
            preg_match_all($pattern, $sql, $matches, PREG_SET_ORDER);
            foreach ($matches as $match) {
                $names = explode('.', $match[1]);
                $alias = $match[2] ?? '';
                $keyword = in_array(strtoupper($alias), $keywords, true);
                $declared[] = array(end($names), $keyword ? '' : $alias);
            }
        }
        $scope = array();
        foreach ($declared as list($table, $alias)) {
            $table = strtolower($table);
            $scope[$table][$table] = true;
            if ($alias !== '') {
                $scope[strtolower($alias)][$table] = true;
            }
        }
        return $scope;
    }

    /**
     * An unqualified name is looked up in every table of the statement:
     * no MISP column name is boolean in one table and not in another.
     *
     * @param array $ref Name parts, the column last
     * @param array $scope From booleanScope()
     * @return bool
     */
    private function isBooleanColumn(array $ref, array $scope)
    {
        $column = strtolower(end($ref));
        if (count($ref) > 1) {
            $tables = $scope[strtolower($ref[count($ref) - 2])] ?? array();
        } else {
            $tables = array();
            foreach ($scope as $qualified) {
                $tables += $qualified;
            }
        }
        foreach (array_keys($tables) as $table) {
            if (isset($this->booleanColumns($table)[$column])) {
                return true;
            }
        }
        return false;
    }

    /**
     * A table's boolean columns, from describe(). None for a table the
     * connection does not list or cannot describe.
     *
     * @param string $table
     * @return array column (lower case) => true
     */
    private function booleanColumns($table)
    {
        if (isset($this->portabilityBooleans[$table])) {
            return $this->portabilityBooleans[$table];
        }
        $booleans = array();
        $listed = $this->connected
            && in_array($table, (array)$this->listSources(), true);
        if ($listed) {
            try {
                $columns = $this->describe($table);
            } catch (Exception $e) {
                $columns = array();
            }
            foreach ((array)$columns as $column => $meta) {
                if (($meta['type'] ?? null) === 'boolean') {
                    $booleans[strtolower($column)] = true;
                }
            }
        }
        return $this->portabilityBooleans[$table] = $booleans;
    }

    /**
     * @param string $sql
     * @return string Without identifier quotes
     */
    private static function unquoted($sql)
    {
        return str_replace(array('`', '"'), '', $sql);
    }

    /**
     * String literals and comments masked; identifiers keep their quotes.
     *
     * @param string $sql
     * @return string
     */
    private static function maskLiterals($sql)
    {
        $quoted = '/\'(?:[^\'\\\\]|\\\\.|\'\')*\'|\/\*.*?\*\/'
            . '|`(?:[^`]|``)*`|"(?:[^"]|"")*"/s';
        return preg_replace_callback($quoted, function ($match) {
            return in_array($match[0][0], ['`', '"'], true) ? $match[0] : ' ? ';
        }, $sql);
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
