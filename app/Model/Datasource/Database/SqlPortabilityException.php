<?php

/**
 * An ORM statement that runs on one database engine and fails on the other,
 * found by SqlPortabilityCheckTrait in debug mode.
 */
class SqlPortabilityException extends RuntimeException
{
    const UNQUOTED_ALIAS = 1;
    const UNGROUPED_COLUMN = 2;
    const BOOLEAN_AS_INTEGER = 3;
    const MYSQL_ONLY_FUNCTION = 4;

    /** @var int One of the class constants */
    public $portabilityClass;

    /** @var string The SQL as the developer wrote it */
    public $fragment;

    /** @var string The model the statement was built for */
    public $modelAlias;

    /**
     * @param int $portabilityClass
     * @param string $fragment
     * @param string $modelAlias
     * @param string $explanation What fails, where, and how to fix it.
     */
    public function __construct(
        $portabilityClass,
        $fragment,
        $modelAlias,
        $explanation
    ) {
        $this->portabilityClass = $portabilityClass;
        $this->fragment = $fragment;
        $this->modelAlias = $modelAlias;
        parent::__construct(sprintf(
            'SQL portability check, class %d, in a %s query: %s Fragment: %s',
            $portabilityClass,
            $modelAlias,
            $explanation,
            $fragment
        ));
    }

    /**
     * @param string $alias
     * @param string $fragment
     * @param string $modelAlias
     * @return self
     */
    public static function unquotedAlias($alias, $fragment, $modelAlias)
    {
        return new self(self::UNQUOTED_ALIAS, $fragment, $modelAlias, sprintf(
            'PostgreSQL receives the alias %s unquoted and folds it to %s,'
            . ' which does not match the quoted alias Cake declares.'
            . ' Quote the reference with $db->name(\'%s.column\'), or write'
            . ' it as a bare FUNCTION(%s.column), which Cake quotes.',
            $alias,
            strtolower($alias),
            $alias,
            $alias
        ));
    }

    /**
     * @param string $column Alias.column
     * @param string $clause Where it was found: the select list or ORDER BY
     * @param string $fragment
     * @param string $modelAlias
     * @return self
     */
    public static function ungroupedColumn(
        $column,
        $clause,
        $fragment,
        $modelAlias
    ) {
        return new self(self::UNGROUPED_COLUMN, $fragment, $modelAlias, sprintf(
            'PostgreSQL, and MySQL with ONLY_FULL_GROUP_BY, refuse %s in the'
            . ' %s of an aggregate query: it is neither grouped nor'
            . ' aggregated, and its table\'s primary key is not grouped.'
            . ' Group it, aggregate it or drop it. Usual sources: contain'
            . ' adds the contained models\' primary keys (join them'
            . ' instead), and a model\'s default order (pass'
            . ' \'order\' => false).',
            $column,
            $clause
        ));
    }

    /**
     * @param string $column Alias.column
     * @param string $fragment
     * @param string $modelAlias
     * @return self
     */
    public static function orderNotSelected($column, $fragment, $modelAlias)
    {
        return new self(self::UNGROUPED_COLUMN, $fragment, $modelAlias, sprintf(
            'PostgreSQL refuses %s in the ORDER BY of a SELECT DISTINCT: it'
            . ' is not in the select list. Select it or drop it from the'
            . ' order. Usual source: a model\'s default order (pass'
            . ' \'order\' => false).',
            $column
        ));
    }

    /**
     * @param string $use The comparison or aggregate, identifiers unquoted
     * @param string $fragment
     * @param string $modelAlias
     * @return self
     */
    public static function booleanAsInteger($use, $fragment, $modelAlias)
    {
        $explanation = sprintf(
            'PostgreSQL refuses %s: it uses a boolean as an integer. A'
            . ' boolean column or condition compares only to TRUE or FALSE,'
            . ' and MIN, MAX, SUM and AVG take none: aggregate'
            . ' CASE WHEN ... THEN 1 ELSE 0 END instead. MySQL reads both'
            . ' spellings.',
            $use
        );
        return new self(
            self::BOOLEAN_AS_INTEGER,
            $fragment,
            $modelAlias,
            $explanation
        );
    }

    /**
     * @param string $use The call, such as IFNULL(), identifiers unquoted
     * @param string|null $replacement What to write instead, null for none
     * @param string $fragment
     * @param string $modelAlias
     * @return self
     */
    public static function mysqlOnlyFunction(
        $use,
        $replacement,
        $fragment,
        $modelAlias
    ) {
        $explanation = sprintf('PostgreSQL refuses %s, MySQL-only SQL: ', $use);
        if ($replacement === null) {
            $explanation .= 'render it through SqlDialect, which spells it'
                . ' for each engine (add a method there if none fits).';
        } else {
            $explanation .= sprintf('use %s instead.', $replacement);
        }
        return new self(
            self::MYSQL_ONLY_FUNCTION,
            $fragment,
            $modelAlias,
            $explanation
        );
    }
}
