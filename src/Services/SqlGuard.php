<?php

namespace JayAnta\AiGuard\Services;

use Closure;
use Illuminate\Database\Connection;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use JayAnta\AiGuard\Exceptions\UnsafeSqlException;
use JayAnta\AiGuard\Support\ReportsThreats;
use PDO;

/**
 * Checks SQL written by a model (text-to-SQL, "ask your data" features) before it runs:
 * a single read-only statement, allowed tables only, no file, sleep, or admin functions.
 * Wherever the SQL could be read two ways, the check fails closed.
 *
 * runReadOnly() adds a row cap, a statement timeout (MySQL, MariaDB, PostgreSQL), and a
 * rolled-back (and, on MySQL/PostgreSQL, READ ONLY) transaction. Still give the connection a
 * database user with SELECT rights only: this is a second line of defence, not a substitute for one.
 */
class SqlGuard
{
    use ReportsThreats;

    private const WRITE_KEYWORDS = [
        'insert', 'update', 'delete', 'merge', 'upsert', 'drop', 'alter', 'create', 'truncate', 'rename',
        'grant', 'revoke', 'call', 'exec', 'execute', 'copy', 'attach', 'detach', 'pragma', 'vacuum',
        'reindex', 'lock', 'unlock', 'handler', 'into', 'commit', 'rollback', 'savepoint', 'prepare', 'deallocate',
    ];

    private const FUNCTIONS = [
        'sleep', 'benchmark', 'pg_sleep', 'pg_sleep_for', 'pg_sleep_until', 'waitfor', 'load_file', 'pg_read_file',
        'pg_read_binary_file', 'pg_ls_dir', 'pg_stat_file', 'pg_read_server_files', 'lo_import', 'lo_export', 'lo_get',
        'dblink', 'dblink_exec', 'xp_cmdshell', 'sp_executesql', 'openrowset', 'opendatasource', 'utl_http', 'utl_file',
        'dbms_pipe', 'sys_eval', 'sys_exec', 'load_extension', 'readfile', 'writefile', 'randomblob', 'zeroblob',
        'pg_terminate_backend', 'pg_cancel_backend', 'set_config', 'current_setting', 'get_lock', 'release_lock',
        // These take SQL or a table name as a string literal, which the literal stripper blanks out
        'query_to_xml', 'query_to_xmlschema', 'query_to_xml_and_xmlschema', 'table_to_xml', 'table_to_xmlschema',
        'table_to_xml_and_xmlschema', 'schema_to_xml', 'schema_to_xmlschema', 'schema_to_xml_and_xmlschema',
        'database_to_xml', 'database_to_xmlschema', 'database_to_xml_and_xmlschema',
    ];

    private const SYSTEM_TABLES = [
        'information_schema', 'performance_schema',
    ];

    // Whole families of catalog objects, matched by prefix (pg_class, sqlite_master, pragma_table_info, …)
    private const SYSTEM_PREFIXES = '/\b(pg_[a-z_]+|sqlite_[a-z_]+|pragma_[a-z_]+)\b/';

    // Words that end a FROM clause and start one with commas of its own, and what must follow each
    // for it to be that clause and not an alias (SQLite takes WINDOW, older MySQL EXCEPT, as one)
    private const FROM_ENDS = [
        'group' => ['by'], 'order' => ['by'], 'limit' => null, 'window' => 'name as',
        'union' => ['all', 'distinct', 'select', '(', 'table', 'values', 'with'],
        'except' => ['all', 'distinct', 'select', '(', 'table', 'values', 'with'],
        'intersect' => ['all', 'distinct', 'select', '(', 'table', 'values', 'with'],
    ];

    // SELECT STRAIGHT_JOIN (MySQL) is a hint, not a join, before any FROM and after one of these
    private const SELECT_MODIFIERS = [
        'select', 'distinct', 'all', 'distinctrow', 'high_priority', 'sql_small_result', 'sql_big_result',
        'sql_buffer_result', 'sql_no_cache', 'sql_cache', 'sql_calc_found_rows',
    ];

    /** @var array<string, true> Drivers already reported as running model-written SQL without a time limit */
    private static array $unlimitedDrivers = [];

    private array $config;

    public function __construct(array $config)
    {
        $this->config = $config;
    }

    /**
     * @return array{detected: bool, threat_type: string|null, threat_source: string, confidence_score: int, matched_pattern: string|null, payload_snippet: string, tables: array<int, string>}
     */
    public function check(string $sql, array $options = []): array
    {
        $options = array_merge((array) ($this->config['llm_guard']['sql'] ?? []), $options);
        $tables = [];
        $reason = $this->violation($sql, $options, $tables);

        return [
            'detected' => $reason !== null,
            'threat_type' => $reason !== null ? 'unsafe_sql' : null,
            'threat_source' => 'llm_sql',
            'confidence_score' => $reason !== null ? 90 : 0,
            'matched_pattern' => $reason !== null ? mb_substr($reason, 0, 255) : null,
            'payload_snippet' => mb_substr($sql, 0, 500),
            'tables' => $tables,
        ];
    }

    /**
     * Check, then run the query with a row cap inside a transaction that is always rolled back.
     *
     * @return array<int, array<string, mixed>>
     *
     * @throws UnsafeSqlException
     */
    public function runReadOnly(string $sql, array $bindings = [], ?string $connection = null, array $options = []): array
    {
        $options = array_merge((array) ($this->config['llm_guard']['sql'] ?? []), $options);
        $result = $this->check($sql, $options);

        if ($result['detected']) {
            $this->reportThreat($result, 'blocked');

            throw new UnsafeSqlException('Refused model-written SQL: '.$result['matched_pattern']);
        }

        $query = rtrim(trim($sql), "; \t\n\r");
        $maxRows = array_key_exists('max_rows', $options) ? $options['max_rows'] : 1000;
        $cap = is_numeric($maxRows) ? max(1, (int) $maxRows) : null;

        $db = DB::connection($connection ?? ($options['connection'] ?? null));
        $driver = $db->getDriverName();

        $timeout = array_key_exists('statement_timeout_ms', $options) ? $options['statement_timeout_ms'] : 5000;
        $limit = is_numeric($timeout) && (int) $timeout > 0 ? (int) $timeout : null;

        // MySQL and MariaDB limit the session, so the limit is set before the transaction and the
        // value the session had is put back after it
        $restore = $limit !== null ? $this->limitSession($db, $driver, $limit) : null;
        $rows = [];

        try {
            if (in_array($driver, ['mysql', 'mariadb'], true)) {
                $db->statement('SET TRANSACTION READ ONLY');
            }

            $db->beginTransaction();

            try {
                if ($driver === 'pgsql') {
                    $db->statement('SET TRANSACTION READ ONLY');

                    // SET LOCAL lasts until this transaction ends, and it is always rolled back
                    if ($limit !== null) {
                        $db->statement('SET LOCAL statement_timeout = '.$limit);
                    }
                }

                // The cap is applied while reading rather than by wrapping the query in a derived
                // table: wrapping changes what valid SQL means (a trailing -- comment swallows the
                // closing parenthesis, and MySQL rejects duplicate column names in a subquery)
                $cursor = $db->cursor($query, $bindings);

                foreach ($cursor as $row) {
                    $rows[] = (array) $row;

                    if ($cap !== null && count($rows) >= $cap) {
                        break;
                    }
                }

                // Finish with the statement before the transaction is rolled back
                unset($cursor);
            } finally {
                $db->rollBack();
            }
        } finally {
            if ($restore !== null) {
                $restore();
            }
        }

        return $rows;
    }

    /**
     * Limit how long the next statements may run on MySQL (max_execution_time, milliseconds,
     * SELECT only) or MariaDB (max_statement_time, seconds), and return what puts the session's
     * own value back. PostgreSQL is limited inside the transaction instead. Any other driver has
     * no limit PDO can set, so the query runs unlimited and that is logged once per process.
     */
    private function limitSession(Connection $db, string $driver, int $milliseconds): ?Closure
    {
        if ($driver === 'pgsql') {
            return null;
        }

        if (! in_array($driver, ['mysql', 'mariadb'], true)) {
            $this->warnUnlimited($driver);

            return null;
        }

        $maria = $driver === 'mariadb' || str_contains((string) $db->getPdo()->getAttribute(PDO::ATTR_SERVER_VERSION), 'MariaDB');
        $variable = $maria ? 'max_statement_time' : 'max_execution_time';
        $value = $maria ? number_format($milliseconds / 1000, 3, '.', '') : (string) $milliseconds;

        try {
            $previous = ((array) $db->selectOne("SELECT @@SESSION.{$variable} AS previous", [], false))['previous'] ?? null;
        } catch (QueryException) {
            // A server too old to have the variable
            $this->warnUnlimited($driver);

            return null;
        }

        $db->statement("SET SESSION {$variable} = {$value}");

        return fn () => $db->statement("SET SESSION {$variable} = ".(is_numeric($previous) ? $previous : 'DEFAULT'));
    }

    private function warnUnlimited(string $driver): void
    {
        if (isset(self::$unlimitedDrivers[$driver])) {
            return;
        }

        self::$unlimitedDrivers[$driver] = true;

        Log::warning("AI Guard cannot limit how long model-written SQL runs on the {$driver} driver, so llm_guard.sql.statement_timeout_ms does not apply there. Set it to null to silence this warning.");
    }

    /**
     * @param  array<int, string>  $tables
     */
    private function violation(string $sql, array $options, array &$tables): ?string
    {
        $reason = $this->violationAs('default', $sql, $options, $tables);

        // Databases disagree on what "--x", "[...]" and "$a$" are (see stripLiterals()), so the
        // query must also be safe the way each of them reads it
        foreach (['postgresql', 'mysql', 'sqlite'] as $dialect) {
            if ($reason !== null) {
                break;
            }

            $ignored = [];
            $reason = $this->violationAs($dialect, $sql, $options, $ignored);
        }

        return $reason;
    }

    /**
     * @param  array<int, string>  $tables
     */
    private function violationAs(string $dialect, string $sql, array $options, array &$tables): ?string
    {
        $problem = null;
        $names = null;
        $code = rtrim(trim($this->stripLiterals($sql, $problem, $dialect, $names)), "; \t\n\r");

        if ($problem !== null) {
            return $problem;
        }
        if ($code === '') {
            return 'empty query';
        }
        if (str_contains($code, ';')) {
            return 'more than one statement';
        }
        if (! preg_match('/^\(*\s*(select|with)\b/i', $code)) {
            return 'only SELECT queries are allowed';
        }

        $lower = strtolower($code);

        if (preg_match('/\b('.implode('|', self::WRITE_KEYWORDS).')\b/', $lower, $match)) {
            return "write or admin keyword: {$match[1]}";
        }
        if (preg_match('/\bfor\s+(share|no\s+key\s+update|key\s+share)\b/', $lower)) {
            return 'row locking';
        }

        $functions = array_map(fn ($f) => preg_quote(strtolower((string) $f), '/'), array_merge(self::FUNCTIONS, (array) ($options['deny_functions'] ?? [])));
        if (preg_match('/\b('.implode('|', $functions).')\b/', $lower, $match)) {
            return "dangerous function: {$match[1]}";
        }

        if (! ($options['allow_system_tables'] ?? false)
            && (preg_match('/\b('.implode('|', self::SYSTEM_TABLES).')\b/', $lower, $match)
                || preg_match(self::SYSTEM_PREFIXES, $lower, $match)
                || preg_match('/\b(mysql|sys)\s*\./', $lower, $match))) {
            return "system table: {$match[1]}";
        }

        // Read from the copy that keeps every quoted name whole, so a quoted name is never taken
        // for a keyword, and a name a database reads one way is not read here another
        $unreadable = null;
        $tables = $this->tables(strtolower((string) $names), $dialect, $unreadable);

        if ($unreadable !== null) {
            return $unreadable;
        }

        $allowed = array_map(fn ($t) => strtolower((string) $t), (array) ($options['allowed_tables'] ?? []));

        foreach ($allowed === [] ? [] : $tables as $table) {
            if (! in_array($table, $allowed, true)) {
                return "table not allowed: {$table}";
            }
        }

        return null;
    }

    /**
     * Replace string literals with '' and drop comments, so keywords are only matched in code.
     * Quoted identifiers keep their name. Anything a database could read differently is reported.
     *
     * $names receives the same code with every quoted identifier kept whole, as one token that
     * holds its exact name and that no keyword can match: tables() reads it, so a quoted alias
     * such as "where" cannot end a FROM list early, and "x""y" stays the one name x"y.
     *
     * $dialect picks how the constructs databases disagree on are read:
     *   default     "--" is a comment before whitespace, [ ] quote a name, $tag$ quotes a string
     *   postgresql  "--" is always a comment, [ ] are an array, $tag$ quotes a string
     *   mysql       "--" is a comment before whitespace or a control character, $ is part of a name
     *   sqlite      "--" is always a comment (as in SQL Server), [ ] quote a name, $ is not a quote
     *
     * @param-out string $names
     */
    private function stripLiterals(string $sql, ?string &$problem, string $dialect = 'default', ?string &$names = null): string
    {
        $bracketQuotes = in_array($dialect, ['default', 'sqlite'], true);
        $dollarQuotes = in_array($dialect, ['default', 'postgresql'], true);

        $out = '';
        $names = '';
        $length = strlen($sql);
        $i = 0;

        while ($i < $length) {
            $char = $sql[$i];
            $next = $sql[$i + 1] ?? '';

            if ($char === "'") {
                $end = $i + 1;
                while ($end < $length) {
                    if ($sql[$end] === "'" && ($sql[$end + 1] ?? '') === "'") {
                        $end += 2;

                        continue;
                    }
                    if ($sql[$end] === "'") {
                        break;
                    }
                    $end++;
                }

                $literal = substr($sql, $i, $end - $i + 1);
                // MySQL treats \' as an escape, PostgreSQL does not: the statement boundary is ambiguous
                if (str_contains($literal, '\\')) {
                    $problem = 'backslash escape in a string literal';
                }
                if ($end >= $length) {
                    $problem = 'unterminated string literal';
                }

                $out .= "''";
                $names .= " '' ";
                $i = $end + 1;

                continue;
            }

            // "name", `name`, and the [name] SQLite and SQL Server also accept
            if ($char === '"' || $char === '`' || ($char === '[' && $bracketQuotes)) {
                $close = $char === '[' ? ']' : $char;
                $name = '';
                $end = $i + 1;

                while ($end < $length) {
                    if ($sql[$end] === $close) {
                        // A doubled quote is one quote inside the name: "x""y" is the name x"y
                        if ($close !== ']' && ($sql[$end + 1] ?? '') === $close) {
                            $name .= $close;
                            $end += 2;

                            continue;
                        }

                        break;
                    }

                    $name .= $sql[$end];
                    $end++;
                }

                if ($end >= $length) {
                    // Everything after would be swallowed here but executed by the database
                    $problem = 'unterminated quoted identifier';
                }

                // MySQL reads "..." as a string, in which \" does not end it: with a backslash
                // inside, where the name ends depends on the database
                if ($close === '"' && str_contains($name, '\\')) {
                    $problem = 'backslash in a quoted name';
                }

                // The quotes themselves separate tokens: without a space FROM`secrets` would
                // fuse into "fromsecrets" and the table would not be seen at all. Only the last two
                // bytes can decide /\w$/ ($ also matches before a final newline); matching all of
                // $out for every name made the check quadratic in the number of names (AI-29)
                $out .= (preg_match('/\w$/', substr($out, -2)) === 1 ? ' ' : '').preg_replace('/\W/', '_', $name);
                $names .= " \x01".bin2hex($name)."\x02 ";
                $i = $end + 1;
                if (preg_match('/\A\w/', substr($sql, $i, 1)) === 1) {
                    $out .= ' ';
                }

                continue;
            }

            // MySQL only treats -- as a comment when whitespace (or a control character) follows, so
            // there "1--1" is code; PostgreSQL, SQLite and SQL Server end the line at any --
            $endsLine = match ($dialect) {
                'postgresql', 'sqlite' => true,
                'mysql' => $i + 2 >= $length || ord($sql[$i + 2]) <= 0x20,
                default => $i + 2 >= $length || ctype_space($sql[$i + 2]),
            };
            if ($char === '-' && $next === '-' && $endsLine) {
                $end = strpos($sql, "\n", $i);
                $i = $end === false ? $length : $end;
                $out .= ' ';
                $names .= ' ';

                continue;
            }

            // MySQL reads # as a comment to end of line; PostgreSQL reads it as an operator
            if ($char === '#') {
                $problem = 'ambiguous "#" (a comment in MySQL, an operator in PostgreSQL)';
                $out .= ' ';
                $names .= ' ';
                $i++;

                continue;
            }

            if ($char === '/' && $next === '*') {
                // MySQL runs the contents of /*! ... */, MariaDB those of /*M! ... */ as well
                if (($sql[$i + 2] ?? '') === '!' || strtoupper(substr($sql, $i + 2, 2)) === 'M!') {
                    $problem = 'executable comment';
                }
                $end = strpos($sql, '*/', $i + 2);
                $i = $end === false ? $length : $end + 2;
                $out .= ' ';
                $names .= ' ';

                continue;
            }

            if ($dollarQuotes && $char === '$' && ($i === 0 || ! preg_match('/[\w$]/', $sql[$i - 1])) && preg_match('/\G\$([a-z_]\w*)?\$/i', $sql, $match, 0, $i)) {
                $end = strpos($sql, $match[0], $i + strlen($match[0]));
                if ($end === false) {
                    // Like an unterminated quote: everything after it is hidden here but read
                    // as code by a database that ends the literal differently
                    $problem = 'unterminated dollar-quoted string';
                }
                $i = $end === false ? $length : $end + strlen($match[0]);
                $out .= "''";
                $names .= " '' ";

                continue;
            }

            $out .= $char;
            // The bytes that mark a quoted name are never taken from the query itself
            $names .= $char === "\x01" || $char === "\x02" ? ' ' : $char;
            $i++;
        }

        return $out;
    }

    /**
     * Every table the query reads, found the way a database finds them: after FROM, after each
     * comma of a FROM list (one that follows an ON or USING condition, an index hint or an alias
     * column list included), after JOIN, STRAIGHT_JOIN and CROSS or OUTER APPLY, first in a
     * parenthesised join, after TABLE, and after ONLY. An unquoted name may start with a digit (MySQL) and
     * hold any letter outside ASCII; a quoted one is taken exactly as written.
     *
     * A common table expression stands for itself only after its own definition closes: in
     * "WITH users AS (SELECT * FROM users)" the inner reference is the real table.
     *
     * $unreadable is set when what stands where a table name goes is not one this can read: a
     * string (SQLite reads FROM 'secrets' as the table secrets), or anything else unexpected.
     *
     * @param  string  $code  The lower-cased $names copy from stripLiterals()
     * @return array<int, string>
     */
    private function tables(string $code, string $dialect, ?string &$unreadable): array
    {
        preg_match_all('/\x01[0-9a-f]*\x02|[a-z0-9_$\x80-\xff]+|\'\'|\S/', $code, $matches);
        $tokens = $matches[0];
        $count = count($tokens);
        $ctes = $this->commonTableExpressions($tokens);

        // Where [ ] do not quote a name they are an array, and what they hold is no table reference
        $arrays = ! in_array($dialect, ['default', 'sqlite'], true);

        $tables = [];
        // One frame per open parenthesis. from: inside a FROM clause; expect: what comes next in
        // it (table, alias, condition); noFrom: FROM is part of an expression here (EXTRACT, ...)
        $frames = [['from' => false, 'expect' => null, 'noFrom' => false]];

        for ($k = 0; $k < $count; $k++) {
            $token = $tokens[$k];
            $top = count($frames) - 1;
            $expect = $frames[$top]['expect'];

            if ($expect === 'table') {
                if ($token === '(') {
                    $frames[$top]['expect'] = 'alias';
                    $frames[] = in_array($tokens[$k + 1] ?? '', ['select', 'with', 'values', 'table'], true)
                        ? ['from' => false, 'expect' => null, 'noFrom' => false]
                        // A parenthesised join: "(secrets CROSS JOIN users)" starts with a table
                        : ['from' => true, 'expect' => 'table', 'noFrom' => false];

                    continue;
                }

                if ($token === '[' && $arrays) {
                    $k = $this->closing($tokens, $k, '[', ']') ?? $count;
                    $frames[$top]['expect'] = 'alias';

                    continue;
                }

                // PostgreSQL reads "ONLY secrets" and "ONLY (secrets)" as the table secrets, where
                // MySQL and SQLite read "only secrets" as the table only: both are recorded
                $next = $tokens[$k + 1] ?? '';
                if ($this->keywordAt($tokens, $k) === 'only' && ! (isset($ctes['only']) && $k > $ctes['only'])
                    && ($next === '(' || $this->isName($next))) {
                    if ($next !== '(') {
                        $tables[] = 'only';
                    }

                    continue;
                }

                if ($this->isName($token)) {
                    $start = $k;
                    $parts = [$this->name($token)];

                    while (($tokens[$k + 1] ?? '') === '.' && $this->isName($tokens[$k + 2] ?? '')) {
                        $parts[] = $this->name($tokens[$k + 2]);
                        $k += 2;
                    }

                    // A quoted name with a dot in it would read as schema.table here
                    if (in_array('', $parts, true) || array_filter($parts, fn (string $part) => str_contains($part, '.')) !== []) {
                        $unreadable = 'a table reference that could not be read';

                        return array_values(array_unique($tables));
                    }

                    $name = implode('.', $parts);

                    if (! (count($parts) === 1 && isset($ctes[$name]) && $start > $ctes[$name])) {
                        $tables[] = $name;
                    }

                    $frames[$top]['expect'] = 'alias';

                    continue;
                }

                // A number is no table: this FROM was part of an expression ("IS DISTINCT FROM 2")
                if (ctype_digit($token)) {
                    $frames[$top]['expect'] = 'alias';

                    continue;
                }

                if ($token === ')') {
                    if ($top > 0) {
                        array_pop($frames);
                    }

                    continue;
                }

                $unreadable = $token === "''" ? 'a string where a table name goes' : 'a table reference that could not be read';

                return array_values(array_unique($tables));
            }

            if ($token === '(') {
                $frames[] = ['from' => false, 'expect' => null, 'noFrom' => in_array($this->keywordAt($tokens, $k - 1), ['extract', 'substring', 'trim', 'overlay', 'position'], true)];

                continue;
            }

            if ($token === ')') {
                if ($top > 0) {
                    array_pop($frames);
                }

                continue;
            }

            // Every comma of a FROM list starts a new table, an ON or USING condition before it or not
            if ($token === ',') {
                if ($frames[$top]['from'] && $expect !== null) {
                    $frames[$top]['expect'] = 'table';
                }

                continue;
            }

            $word = $this->keywordAt($tokens, $k);
            if ($word === null) {
                continue;
            }

            if ($word === 'from') {
                if (! $frames[$top]['noFrom'] && ! $this->isDistinctFrom($tokens, $k)) {
                    $frames[$top]['from'] = true;
                    $frames[$top]['expect'] = 'table';
                }

                continue;
            }

            $previous = $this->keywordAt($tokens, $k - 1);

            $hint = ! $frames[$top]['from'] && in_array($previous, self::SELECT_MODIFIERS, true);

            if ($word === 'join'
                || ($word === 'straight_join' && ! $hint)
                || ($word === 'apply' && in_array($previous, ['cross', 'outer'], true))) {
                $frames[$top]['from'] = true;
                $frames[$top]['expect'] = 'table';

                continue;
            }

            // TABLE name (PostgreSQL, MySQL 8) is SELECT * FROM name
            if ($word === 'table') {
                $at = $this->keywordAt($tokens, $k + 1) === 'only' ? $k + 2 : $k + 1;

                if ($this->isName($tokens[$at] ?? '')) {
                    $frames[$top]['expect'] = 'table';
                    $k = $at - 1;
                }

                continue;
            }

            if (! $frames[$top]['from'] || $expect === null) {
                continue;
            }

            // A MySQL index hint, USE|FORCE|IGNORE INDEX|KEY [FOR JOIN|ORDER BY|GROUP BY] (...): its
            // ORDER BY or GROUP BY does not end the FROM list, and a comma after it starts a table
            if (in_array($word, ['use', 'force', 'ignore'], true) && in_array($this->keywordAt($tokens, $k + 1), ['index', 'key'], true)) {
                $at = $k + 2;

                if ($this->keywordAt($tokens, $at) === 'for') {
                    $for = $this->keywordAt($tokens, $at + 1);
                    $at += $for === 'join' ? 2 : (in_array($for, ['order', 'group'], true) && $this->keywordAt($tokens, $at + 2) === 'by' ? 3 : 0);
                }

                if (($tokens[$at] ?? '') === '(') {
                    $frames[$top]['expect'] = 'alias';
                    $k = $at - 1;

                    continue;
                }
            }

            // Whatever follows AS is the alias, even a word that reads like a keyword
            if ($word === 'as' && $expect === 'alias') {
                if ($this->isName($tokens[$k + 1] ?? '')) {
                    $k++;
                }

                continue;
            }

            if ($word === 'on' || $word === 'using') {
                $frames[$top]['expect'] = 'condition';

                continue;
            }

            if ($this->endsFrom($tokens, $k, $word)) {
                $frames[$top]['from'] = false;
                $frames[$top]['expect'] = null;
            }
        }

        return array_values(array_unique($tables));
    }

    /**
     * Names declared in a leading WITH list, each mapped to the token where its body ends.
     * Only that list counts: "SELECT … WINDOW w AS (), users AS ()" declares no tables.
     *
     * @param  array<int, string>  $tokens
     * @return array<string, int>
     */
    private function commonTableExpressions(array $tokens): array
    {
        $k = 0;
        while (($tokens[$k] ?? '') === '(') {
            $k++;
        }

        if (($tokens[$k] ?? '') !== 'with') {
            return [];
        }

        $k += ($tokens[$k + 1] ?? '') === 'recursive' ? 2 : 1;
        $ctes = [];

        while ($this->isName($tokens[$k] ?? '')) {
            $name = $this->name($tokens[$k]);
            $k++;

            // A column list: "tree (id, parent) AS (...)"
            if (($tokens[$k] ?? '') === '(') {
                $k = ($this->closing($tokens, $k, '(', ')') ?? count($tokens)) + 1;
            }

            if (($tokens[$k] ?? '') !== 'as') {
                break;
            }

            $k++;
            $k += ($tokens[$k] ?? '') === 'not' ? 1 : 0;
            $k += ($tokens[$k] ?? '') === 'materialized' ? 1 : 0;

            $end = ($tokens[$k] ?? '') === '(' ? $this->closing($tokens, $k, '(', ')') : null;
            if ($end === null) {
                break;
            }

            $ctes[$name] = $end;
            $k = $end + 1;

            if (($tokens[$k] ?? '') !== ',') {
                break;
            }

            $k++;
        }

        return $ctes;
    }

    /**
     * @param  array<int, string>  $tokens
     */
    private function closing(array $tokens, int $open, string $opening, string $closing): ?int
    {
        $depth = 0;

        for ($i = $open, $count = count($tokens); $i < $count; $i++) {
            if ($tokens[$i] === $opening) {
                $depth++;
            } elseif ($tokens[$i] === $closing && --$depth === 0) {
                return $i;
            }
        }

        return null;
    }

    /**
     * A name a table can have: a quoted identifier, or an unquoted word that is not only digits.
     */
    private function isName(string $token): bool
    {
        return str_starts_with($token, "\x01")
            || (preg_match('/^[a-z0-9_$\x80-\xff]+$/', $token) === 1 && ! ctype_digit($token));
    }

    private function name(string $token): string
    {
        return str_starts_with($token, "\x01") ? strtolower((string) hex2bin(substr($token, 1, -1))) : $token;
    }

    /**
     * The keyword at $k: an unquoted word, never one that follows a dot ("t.from" is a column).
     *
     * @param  array<int, string>  $tokens
     */
    private function keywordAt(array $tokens, int $k): ?string
    {
        $token = $tokens[$k] ?? '';

        return preg_match('/^[a-z_][a-z0-9_]*$/', $token) === 1 && ($tokens[$k - 1] ?? '') !== '.' ? $token : null;
    }

    /**
     * Does the word at $k start the clause it names? Only when what follows fits that clause:
     * a word that is not reserved everywhere is otherwise an alias, and the FROM list goes on.
     *
     * @param  array<int, string>  $tokens
     */
    private function endsFrom(array $tokens, int $k, string $word): bool
    {
        if (! array_key_exists($word, self::FROM_ENDS)) {
            return false;
        }

        $next = $tokens[$k + 1] ?? '';
        $follows = self::FROM_ENDS[$word];

        return match (true) {
            $follows === null => $next !== ',' && $next !== '',
            $follows === 'name as' => $this->isName($next) && ($tokens[$k + 2] ?? '') === 'as',
            default => in_array($next, (array) $follows, true),
        };
    }

    /**
     * "a IS [NOT] DISTINCT FROM b" compares two values; b is no table.
     *
     * @param  array<int, string>  $tokens
     */
    private function isDistinctFrom(array $tokens, int $k): bool
    {
        if ($this->keywordAt($tokens, $k - 1) !== 'distinct') {
            return false;
        }

        $before = $this->keywordAt($tokens, $k - 2);

        return $before === 'is' || ($before === 'not' && $this->keywordAt($tokens, $k - 3) === 'is');
    }
}
