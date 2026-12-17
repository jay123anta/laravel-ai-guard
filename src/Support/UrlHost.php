<?php

namespace JayAnta\AiGuard\Support;

/**
 * Where a URL would actually send a request — which is not always what parse_url() reports.
 * Browsers strip control characters, read a backslash as a slash, and ignore extra slashes
 * after a scheme, so "https:/evil.com", "https:///evil.com", "//evil.com" and
 * "http://evil.com\@example.com" all reach evil.com. Anything that is not plainly relative
 * therefore resolves to a host (possibly an empty one, which never matches an allow-list).
 *
 * HTTP clients do not always read a URL the way a browser does: curl, Guzzle and PHP's curl
 * extension keep a backslash inside the authority, so "http://example.com\@evil.com" reaches
 * evil.com there. destination() is the stricter reading the egress and MCP server allow-lists
 * use: a URL two clients could send to different hosts has no host there at all.
 */
final class UrlHost
{
    private const SCHEME = '[a-z][a-z0-9+.\-]*';

    /**
     * SCHEME as the scan for URLs in text reads it: at most 32 characters, so the scan does a
     * bounded amount of work at each position of a long run of letters. A longer scheme is still
     * found, from its last 32 characters, with the same host after it.
     */
    private const SCAN_SCHEME = '[a-z][a-z0-9+.\-]{0,31}';

    /**
     * A Windows drive: one ASCII letter, a colon, and one slash or any number of backslashes (JSON
     * text doubles them: "C:\\temp"). No HTTP client reads "c:" as a scheme (curl and Guzzle
     * refuse it), and a browser does not read backslashes after it as slashes. Two slashes
     * ("C://host") are still a URL.
     */
    private const DRIVE = '[a-z]:(?:/(?![/\\\\])|\\\\++(?!/))';

    /**
     * What a drive follows: the start of the value, a space, a quote, or one of ( [ { < > = , ; |.
     * After anything else, "c:" is a scheme: a browser reads "https:c:/x" as https://c/x.
     */
    private const DRIVE_AFTER = ' "\'`(\[{<>=,;|';

    /** Schemes that carry an address rather than an authority: they send to the address's domain */
    private const ADDRESS_SCHEMES = ['mailto', 'mail', 'sms', 'tel', 'callto'];

    /** How deep into tool arguments destinations are looked for before the value is refused */
    private const MAX_DEPTH = 12;

    /**
     * Top-level domains that make a bare value ("evil.com", with nothing after it) a host. None of
     * them is a common file extension, so "notes.txt", "script.sh" and "clip.mov" stay file names.
     * llm_guard.tools.egress_tlds adds to this list; nothing removes an entry from it.
     */
    public const TLDS = [
        'com', 'net', 'org', 'edu', 'gov', 'mil', 'int', 'io', 'dev', 'app', 'info', 'biz', 'co',
        'in', 'uk', 'us', 'au', 'ca', 'de', 'fr', 'jp', 'cn', 'ru', 'br', 'test', 'example', 'localhost',
    ];

    /**
     * Drop the control characters a browser removes from inside a URL (tab, newline, DEL, …).
     * Spaces are kept: they end a URL rather than being ignored, so removing them here would
     * glue neighbouring words onto a host when scanning prose.
     */
    public static function clean(string $url): string
    {
        return (string) preg_replace('/[\x00-\x1F\x7F]+/', '', $url);
    }

    /**
     * The URL as a browser reads it: control characters and spaces gone, backslashes folded
     * to slashes, and a scheme's slash run collapsed to two ("https:/host" → "https://host").
     */
    public static function normalize(string $url): string
    {
        $url = str_replace('\\', '/', (string) preg_replace('/[\x00-\x20\x7F]+/', '', $url));

        return (string) preg_replace('#^('.self::SCHEME.'):/+#i', '$1://', $url, 1);
    }

    /**
     * The host a fetch would reach, or null when the URL is genuinely relative to this site.
     * A URL with a scheme but no parsable authority returns '' — unknown, never same-site.
     * A host that ends in a number is the IPv4 address it reads as (see hostOf()).
     */
    public static function host(string $url): ?string
    {
        $url = self::normalize($url);

        if ($url === '') {
            return null;
        }

        // Protocol-relative URLs address a remote host
        if (str_starts_with($url, '//')) {
            $url = 'https:'.$url;
        } elseif (! preg_match('#^'.self::SCHEME.':#i', $url)) {
            return null;
        }

        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));

        // mailto: and other address-carrying schemes send to the address's domain
        if (in_array($scheme, self::ADDRESS_SCHEMES, true)) {
            return self::emailHost(substr($url, strlen($scheme) + 1));
        }

        $host = parse_url($url, PHP_URL_HOST);

        return is_string($host) ? self::hostOf($host) : '';
    }

    /**
     * The host an HTTP client would connect to, for the egress and MCP server allow-lists: host(),
     * except that a URL whose authority clients read differently (see hasAmbiguousAuthority()) is
     * refused with '' rather than read one client's way. null when the value is not a URL.
     */
    public static function destination(string $url): ?string
    {
        $host = self::host($url);

        return $host !== null && $host !== '' && self::hasAmbiguousAuthority($url) ? '' : $host;
    }

    /**
     * Whether two clients could send this URL to different hosts. Userinfo has no use in a value
     * these checks read, so any "@" before the first "/" after the host is refused, as is a
     * backslash there, and a path that opens with "@":
     *
     * - "http://example.com\@evil.com/": a browser reads the backslash as a slash and goes to
     *   example.com; curl, Guzzle and PHP's curl extension read "example.com\" as userinfo
     *   and go to evil.com.
     * - "https://example.com#@evil.com/": refused too, since not every client has ended the
     *   authority at "?" or "#".
     * - "https://example.com/@evil.com": the first form with its backslash folded.
     *
     * After slashes alone the authority is read as an HTTP client reads it, up to the first "/".
     * After a scheme and a backslash among the slashes ("https:\\host") no HTTP client reads an
     * authority at all, so it is read as a browser reads it, with every backslash as a slash.
     * Without a scheme, a backslash among the leading slashes ("\\host\share") is refused: a
     * browser reads a protocol-relative URL, while curl adds "http://" and reads a host
     * name that starts with backslashes, so "\\example.com\@evil.com" reaches evil.com there.
     */
    public static function hasAmbiguousAuthority(string $url): bool
    {
        $raw = (string) preg_replace('/[\x00-\x20\x7F]+/', '', $url);
        $normalized = self::normalize($url);

        // Protocol-relative
        if (preg_match('#^[/\\\\]{2}#', $raw) === 1) {
            if (preg_match('#^[/\\\\]*\\\\#', $raw) === 1) {
                return true;
            }

            $raw = 'https:'.$raw;
            $normalized = 'https:'.$normalized;
        }

        if (preg_match('#^('.self::SCHEME.'):([/\\\\]*)(.*)$#is', $raw, $match) !== 1 || in_array(strtolower($match[1]), self::ADDRESS_SCHEMES, true)) {
            return false;
        }

        [, , $slashes, $rest] = $match;
        $clientReading = ! str_contains($slashes, '\\');
        $authority = (string) preg_replace($clientReading ? '#/.*$#s' : '#[/\\\\].*$#s', '', $rest);

        if (str_contains($authority, '@') || ($clientReading && str_contains($authority, '\\'))) {
            return true;
        }

        return preg_match('#^'.self::SCHEME.'://[^/?\#]*/+@#i', $normalized) === 1;
    }

    /**
     * Lower-cased, without a trailing dot, port, or userinfo. '' when the host holds a character
     * a hostname cannot: unreadable, so it never matches an allow-list.
     */
    public static function canonical(string $host): string
    {
        $host = strtolower(trim($host));
        $host = (string) preg_replace('/^[^@]*@/', '', $host);
        $host = (string) preg_replace('/:\d*$/', '', $host);

        // Punctuation after a hostname in prose ("evil.test>", "evil.test).") is not part of it
        $trimmed = preg_replace('/[^\p{L}\p{M}\p{N}]+$/u', '', $host);

        // Anything else is part of the host, not where it ends: a browser keeps "_", decodes "%2E"
        // and maps "。" to a dot, so "example.com_.evil.test" and "example.com%2Eevil.test" are
        // names under evil.test. Reading them as example.com would let them through an allow-list.
        if (! is_string($trimmed) || preg_match('/[^\p{L}\p{M}\p{N}.\-]/u', $trimmed) !== 0) {
            return '';
        }

        return trim($trimmed, '.');
    }

    /**
     * @param  array<int, string>  $domains
     */
    public static function matches(?string $host, array $domains): bool
    {
        // Relative URLs stay on this site
        if ($host === null) {
            return true;
        }

        if ($host === '') {
            return false;
        }

        // A host that ends in a number is an IPv4 address, which has no subdomains: it matches only
        // an entry that is the same address with four decimal parts ("127.0.0.1"), never "0.1"
        $address = preg_match('/[0-9]$/', $host) === 1;

        foreach ($domains as $domain) {
            $domain = self::canonical((string) $domain);

            if ($domain !== '' && ($host === $domain || (! $address && str_ends_with($host, '.'.$domain)))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Every host a value could send data to — URLs and email addresses found in strings,
     * array keys, array values, and object properties.
     *
     * @param  array<int, string>  $tlds  Top-level domains that make a bare value a host, on top of TLDS
     * @return array<int, string>
     */
    public static function hostsIn(mixed $value, int $depth = 0, array $tlds = []): array
    {
        // Past the depth limit the arguments are reported as an address that could not be read,
        // never as "no destinations": returning nothing here would let a URL nested deeply
        // enough walk straight through an egress allow-list
        if ($depth > self::MAX_DEPTH) {
            return [''];
        }

        if (is_object($value)) {
            $value = get_object_vars($value);
        }

        if (is_array($value)) {
            $hosts = [];

            foreach ($value as $key => $item) {
                if (is_string($key)) {
                    array_push($hosts, ...self::hostsInString($key, $tlds));
                }

                array_push($hosts, ...self::hostsIn($item, $depth + 1, $tlds));
            }

            return array_values(array_unique($hosts));
        }

        return is_string($value) ? self::hostsInString($value, $tlds) : [];
    }

    /**
     * @param  array<int, string>  $tlds
     * @return array<int, string>
     */
    private static function hostsInString(string $text, array $tlds): array
    {
        $hosts = [];

        // Control characters first, so a host split by a tab or newline is read as the browser reads it
        $text = self::clean($text);

        // Anything with a scheme, and protocol-relative URLs, anywhere in the string. They are found
        // in a copy with every backslash read as a slash, so "https:\\evil.com", "\\evil.com\share"
        // and the JSON-escaped "https:\/\/evil.com" are found too. The copy is the same length, so
        // each match is then checked as written, by destination(). A browser also reads an
        // authority straight after "http:", "https:", "ws:", "wss:" or "ftp:". Every step takes
        // time in proportion to the value's length, whatever it holds
        $scan = self::scanCopy($text);
        $pattern = '#(?:'.self::SCAN_SCHEME.':)?/{2,}[^\s"\'<>]+|'.self::SCAN_SCHEME.':/+[^\s"\'<>]+|(?<![a-z0-9+.\-])(?:https?|wss?|ftp):(?![/\s])[^\s"\'<>]+#i';

        // One match at a time, and each host kept once, so a value made of many short URLs costs
        // no more memory than the hosts it names
        $seen = [];
        $next = [];
        for ($from = 0; preg_match($pattern, $scan, $match, PREG_OFFSET_CAPTURE, $from) === 1; $from = $offset + strlen($candidate)) {
            [$candidate, $offset] = $match[0];
            $url = substr($text, $offset, strlen($candidate));
            $host = self::authorityRunsOn($url, $text, $offset + strlen($candidate), $next)
                ? ''
                : (string) self::destination($url);

            if (! isset($seen[$host])) {
                $seen[$host] = true;
                $hosts[] = $host;
            }
        }

        // Email addresses anywhere, not only when the whole value is one. The domain runs on to the
        // next separator, so "bob@example.com。evil.test" is read whole rather than as example.com
        if (preg_match_all('/[A-Za-z0-9._%+\-]+@((?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}[^\s"\'<>,;()\[\]\/:?#]*)/', $text, $matches)) {
            foreach ($matches[1] as $domain) {
                $hosts[] = self::canonical($domain);
            }
        }

        // A value that is itself a destination without a scheme, which an HTTP client sends to as
        // http://…: an IPv4 address in any form a client reads (see bareHost()), a host followed by
        // a path, query or fragment ("evil.com/collect?d=1"), including one spelled with characters
        // a hostname cannot hold ("example.com_.evil.test/x"), and a bare host ("evil.com",
        // "evil.com:8080") whose last label is a known top-level domain. A bare word with any other
        // ending ("notes.txt", "my_notes.txt", "evil.unknownzz") reads as a file name.
        $bare = trim($text);
        $browserHosts = [];
        if (preg_match('#^([^\s/?\#\\\\]+)([/?\#\\\\]|$)#', $bare, $match)) {
            $browserHosts = self::bareHost($match[1], $match[2], $tlds);
            array_push($hosts, ...$browserHosts);
        }

        // The same value read with the backslash kept in the host
        // name: the system resolver un-escapes it ("\X" is X, "\DDD" the byte DDD), so
        // "ev\il.com" reaches evil.com and "example.com\evil.com" a host under comevil.com. Once
        // the first reading has found a host, the value is a destination, whatever its last label.
        // Not when the part a client would connect to, after the last "@", holds a character no
        // host name can: compact JSON text ('{"to":"bob@example.com","note":"a\nb"}') sends nowhere
        if (str_contains($bare, '\\') && ! self::isDrivePath($bare, 0) && preg_match('#^([^\s/?\#]+)([/?\#]|$)#', $bare, $match)
            && strpbrk(substr($match[1], (int) strrpos('@'.$match[1], '@')), '{}"<>|^`') === false) {
            array_push($hosts, ...self::resolverHost($match[1], $match[2] !== '' || $browserHosts === [] ? $match[2] : '\\', $tlds));
        }

        // An address whose domain holds a backslash cannot be read with confidence either
        if (self::addressHoldsBackslash($text)) {
            $hosts[] = '';
        }

        return array_values(array_unique(array_filter($hosts, fn (string $host) => $host !== '' || $bare !== '')));
    }

    /**
     * The host a bare value names, when it is a destination: an IPv4 address (see numericForm()), a
     * name followed by a path, query or fragment with a ".letters" ending, or a name ending in a
     * known top-level domain.
     *
     * Numbers are read as an address when a path, query, fragment or backslash follows them
     * ("2130706433/x", "127.1/x"), and with nothing after them only when they cannot be an ordinary
     * number: four parts ("127.0.0.1", "0177.0.0.1"), a hex part ("0x7f000001"), userinfo before
     * them ("a@2130706433", "mailto:a@2130706433"), or a port after anything but a one- or two-digit
     * number ("2130706433:80"; "10:30" is a time). A number alone ("2130706433", "127.1", "19.99")
     * is read as a number.
     *
     * @param  array<int, string>  $tlds
     * @return array<int, string>
     */
    private static function bareHost(string $token, string $next, array $tlds): array
    {
        $host = (string) preg_replace('/^[^@]*@/', '', $token);
        $authority = (string) preg_replace('/:\d*$/', '', $host);

        $numeric = self::numericForm($authority);
        if ($numeric !== null) {
            $read = $next !== '' || $numeric['parts'] >= 4 || $numeric['hex'] || $host !== $token
                || ($authority !== $host && preg_match('/^[0-9]{1,2}$/', $authority) !== 1);

            return $read ? [$numeric['address']] : [];
        }

        $named = $next !== ''
            ? preg_match('/\.[a-z]{2,}\.?$/i', $authority) === 1
            : self::endsInKnownTld($authority, $tlds);

        return $named ? [self::canonical($token)] : [];
    }

    /**
     * A bare value made of numbers and dots, read as an IPv4 address: the address, or '' when it is
     * not one every client reads the same way (see hostOf()), with how many parts it has and whether
     * one is hex. A value whose last part holds a digit written outside ASCII ("１２７.0.0.1", which
     * curl on Windows and PHP's curl extension read as 127.0.0.1) is refused. null for anything else:
     * a name or a version with letters in it ("python3.11"), which no client reads as an address.
     *
     * @return array{address: string, parts: int, hex: bool}|null
     */
    private static function numericForm(string $authority): ?array
    {
        $number = '(?:[0-9]+|0x[0-9a-f]*)';

        if (preg_match('/^\.*'.$number.'(?:\.+'.$number.')*\.*$/i', $authority) === 1) {
            $labels = explode('.', $authority);
            $address = self::hostOf($authority);
        } else {
            // Written with characters IDNA folds to ASCII ones: fullwidth forms ("１", "ｘ", "．"),
            // mathematical digits and letters, circled and parenthesised ones, superscripts and
            // subscripts, and the ideographic full stop. Other scripts' digits stay as written, so
            // "€19.99/month" and "価格1.5/kg" are text
            $folded = '\x{00B2}\x{00B3}\x{00B9}\x{2070}-\x{209F}\x{2460}-\x{24FF}\x{3002}\x{FF00}-\x{FFEF}\x{1D400}-\x{1D7FF}\x{1F100}-\x{1F10A}';
            $labels = preg_split('/[.\x{3002}\x{FF0E}\x{FF61}]/u', rtrim($authority, '.'));
            $last = is_array($labels) ? (string) end($labels) : '';

            if (preg_match('/[^\x00-\x7F]/', $authority) !== 1 || preg_match('/^[0-9a-fx.'.$folded.']+$/iu', $authority) !== 1
                || preg_match('/\p{N}/u', $last) !== 1) {
                return null;
            }

            $address = '';
        }

        return [
            'address' => $address,
            'parts' => count(array_filter((array) $labels, fn (string $label) => $label !== '')),
            'hex' => preg_match('/x|\x{FF38}|\x{FF58}/iu', $authority) === 1,
        ];
    }

    /**
     * canonical(), with a host that ends in a number read as the IPv4 address it is: curl, PHP's curl
     * extension and Guzzle (and browsers, by the WHATWG URL standard) read "2130706433", "0x7f.1",
     * "0177.0.0.1" and "127.1" as 127.0.0.1, so an allow-list is applied to that address, never to
     * the text. '' when the host
     * ends in a number but is no address every client reads the same way: a part out of range
     * ("256.0.0.1", "4294967296"), a digit its base lacks ("08", "0x"), more than four parts, an
     * empty part, or a dot before or after it ("127.0.0.1.": curl 8 reads 127.0.0.1, curl 7 and the
     * Windows resolver look the name up in DNS, Guzzle refuses it). So is a host whose last label
     * holds a digit written outside ASCII ("127.0.0.１"), which some clients map to an ASCII digit.
     */
    private static function hostOf(string $raw): string
    {
        $host = self::canonical($raw);
        $last = substr((string) strrchr('.'.$host, '.'), 1);

        if (preg_match('/^(?:[0-9]+|0x[0-9a-f]*)$/', $last) === 1) {
            // Read only as written: canonical() drops a trailing dot and punctuation after a host
            $written = (string) preg_replace(['/^[^@]*@/', '/:\d*$/'], '', strtolower(trim($raw)));

            return $written === $host ? (self::ipv4($host) ?? '') : '';
        }

        return preg_match('/[^\x00-\x7F]/', $last) === 1 && preg_match('/\p{N}/u', $last) === 1 ? '' : $host;
    }

    /**
     * The dotted address one to four numbers read as, the way inet_aton(), curl, the Windows resolver
     * and the WHATWG URL standard read them: each part decimal, octal after a leading 0, or hex after
     * 0x, and the last part filling the bytes the others leave ("127.1" is 127.0.0.1).
     * null when the host is not such an address.
     */
    private static function ipv4(string $host): ?string
    {
        $parts = explode('.', $host);

        if (count($parts) > 4) {
            return null;
        }

        $values = [];
        foreach ($parts as $part) {
            if (preg_match('/^0x([0-9a-f]+)$/', $part, $match) === 1) {
                [$digits, $base, $longest] = [ltrim($match[1], '0'), 16, 8];
            } elseif (preg_match('/^0([0-7]*)$/', $part, $match) === 1) {
                [$digits, $base, $longest] = [ltrim($match[1], '0'), 8, 11];
            } elseif (preg_match('/^[1-9][0-9]*$/', $part) === 1) {
                [$digits, $base, $longest] = [$part, 10, 10];
            } else {
                return null;
            }

            if (strlen($digits) > $longest) {
                return null;
            }

            $values[] = $digits === '' ? 0 : intval($digits, $base);
        }

        $last = (int) array_pop($values);
        if ($last >= 256 ** (4 - count($values)) || max([0, ...$values]) > 255) {
            return null;
        }

        foreach ($values as $i => $value) {
            $last += $value << (8 * (3 - $i));
        }

        return long2ip($last);
    }

    /**
     * The host a bare value holding a backslash reaches through the system resolver, which splits a
     * name at each unescaped "." and reads "\DDD" as the byte DDD and any other "\X" as X. A name
     * the resolver cannot parse (an empty label, as in ".\notes.org", a trailing backslash, a byte
     * over 255) reaches no host. An escaped dot stays inside its label, and an "@" means userinfo
     * whose end clients disagree on: neither can be read with confidence.
     *
     * @param  array<int, string>  $tlds
     * @return array<int, string>
     */
    private static function resolverHost(string $token, string $next, array $tlds): array
    {
        if (str_contains($token, '@')) {
            return [''];
        }

        // Read with "http://" in front, what follows the first ":" is a port, and anything but
        // digits there is no port ("https:\\example.com" has the host "https" and no valid port)
        $port = '';
        if (($colon = strpos($token, ':')) !== false) {
            $port = substr($token, $colon);
            $token = substr($token, 0, $colon);

            if (preg_match('/^:\d*$/', $port) !== 1) {
                return [];
            }
        }

        // Read left to right into the name the resolver looks up, a run of plain characters, a
        // label-ending "." or one escape at a time, so a long value is never held in pieces
        $name = '';
        $label = 0;
        $emptyLabel = false;
        $escapedDot = false;
        $length = strlen($token);

        for ($i = 0; $i < $length;) {
            $run = strcspn($token, '\\.', $i);

            if ($run > 0) {
                $name .= substr($token, $i, $run);
                $label += $run;
                $i += $run;
            } elseif ($token[$i] === '.') {
                $emptyLabel = $emptyLabel || $label === 0;
                $name .= '.';
                $label = 0;
                $i++;
            } elseif ($i + 1 === $length) {
                // A backslash with nothing after it
                return [];
            } else {
                $digits = strspn($token, '0123456789', $i + 1, 3) === 3;

                if ($digits && (int) substr($token, $i + 1, 3) > 255) {
                    return [];
                }

                $char = $digits ? chr((int) substr($token, $i + 1, 3)) : $token[$i + 1];
                $escapedDot = $escapedDot || $char === '.';
                $name .= $char;
                $label++;
                $i += $digits ? 4 : 2;
            }
        }

        // A trailing dot ends the name; an empty label anywhere else is refused
        if ($name === '' || $emptyLabel) {
            return [];
        }

        if ($escapedDot) {
            return [''];
        }

        $name = $label === 0 ? substr($name, 0, -1) : $name;

        // A number spelled with escapes ("\049\050\055.1") is a name to the resolver, which looks
        // it up in DNS, while other readings of the value see an address: not read with confidence
        if (str_contains($token, '\\') && self::numericForm($name) !== null) {
            return [''];
        }

        return self::bareHost($name.$port, $next, $tlds);
    }

    /**
     * Two labels or more, the last a known top-level domain. Labels are split where a browser or
     * HTTP client splits them: at ".", at "%2E", and at the full stops IDNA maps to ".".
     *
     * @param  array<int, string>  $extra
     */
    private static function endsInKnownTld(string $authority, array $extra): bool
    {
        $authority = (string) preg_replace('/\.$/', '', $authority);
        $labels = preg_split('/\.|%2e|\x{3002}|\x{FF0E}|\x{FF61}/iu', $authority);

        // Not valid UTF-8: split at the plain dot alone rather than read no labels at all
        if (! is_array($labels)) {
            $labels = explode('.', $authority);
        }

        $tld = mb_strtolower((string) array_pop($labels));

        // ".com" or "com" alone names no host
        if (implode('', $labels) === '') {
            return false;
        }

        $known = self::TLDS;
        foreach ($extra as $entry) {
            $known[] = mb_strtolower(ltrim(trim((string) $entry), '.'));
        }

        return $tld !== '' && in_array($tld, $known, true);
    }

    /**
     * Whether an "@" past the end of a URL found in text is still inside its authority for an HTTP
     * client. A URL in prose ends at a space or a quote, but a client given the whole value reads on
     * to the next "/": Guzzle, and so Laravel's Http client, encodes the space and sends
     * "http://example.com @evil.com/x" to evil.com, and curl sends 'http://example.com"@evil.com/x'
     * there too. Only a URL whose authority runs to the end of the match ($end in $text) can run on.
     *
     * @param  array<string, int|false>  $next  the next "@", "/" and "\" found so far (see nextPosition())
     */
    private static function authorityRunsOn(string $url, string $text, int $end, array &$next): bool
    {
        if ($end >= strlen($text) || preg_match('#^(?:'.self::SCHEME.':)?([/\\\\]*)(.*)$#is', $url, $match) !== 1) {
            return false;
        }

        // After a backslash among the slashes the value is read as a browser reads it, so a
        // backslash ends the authority as well
        $backslash = str_contains($match[1], '\\');

        if (strpbrk($match[2], $backslash ? '/\\' : '/') !== false) {
            return false;
        }

        $at = self::nextPosition($text, '@', $end, $next);
        $stop = self::nextPosition($text, '/', $end, $next);

        if ($backslash) {
            $escape = self::nextPosition($text, '\\', $end, $next);
            $stop = $stop === false || ($escape !== false && $escape < $stop) ? $escape : $stop;
        }

        return $at !== false && ($stop === false || $at < $stop);
    }

    /**
     * Where the next $char is at or after $from. The matches in a text are read left to right, so
     * $from never goes back, and a search is only repeated once the last one found is behind it:
     * each part of the text is searched once for each character, however many URLs it holds.
     *
     * @param  array<string, int|false>  $next
     */
    private static function nextPosition(string $text, string $char, int $from, array &$next): int|false
    {
        if (! array_key_exists($char, $next) || ($next[$char] !== false && $next[$char] < $from)) {
            $next[$char] = strpos($text, $char, $from);
        }

        return $next[$char];
    }

    /**
     * Whether an email address in the text has a backslash in its domain: an "@" after a character
     * an address can hold, with a "\" after it before anything that ends an address. Every "@"
     * before that "\" (or that end) shares it, so it is looked for once for all of them.
     */
    private static function addressHoldsBackslash(string $text): bool
    {
        $length = strlen($text);
        $end = -1;

        for ($at = strpos($text, '@'); $at !== false; $at = strpos($text, '@', $at + 1)) {
            if ($at > $end) {
                $end = $at + 1 + strcspn($text, " \t\n\x0B\f\r\"'<>,;()[]/:?#\\", $at + 1);
            }

            if ($end < $length && $text[$end] === '\\' && $at > 0
                && strspn($text, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-', $at - 1, 1) === 1) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a Windows drive (DRIVE, after DRIVE_AFTER) starts at this offset
     */
    private static function isDrivePath(string $text, int $offset): bool
    {
        if ($offset > 0 && preg_match('/['.self::DRIVE_AFTER.']/', $text[$offset - 1]) !== 1) {
            return false;
        }

        return preg_match('#\G'.self::DRIVE.'#i', $text, $match, 0, $offset) === 1;
    }

    /**
     * The copy the URL scan reads, the same length as the text. Backslashes are read as slashes
     * where a run of slashes can open a URL: straight after a colon ("https:\\evil.com", the
     * JSON-escaped "https:\/\/evil.com"), and where a word starts ("\\evil.com\share",
     * "\/\/evil.com"). Inside a word a backslash is left as written: there it separates folders or
     * escapes a character ("a\/b" and "a\\b" in JSON text), and read as a slash it would open a URL
     * to whatever follows. A drive ("C:\", "C:/") is blanked, so no URL starts at it, and a URL
     * later in the same word is still found ("C:\a.txt,https://evil.com/x").
     */
    private static function scanCopy(string $text): string
    {
        $wordStart = '(?<![^\s'.self::DRIVE_AFTER.'])';

        return (string) preg_replace_callback(
            '#'.$wordStart.self::DRIVE.'|(?:'.$wordStart.'|(?<=:))[/\\\\]++#i',
            fn (array $run) => ctype_alpha($run[0][0])
                ? str_repeat(' ', strlen($run[0]))
                : strtr($run[0], '\\', '/'),
            $text
        );
    }

    private static function emailHost(string $address): string
    {
        $address = self::clean(explode('?', $address, 2)[0]);
        $at = strrpos($address, '@');

        return $at === false ? '' : self::hostOf(substr($address, $at + 1));
    }
}
