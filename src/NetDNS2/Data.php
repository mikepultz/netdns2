<?php declare(strict_types=1);

/**
 * This file is part of the NetDNS2 package.
 *
 * (c) Mike Pultz <mike@mikepultz.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 *
 */

namespace NetDNS2;

abstract class Data implements \Stringable
{
    /**
     * internal encoding types
     */
    public const DATA_TYPE_NONE     = 0;
    public const DATA_TYPE_CANON    = 1;
    public const DATA_TYPE_RFC1035  = 2;
    public const DATA_TYPE_RFC2535  = 3;
    public const DATA_TYPE_IPV4     = 10;
    public const DATA_TYPE_IPV6     = 11;

    /**
     * the encoding type used by this object
     */
    protected int $m_type;

    /**
     * the value stored in this object
     */
    protected string $m_value = '';

    /**
     * an internal hash used for tracking compressed values
     *
     * @var array<string,int>
     */
    public static array $compressed = [];

    /**
     * when true, encode_rfc1035() skips both reading from and writing to the
     * compression table, producing fully-expanded (uncompressed) wire names.
     *
     * RFC 2136 §1.2 forbids compression pointers in UPDATE message RDATA, so
     * \NetDNS2\Packet::get() sets this flag after the question section when
     * encoding an UPDATE packet.
     */
    public static bool $no_compress = false;

    /**
     * when true, encode_rfc1035() lower-cases each label before emitting it. used by
     * \NetDNS2\RR::canonicalRdata() to produce the RFC 4034 §6.2 canonical form, in which
     * domain names embedded in the RDATA of a specific set of RR types are down-cased for
     * the DNSSEC signed-data computation. defaults to off so normal wire output is unchanged.
     */
    public static bool $canonicalize = false;

    /**
     * create an new intance of the object; this needs
     *
     * @param int   $_type   encoding type
     * @param mixed $_data   a string or \NetDNS2\Packet object to extract a value from
     * @param int   $_offset an offset value used to seek inside the data provided.
     *
     * @throws \NetDNS2\Exception
     */
    public function __construct(int $_type, mixed $_data = null, int &$_offset = -1)
    {
        //
        // store the encoding type
        //
        $this->m_type = $_type;

        //
        // parse as a rdata
        //
        if ( (is_null($_data) == false) && (is_string($_data) == true) && ($_offset != -1) )
        {
            $this->decode($_data, $_offset);

        //
        // store from a \NetDNS2\Packet object
        //
        } elseif ( (is_null($_data) == false) && (($_data instanceof \NetDNS2\Packet) == true) )
        {
            $this->decode($_data->rdata, $_offset);

        //
        // assign as a string
        //
        } elseif ( (is_null($_data) == false) && (gettype($_data) == 'string') )
        {
            $value = $_data;

            //
            // it's important that we trim off the trailing periods for domains and mailboxes, but we shouldn't
            // do this for text strings. a text value is taken as given: the parsers remove the quotes of the text form
            // before they get here, and a quote at either end of the octets is part of the value.
            //
            if ( (($this instanceof \NetDNS2\Data\Domain) == true) || (($this instanceof \NetDNS2\Data\Mailbox) == true) )
            {
                $value = rtrim($value, '.');
            }

            if (strlen($value) > 0)
            {
                //
                // if the Intl extension is loaded, then automatically convert the domain if it contains unicode characters; we
                // only use it for the Domain type, and not Text or IPv4/6.
                //
                //
                // a domain given as text has to be valid UTF-8: bytes that aren't would otherwise go out on the wire as
                // they are. (a name read from the wire never comes through here; any octet in its labels is kept in the
                // escaped \DDD form.)
                //
                if ( (($this instanceof \NetDNS2\Data\Domain) == true) && (preg_match('//u', $value) !== 1) )
                {
                    throw new \NetDNS2\Exception(sprintf('invalid domain name; it is not valid UTF-8: %s', bin2hex($value)), \NetDNS2\ENUM\Error::INT_PARSE_ERROR);
                }

                if ( (extension_loaded('intl') == true) && (($this instanceof \NetDNS2\Data\Domain) == true) )
                {
                    $res = idn_to_ascii($value, IDNA_NONTRANSITIONAL_TO_ASCII, INTL_IDNA_VARIANT_UTS46);
                    if ($res !== false)
                    {
                        $this->m_value = $res;
                    } else
                    {
                        $this->m_value = $value;
                    }

                } else
                {
                    $this->m_value = $value;
                }

                //
                // store a domain in the escaped text form (RFC 1035 section 5.1) that a name decoded from the wire has, so
                // the same name compares equal whether it was given as text or read from a response
                //
                if (($this instanceof \NetDNS2\Data\Domain) == true)
                {
                    $this->m_value = implode('.', array_map([ self::class, 'escapeLabel' ], self::splitName($this->m_value)));
                }
            }

        //
        // copy constructor
        //
        } elseif ( (is_null($_data) == false) && ($_data instanceof \NetDNS2\Data) )
        {
            $this->m_type  = $_data->type();
            $this->m_value = $_data->value();

            //
            // keep the labels of the source name, so the copy is verified exactly as received; value() returns
            // the IDNA-decoded form of an xn-- name, which would not split back into the source labels
            //
            if ( ($this instanceof \NetDNS2\Data\Domain) && ($_data instanceof \NetDNS2\Data\Domain) )
            {
                $this->m_labels = $_data->m_labels;

                if ( (is_null($this->m_labels) == true) && ($_data->m_value !== $this->m_value) )
                {
                    $this->m_labels = self::splitName($_data->m_value);
                }
            }
        }
    }

    /**
     * return the internal value in the magic method
     */
    public function __toString(): string
    {
        return $this->value();
    }

    /**
     * the encoding type
     */
    public function type(): int
    {
        return $this->m_type;
    }

    /**
     * return the internal value
     */
    public function value(): string
    {
        //
        // only convert it if we have the Intl extension installed, and it looks like a Punycode string
        //
        if ( (extension_loaded('intl') == true) && (strpos($this->m_value, 'xn--') !== false) )
        {
            $res = idn_to_utf8($this->m_value);

            return ($res === false) ? $this->m_value : $res;

        } else
        {
            return $this->m_value;
        }
    }

    /**
     * return the internal value length
     */
    public function length(): int
    {
        return strlen($this->value());
    }

    /**
     * underlying derived classes need to implement an encode & decode function
     */
    abstract public function encode(int &$_offset = -1): string;
    abstract protected function decode(string $_rdata, int &$_offset): void;

    /**
     * domain expansion function
     *
     * @param string         $_rdata  the text to extract the values from.
     * @param int            $_offset the offset in the text.
     * @param array<int,bool> $_seen  pointer offsets already visited, used for cycle detection
     *
     * @return array<int,string>
     */
    protected function _decode(string $_rdata, int &$_offset, array $_seen = []): array
    {
        /**
         * @var array<int,string> $labels
         */
        $labels = [];

        $size = strlen($_rdata);

        //
        // walk the name with a local cursor rather than recursing on each compression
        // pointer. a recursive follow adds one PHP stack frame per pointer, so a packet
        // built as a long chain of distinct forward-pointing pointers could exhaust the
        // stack and segfault the process (an uncatchable remote DoS). iterating keeps the
        // stack flat regardless of how the attacker chains the pointers.
        //
        $cursor   = $_offset;
        $followed = false;

        //
        // the name's own start counts as visited, so a pointer back to it is a cycle too
        //
        $_seen[$_offset] = true;

        //
        // running total of the assembled name length and the number of compression
        // pointers followed, used to enforce the RFC 1035 §2.3.4 255-octet name limit and
        // to bound per-name work (a legitimate name has at most a couple of pointers).
        //
        // the 255 octets cover the whole wire name, including the terminating root label,
        // so the running total starts at the one octet that root label always costs.
        //
        $name_length     = 1;
        $pointer_follows = 0;

        while($cursor < $size)
        {
            $length = ord($_rdata[$cursor++]);

            if ($length <= 0)
            {
                break;

            } elseif ($length < 0x40)
            {
                //
                // enforce the 255-octet total-name limit (each label costs its length
                // plus the one length octet) before accumulating
                //
                $name_length += $length + 1;
                if ($name_length > 255)
                {
                    throw new \NetDNS2\Exception('domain name exceeds the 255-octet limit (RFC 1035 §2.3.4).',
                        \NetDNS2\ENUM\Error::INT_PARSE_ERROR);
                }

                $labels[] = substr($_rdata, $cursor, $length);
                $cursor  += $length;

            } else
            {
                //
                // bounds check the second byte of the pointer before reading it
                //
                if ($cursor >= $size)
                {
                    break;
                }

                $pointer = (($length & 0x3f) << 8) + ord($_rdata[$cursor++]);

                //
                // the name in the packet ends after the first compression pointer; freeze
                // the caller's offset there so the rest of the record parses correctly
                //
                if ($followed == false)
                {
                    $_offset  = $cursor;
                    $followed = true;
                }

                //
                // termination guards: a pointer we've already followed (a cycle), or more pointers
                // than any real name could contain, makes the name malformed. both bound the total
                // work to O(packet size) per name; the name is refused rather than returned cut short.
                //
                if ( (isset($_seen[$pointer]) == true) || (++$pointer_follows > 128) )
                {
                    throw new \NetDNS2\Exception('invalid domain name: its compression pointers form a loop.', \NetDNS2\ENUM\Error::INT_PARSE_ERROR);
                }

                $_seen[$pointer] = true;
                $cursor          = $pointer;
            }
        }

        //
        // if we never followed a pointer, the name ended in-line; report the offset just
        // past the terminating zero (or end of buffer)
        //
        if ($followed == false)
        {
            $_offset = $cursor;
        }

        return $labels;
    }

    /**
     * escape one wire label for the text form of a name (RFC 1035 section 5.1): a period, backslash, quote, semicolon or
     * parenthesis gets a backslash, and a space or a control character (below 0x20, or 0x7f) is written as \DDD.
     * octets of 0x80 and above are left as they are.
     *
     */
    public static function escapeLabel(string $_label): string
    {
        $out = '';
        $len = strlen($_label);

        for($i=0; $i<$len; $i++)
        {
            $c = ord($_label[$i]);

            if ( ($c <= 0x20) || ($c == 0x7f) )
            {
                $out .= sprintf('\\%03d', $c);

            } elseif (strpos('.\\";()', $_label[$i]) !== false)
            {
                $out .= '\\' . $_label[$i];

            } else
            {
                $out .= $_label[$i];
            }
        }

        return $out;
    }

    /**
     * undo the text escapes of one label: \DDD is the octet DDD, and a backslash before any other character is that
     * character
     *
     * @throws \NetDNS2\Exception
     */
    public static function unescapeLabel(string $_label): string
    {
        if (strpos($_label, '\\') === false)
        {
            return $_label;
        }

        $out = '';
        $len = strlen($_label);

        for($i=0; $i<$len; $i++)
        {
            if ( ($_label[$i] == '\\') && (($i + 1) < $len) )
            {
                if ( (($i + 3) < $len) && (ctype_digit(substr($_label, $i + 1, 3)) == true) )
                {
                    $value = intval(substr($_label, $i + 1, 3));
                    if ($value > 255)
                    {
                        throw new \NetDNS2\Exception(sprintf('invalid escape \\%03d in domain name.', $value), \NetDNS2\ENUM\Error::INT_PARSE_ERROR);
                    }

                    $out .= chr($value & 0xff);
                    $i   += 3;

                } else
                {
                    $out .= $_label[++$i];
                }

            } else
            {
                $out .= $_label[$i];
            }
        }

        return $out;
    }

    /**
     * split the text form of a name on its unescaped periods; the labels keep their escapes
     *
     * @return non-empty-list<string>
     */
    public static function splitText(string $_name): array
    {
        $labels = [];
        $label  = '';
        $len    = strlen($_name);

        for($i=0; $i<$len; $i++)
        {
            if ($_name[$i] == '\\')
            {
                $label .= substr($_name, $i, 2);
                $i++;

            } elseif ($_name[$i] == '.')
            {
                $labels[] = $label;
                $label    = '';

            } else
            {
                $label .= $_name[$i];
            }
        }

        $labels[] = $label;

        return $labels;
    }

    /**
     * split the text form of a name into its wire labels: on the unescaped periods, with the escapes undone
     *
     * @return list<string>
     *
     * @throws \NetDNS2\Exception
     */
    public static function splitName(string $_name): array
    {
        return array_map([ self::class, 'unescapeLabel' ], self::splitText($_name));
    }

    /**
     * RFC 1035 section 2.3.4: only the root label may be empty, and a name is at most 255 octets on the wire (one
     * length octet per label, plus the root label). runs on the labels after they are split, so an escaped period
     * inside a label is not taken for an empty label.
     *
     * @param array<int,string> $_labels
     *
     * @throws \NetDNS2\Exception
     */
    protected function checkLabels(array $_labels): void
    {
        $wire_length = 1;

        foreach($_labels as $label)
        {
            if (strlen($label) == 0)
            {
                throw new \NetDNS2\Exception('invalid domain name: empty label.', \NetDNS2\ENUM\Error::INT_PARSE_ERROR);
            }

            $wire_length += strlen($label) + 1;
        }

        if ($wire_length > 255)
        {
            throw new \NetDNS2\Exception('domain name exceeds the 255-octet limit defined in RFC 1035.', \NetDNS2\ENUM\Error::INT_PARSE_ERROR);
        }
    }

    /**
     * canonical encoding
     *
     * @param string $_value the value to encode
     */
    public function encode_canonical(string $_value): string
    {
        if (strlen($_value) == 0)
        {
            return pack('C', 0);
        }

        $labels = array_map('strtolower', self::splitName($_value));
        $data = '';

        $this->checkLabels($labels);

        foreach($labels as $label)
        {
            if (strlen($label) > 63)
            {
                throw new \NetDNS2\Exception(
                    sprintf('label "%s" exceeds the 63-octet limit defined in RFC 1035.', $label),
                    \NetDNS2\ENUM\Error::INT_PARSE_ERROR
                );
            }

            $data .= pack('Ca*', strlen($label), $label);
        }

        return $data . pack('x');
    }

    /**
     * compressed names defined in RFC 1035
     *
     * @param string $_value  the value to encode
     * @param int    $_offset used to increment the position in the wire output
     *
     * @throws \NetDNS2\Exception
     */
    protected function encode_rfc1035(string $_value, int &$_offset): string
    {
        if (strlen($_value) == 0)
        {
            $_offset++;
            return pack('C', 0);
        }

        $data = '';

        //
        // split on the unescaped periods and undo the text escapes, so each label is packed as its wire octets
        //
        $labels = self::splitName($_value);

        //
        // RFC 4034 §6.2 canonical form: down-case embedded RDATA names when requested
        //
        if (self::$canonicalize == true)
        {
            $labels = array_map('strtolower', $labels);
        }

        $this->checkLabels($labels);

        while(count($labels) > 0)
        {
            //
            // key the compression table on the escaped text of the rest of the name, which is unambiguous
            //
            $name = implode('.', array_map([ self::class, 'escapeLabel' ], $labels));

            if ( (isset(self::$compressed[$name]) === true) && (self::$no_compress == false) )
            {
                $_offset += 2;
                return $data . pack('n', 0xC000 | self::$compressed[$name]);    // 0xC000 first two bits as 1

            } else
            {
                $label = array_shift($labels);

                //
                // RFC 1035 §2.3.4: each label must be 63 octets or fewer
                //
                if (strlen($label) > 63)
                {
                    throw new \NetDNS2\Exception(
                        sprintf('label "%s" exceeds the 63-octet limit defined in RFC 1035.', $label),
                        \NetDNS2\ENUM\Error::INT_PARSE_ERROR
                    );
                }

                $data .= pack('Ca*', strlen($label), $label);
                if ( ($_offset < 0x4000) && (self::$no_compress == false) )
                {
                    self::$compressed[$name] = $_offset;
                }

                //
                // the offset follows every octet written, whether or not the name was stored for compression
                //
                $_offset += strlen($label) + 1;
            }
        }

        $_offset++;

        return $data . pack('x');
    }

    /**
     * uncompressed names defined in RFC 2335
     *
     * @param string $_value  the value to encode
     * @param int    $_offset used to increment the position in the wire output
     *
     * @throws \NetDNS2\Exception
     *
     */
    protected function encode_rfc2535(string $_value, int &$_offset): string
    {
        if (strlen($_value) == 0)
        {
            $_offset++;
            return pack('C', 0);
        }

        $data = '';

        //
        // split on the unescaped periods and undo the text escapes, so each label is packed as its wire octets
        //
        $labels = array_map('strtolower', self::splitName($_value));

        $this->checkLabels($labels);

        foreach($labels as $label)
        {
            if (strlen($label) > 63)
            {
                throw new \NetDNS2\Exception(
                    sprintf('label "%s" exceeds the 63-octet limit defined in RFC 1035.', $label),
                    \NetDNS2\ENUM\Error::INT_PARSE_ERROR
                );
            }

            $data .= pack('Ca*', strlen($label), $label);
        }

        $_offset += strlen($data) + 1;

        return $data . pack('x');
    }
}
