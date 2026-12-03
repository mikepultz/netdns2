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

namespace NetDNS2\RR;

/**
 * SVCB Resource Record - RFC 9460 section 2.2
 *
 * @property int $svc_priority
 * @property \NetDNS2\Data\Domain $target_name
 * @property array<string,mixed> $svc_params
 */
class SVCB extends \NetDNS2\RR
{
    /**
     * service binding parameter keys
     */
    public const SVCB_PARAM_MANDATORY           = 0;        // RFC9460
    public const SVCB_PARAM_ALPN                = 1;        // RFC9460
    public const SVCB_PARAM_NO_DEFAULT_ALPN     = 2;        // RFC9460
    public const SVCB_PARAM_PORT                = 3;        // RFC9460
    public const SVCB_PARAM_IPV4HINT            = 4;        // RFC9460
    public const SVCB_PARAM_ECH                 = 5;        // RFC9460
    public const SVCB_PARAM_IPV6HINT            = 6;        // RFC9460
    public const SVCB_PARAM_DOHPATH             = 7;        // RFC9461
    public const SVCB_PARAM_OHTTP               = 8;        // RFC9540
    public const SVCB_PARAM_TLS_SUPP_GROUPS     = 9;        // https://www.ietf.org/archive/id/draft-ietf-tls-key-share-prediction-01.html
    public const SVCB_PARAM_DOCPATH             = 10;       // RFC9953
    public const SVCB_PARAM_PVD                 = 11;       // draft-ietf-intarea-proxy-config-13
                                                            // 65280-65534 private use
    public const SVCB_PARAM_RESERVED            = 65535;

    /**
     * @var array<int,string>
     */
    public static array $param_id_to_name = [

        self::SVCB_PARAM_MANDATORY          => 'mandatory',
        self::SVCB_PARAM_ALPN               => 'alpn',
        self::SVCB_PARAM_NO_DEFAULT_ALPN    => 'no-default-alpn',
        self::SVCB_PARAM_PORT               => 'port',
        self::SVCB_PARAM_IPV4HINT           => 'ipv4hint',
        self::SVCB_PARAM_ECH                => 'ech',
        self::SVCB_PARAM_IPV6HINT           => 'ipv6hint',
        self::SVCB_PARAM_DOHPATH            => 'dohpath',
        self::SVCB_PARAM_OHTTP              => 'ohttp',
        self::SVCB_PARAM_TLS_SUPP_GROUPS    => 'tls-supported-groups',
        self::SVCB_PARAM_DOCPATH            => 'docpath',
        self::SVCB_PARAM_PVD                => 'pvd'
    ];

    /**
     * @var array<string,int>
     */
    public static array $param_name_to_id = [

        'mandatory'             => self::SVCB_PARAM_MANDATORY,
        'alpn'                  => self::SVCB_PARAM_ALPN,
        'no-default-alpn'       => self::SVCB_PARAM_NO_DEFAULT_ALPN,
        'port'                  => self::SVCB_PARAM_PORT,
        'ipv4hint'              => self::SVCB_PARAM_IPV4HINT,
        'ech'                   => self::SVCB_PARAM_ECH,
        'ipv6hint'              => self::SVCB_PARAM_IPV6HINT,
        'dohpath'               => self::SVCB_PARAM_DOHPATH,
        'ohttp'                 => self::SVCB_PARAM_OHTTP,
        'tls-supported-groups'  => self::SVCB_PARAM_TLS_SUPP_GROUPS,
        'docpath'               => self::SVCB_PARAM_DOCPATH,
        'pvd'                   => self::SVCB_PARAM_PVD
    ];

    /**
     * service priority
     */
    protected int $svc_priority;

    /**
     * target name - can be empty
     */
    protected \NetDNS2\Data\Domain $target_name;

    /**
     * list of service parameters
     *
     * @var array<string,mixed>
     */
    protected array $svc_params = [];

    /**
     * service binding parameter keys
     */
    private static function service_id_to_name(int $_service): string
    {
        //
        // one of the defined values; any other key is written in the generic keyNNNNN form (RFC 9460 section 2.1)
        //
        return self::$param_id_to_name[$_service] ?? 'key' . $_service;
    }
    /**
     * the key to dispatch a parameter on: its number, or -1 for a parameter in the generic keyNNNNN form, whose value is
     * kept as raw octets whatever the key
     *
     * @throws \NetDNS2\Exception
     */
    private static function service_case(string $_service): int
    {
        return (strncasecmp($_service, 'key', 3) == 0) ? -1 : self::service_name_to_id($_service);
    }

    private static function service_name_to_id(string $_service): int
    {
        //
        // the generic keyNNNNN form, for any key (RFC 9460 section 2.1)
        //
        if ( (preg_match('/^key(\d{1,5})$/i', $_service, $matches) === 1) && (intval($matches[1]) <= 65535) )
        {
            return intval($matches[1]);

        //
        // one of the defined values
        //
        } elseif (isset(self::$param_name_to_id[strtolower($_service)]) === true)
        {
            return self::$param_name_to_id[strtolower($_service)];
        }

        throw new \NetDNS2\Exception(sprintf('unsupported sevice name value provided: %s', $_service), \NetDNS2\ENUM\Error::INT_PARSE_ERROR);
    }

    /**
     * @see \NetDNS2\RR::rrToString()
     */
    protected function rrToString(): string
    {
        $out = $this->svc_priority . ' ' . $this->target_name . '.';

        foreach($this->svc_params as $service => $values)
        {
            switch(self::service_case($service))
            {
                case self::SVCB_PARAM_MANDATORY:
                case self::SVCB_PARAM_IPV4HINT:
                case self::SVCB_PARAM_IPV6HINT:
                case self::SVCB_PARAM_TLS_SUPP_GROUPS:
                {
                    $out .= ' ' . $service . '=' . implode(',', $values);
                }
                break;
                case self::SVCB_PARAM_ALPN:
                {
                    //
                    // escape each id, and the commas inside it, so the list splits back into the same ids
                    //
                    $out .= ' ' . $service . '="' . implode(',', array_map(function(string $_id): string
                    {
                        return \NetDNS2\RR::escapeString($_id, ',');

                    }, $values)) . '"';
                }
                break;
                case self::SVCB_PARAM_PORT:
                case self::SVCB_PARAM_ECH:
                {
                    $out .= ' ' . $service . '=' . $values;
                }
                break;
                case self::SVCB_PARAM_DOHPATH:
                {
                    //
                    // written as it is when it needs no escapes and has no spaces; otherwise quoted and escaped
                    //
                    $escaped = \NetDNS2\RR::escapeString($values);

                    $out .= ' ' . $service . '=' . ( (($escaped === $values) && (strpos($values, ' ') === false)) ? $values : '"' . $escaped . '"' );
                }
                break;
                case self::SVCB_PARAM_DOCPATH:
                {
                    //
                    // a comma list of path segments, escaped like the alpn ids; the root path is an empty list
                    //
                    $out .= ' ' . $service . '="' . implode(',', array_map(function(string $_segment): string
                    {
                        return \NetDNS2\RR::escapeString($_segment, ',');

                    }, $values)) . '"';
                }
                break;
                case self::SVCB_PARAM_NO_DEFAULT_ALPN:
                case self::SVCB_PARAM_OHTTP:
                case self::SVCB_PARAM_PVD:
                {
                    $out .= ' ' . $service;
                }
                break;
                default:
                {
                    if (strncmp($service, 'key', 3) == 0)
                    {
                        $out .= ' ' . $service . '="' . \NetDNS2\RR::escapeString($values) . '"';
                    }
                }
                break;
            }
        }

        return $out;
    }

    /**
     * remove one pair of surrounding quotes from a parameter value
     *
     */
    private function unquote(string $_value): string
    {
        if ( (strlen($_value) >= 2) && ($_value[0] == '"') && ($_value[strlen($_value) - 1] == '"') )
        {
            return substr($_value, 1, -1);
        }

        return $_value;
    }

    /**
     * split a value list on its unescaped commas, and undo the escapes of each item
     *
     * @return list<string>
     *
     * @throws \NetDNS2\Exception
     */
    private function splitList(string $_value): array
    {
        $items = [];
        $item  = '';
        $len   = strlen($_value);

        for($i=0; $i<$len; $i++)
        {
            if ($_value[$i] == '\\')
            {
                $item .= substr($_value, $i, 2);
                $i++;

            } elseif ($_value[$i] == ',')
            {
                $items[] = \NetDNS2\Data::unescapeLabel($item);
                $item    = '';

            } else
            {
                $item .= $_value[$i];
            }
        }

        $items[] = \NetDNS2\Data::unescapeLabel($item);

        return $items;
    }

    /**
     * @see \NetDNS2\RR::rrFromString()
     */
    protected function rrFromString(array $_rdata): bool
    {
        $this->svc_priority = intval($this->sanitize(array_shift($_rdata)));
        $this->target_name  = new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, array_shift($_rdata));

        foreach($_rdata as $data)
        {
            $service = '';
            $values = '';

            if (strpos($data, '=') !== false)
            {
                //
                // limit to 2 parts so that base64 padding '=' in values (e.g. ECH) is preserved;
                // only lowercase the key name, not the value (base64 is case-sensitive)
                //
                [$service, $values] = explode('=', $data, 2);
                $service = strtolower($service);
            } else
            {
                $service = strtolower($data);
            }

            switch(self::service_case($service))
            {
                case self::SVCB_PARAM_MANDATORY:
                case self::SVCB_PARAM_ALPN:
                case self::SVCB_PARAM_TLS_SUPP_GROUPS:
                {
                    $this->svc_params[$service] = $this->splitList($this->unquote($values));
                }
                break;
                case self::SVCB_PARAM_IPV4HINT:
                {
                    $x = explode(',', trim($values, '"'));
                    foreach($x as $ip)
                    {
                        $this->svc_params[$service][] = new \NetDNS2\Data\IPv4($ip);
                    }
                }
                break;
                case self::SVCB_PARAM_IPV6HINT:
                {
                    $x = explode(',', trim($values, '"'));
                    foreach($x as $ip)
                    {
                        $this->svc_params[$service][] = new \NetDNS2\Data\IPv6($ip);
                    }
                }
                break;
                case self::SVCB_PARAM_PORT:
                {
                    $this->svc_params[$service] = intval($values);
                }
                break;
                case self::SVCB_PARAM_ECH:
                {
                    $this->svc_params[$service] = $values;
                }
                break;
                case self::SVCB_PARAM_DOHPATH:
                {
                    $this->svc_params[$service] = \NetDNS2\Data::unescapeLabel($this->unquote($values));
                }
                break;
                case self::SVCB_PARAM_DOCPATH:
                {
                    //
                    // RFC 9953: each segment is 1 to 255 octets; an empty value is the root path
                    //
                    $value    = $this->unquote($values);
                    $segments = (strlen($value) > 0) ? $this->splitList($value) : [];

                    foreach($segments as $segment)
                    {
                        if ( (strlen($segment) == 0) || (strlen($segment) > 255) )
                        {
                            return false;
                        }
                    }

                    $this->svc_params[$service] = $segments;
                }
                break;
                case self::SVCB_PARAM_NO_DEFAULT_ALPN:
                case self::SVCB_PARAM_OHTTP:
                case self::SVCB_PARAM_PVD:
                {
                    $this->svc_params[$service] = true;
                }
                break;
                default:
                {
                    if (strncmp($service, 'key', 3) == 0)
                    {
                        $this->svc_params[$service] = \NetDNS2\Data::unescapeLabel($this->unquote($values));
                    }
                }
                break;
            }
        }

        return true;
    }

    /**
     * @see \NetDNS2\RR::rrSet()
     */
    protected function rrSet(\NetDNS2\Packet &$_packet): bool
    {
        if ($this->rdlength > 0)
        {
            //
            // the record has to hold at least a 2 octet priority and the root label of the target
            //
            if ($this->rdlength < 3)
            {
                return false;
            }

            $offset = 0;

            //
            // unpack the priority and target
            //
            $val = unpack('nx', $this->rdata);
            if ($val === false)
            {
                return false;
            }

            list('x' => $this->svc_priority) = (array)$val;
            $offset += 2;

            //
            // check the target name
            //
            $this->target_name = new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_CANON, $this->rdata, $offset);

            $limit = $this->rdlength;

            while($offset < $limit)
            {
                //
                // each SvcParam starts with a 2 octet key and a 2 octet value length
                //
                if (($offset + 4) > $limit)
                {
                    return false;
                }

                $val = unpack('nx/ny', $this->rdata, intval($offset));
                if ($val === false)
                {
                    return false;
                }

                list('x' => $key, 'y' => $size) = (array)$val;
                $offset += 4;

                //
                // the value has to fit inside what is left of the rdata; a longer declared length is a malformed record
                //
                if (($offset + $size) > $limit)
                {
                    return false;
                }

                //
                // figure out the sevice param key
                //
                switch($key)
                {
                    //
                    // mandatory values are a list of 2 octect values; $size is count * 2
                    //
                    case self::SVCB_PARAM_MANDATORY:
                    {
                        $values = unpack('n*', substr($this->rdata, intval($offset), $size));
                        if ($values !== false)
                        {
                            foreach($values as $value)
                            {
                                $this->svc_params[self::service_id_to_name($key)][] = $this->service_id_to_name($value);
                            }
                        }
                    }
                    break;

                    //
                    // alpn values are lists of strings preceeded by their length
                    //
                    case self::SVCB_PARAM_ALPN:
                    {
                        $start = 1;
                        $values = substr($this->rdata, intval($offset), $size);

                        for($i=0; $i<$size; $i++)
                        {
                            $len = ord($values[$i]);
                            if ($len > 0)
                            {
                                $svc = substr($values, $start, $len);
                                if (strlen($svc) > 0)
                                {
                                    $this->svc_params[self::service_id_to_name($key)][] = $svc;
                                }

                                $start += $len + 1;
                                $i += $len;
                            }
                        }
                    }
                    break;

                    //
                    // these are just a true/false flag
                    //
                    case self::SVCB_PARAM_NO_DEFAULT_ALPN:
                    case self::SVCB_PARAM_OHTTP:
                    {
                        $this->svc_params[self::service_id_to_name($key)] = true;
                    }
                    break;

                    //
                    // a flag whose value MUST be empty
                    //
                    case self::SVCB_PARAM_PVD:
                    {
                        if ($size != 0)
                        {
                            return false;
                        }

                        $this->svc_params[self::service_id_to_name($key)] = true;
                    }
                    break;

                    //
                    // RFC 9953: path segments, each preceded by a 1 octet length, exactly filling the value; a value with an
                    // empty segment has no text form, so it is kept in the generic keyNNNNN form
                    //
                    case self::SVCB_PARAM_DOCPATH:
                    {
                        $value    = substr($this->rdata, intval($offset), $size);
                        $segments = [];
                        $generic  = false;

                        for($i=0; $i<$size; )
                        {
                            $len = ord($value[$i]);

                            if (($i + 1 + $len) > $size)
                            {
                                return false;
                            }
                            if ($len == 0)
                            {
                                $generic = true;
                            }

                            $segments[] = substr($value, $i + 1, $len);
                            $i += 1 + $len;
                        }

                        if ($generic == true)
                        {
                            $this->svc_params['key' . $key] = $value;
                        } else
                        {
                            $this->svc_params[self::service_id_to_name($key)] = $segments;
                        }
                    }
                    break;

                    //
                    // a single 2 octect decimal value between 0 and 65535
                    //
                    case self::SVCB_PARAM_PORT:
                    {
                        if ($size != 2)
                        {
                            return false;
                        }

                        $value = unpack('n', substr($this->rdata, intval($offset), $size));
                        if ($value !== false)
                        {
                            $this->svc_params[self::service_id_to_name($key)] = intval($value[1]);
                        }
                    }
                    break;

                    //
                    // list of 4 byte IPv4 IP addresses
                    //
                    case self::SVCB_PARAM_IPV4HINT:
                    {
                        //
                        // one or more whole 4 octet addresses (RFC 9460 section 7.3)
                        //
                        if ( ($size == 0) || (($size % 4) != 0) )
                        {
                            return false;
                        }

                        $this->svc_params['ipv4hint'] = [];

                        //
                        // a list of one or more ipv4 addresses
                        //
                        $values = unpack('N*', substr($this->rdata, intval($offset), $size));
                        if ($values !== false)
                        {
                            foreach((array)$values as $value)
                            {
                                $this->svc_params[self::service_id_to_name($key)][] = new \NetDNS2\Data\IPv4(long2ip($value));
                            }
                        }
                    }
                    break;

                    //
                    // ECH is a base64 encoded string
                    //
                    case self::SVCB_PARAM_ECH:
                    {
                        $val = substr($this->rdata, intval($offset), $size);
                        if (strlen($val) > 0)
                        {
                            $this->svc_params[self::service_id_to_name($key)] = base64_encode($val);
                        }
                    }
                    break;

                    //
                    // list of 16 byte IPv6 IP addresses
                    //
                    case self::SVCB_PARAM_IPV6HINT:
                    {
                        //
                        // one or more whole 16 octet addresses (RFC 9460 section 7.3)
                        //
                        if ( ($size == 0) || (($size % 16) != 0) )
                        {
                            return false;
                        }

                        $this->svc_params['ipv6hint'] = [];

                        //
                        // a list of one or more ipv6 addresses
                        //
                        for($i=0; $i<$size; $i+=16)
                        {
                            $values = unpack('n8', substr($this->rdata, intval($offset + $i), 16));
                            if ($values !== false)
                            {
                                if (count((array)$values) == 8)
                                {
                                    $this->svc_params[self::service_id_to_name($key)][] = new \NetDNS2\Data\IPv6(vsprintf('%x:%x:%x:%x:%x:%x:%x:%x', (array)$values));
                                }
                            }
                        }
                    }
                    break;

                    //
                    // DNS over HTTP path - defined as an uncompressed string
                    //
                    case self::SVCB_PARAM_DOHPATH:
                    {
                        $value = substr($this->rdata, intval($offset), $size);
                        if (strlen($value) > 0)
                        {
                            $this->svc_params[self::service_id_to_name($key)] = $value;
                        }
                    }
                    break;

                    //
                    // a list of 2-byte numeric values, describing the supported TLS groups
                    //
                    case self::SVCB_PARAM_TLS_SUPP_GROUPS:
                    {
                        $values = unpack('n*', substr($this->rdata, intval($offset), $size));
                        if ($values !== false)
                        {
                            foreach($values as $value)
                            {
                                $this->svc_params[self::service_id_to_name($key)][] = intval($value);
                            }
                        }
                    }
                    break;

                    default:
                    {
                        //
                        // any other key is kept as received, in the generic keyNNNNN form (RFC 9460 section 2.1)
                        //
                        $this->svc_params[self::service_id_to_name($key)] = substr($this->rdata, intval($offset), $size);
                    }
                }

                $offset += $size;
            }

            return true;
        }

        return false;
    }

    /**
     * @see \NetDNS2\RR::rrGet()
     */
    protected function rrGet(\NetDNS2\Packet &$_packet): string
    {
        $data = pack('n', $this->svc_priority);

        //
        // if target_name is unset, then add a zero length entry
        //
        if ($this->target_name->length() == 0)
        {
            $data .= pack('C', 0);
        } else
        {
            $data .= $this->target_name->encode();
        }

        foreach($this->svc_params as $service => $values)
        {
            switch(self::service_case($service))
            {
                case self::SVCB_PARAM_MANDATORY:
                {
                    if (count($values) > 0)
                    {
                        $data .= pack('nn', self::SVCB_PARAM_MANDATORY, count($values) * 2);
                        foreach($values as $value)
                        {
                            $data .= pack('n', $this->service_name_to_id($value));
                        }
                    }
                }
                break;
                case self::SVCB_PARAM_ALPN:
                {
                    if (count($values) > 0)
                    {
                        $alpns = '';

                        foreach($values as $alpn)
                        {
                            $alpns .= pack('C', strlen($alpn)) . $alpn;
                        }

                        $data .= pack('nn', self::SVCB_PARAM_ALPN, strlen($alpns)) . $alpns;
                    }
                }
                break;
                case self::SVCB_PARAM_NO_DEFAULT_ALPN:
                case self::SVCB_PARAM_OHTTP:
                case self::SVCB_PARAM_PVD:
                {
                    if ($values == true)
                    {
                        $data .= pack('nn', self::service_name_to_id($service), 0);
                    }
                }
                break;
                case self::SVCB_PARAM_DOCPATH:
                {
                    $segments = '';

                    foreach($values as $segment)
                    {
                        if ( (strlen($segment) == 0) || (strlen($segment) > 255) )
                        {
                            throw new \NetDNS2\Exception('a docpath segment must be 1 to 255 octets.', \NetDNS2\ENUM\Error::INT_PARSE_ERROR);
                        }

                        $segments .= pack('C', strlen($segment)) . $segment;
                    }

                    $data .= pack('nn', self::SVCB_PARAM_DOCPATH, strlen($segments)) . $segments;
                }
                break;
                case self::SVCB_PARAM_PORT:
                {
                    $data .= pack('nnn', self::SVCB_PARAM_PORT, 2, $values);
                }
                break;
                case self::SVCB_PARAM_IPV4HINT:
                {
                    if (count($values) > 0)
                    {
                        $data .= pack('nn', self::SVCB_PARAM_IPV4HINT, count($values) * 4);
                        foreach($values as $ip)
                        {
                            $data .= $ip->encode();
                        }
                    }
                }
                break;
                case self::SVCB_PARAM_ECH:
                {
                    $value = base64_decode($values);

                    $data .= pack('nna*', self::SVCB_PARAM_ECH, strlen($value), $value);
                }
                break;
                case self::SVCB_PARAM_IPV6HINT:
                {
                    if (count($values) > 0)
                    {
                        $data .= pack('nn', self::SVCB_PARAM_IPV6HINT, count($values) * 16);
                        foreach($values as $ip)
                        {
                            $data .= $ip->encode();
                        }
                    }
                }
                break;
                case self::SVCB_PARAM_DOHPATH:
                {
                    $data .= pack('nna*', self::SVCB_PARAM_DOHPATH, strlen($values), $values);
                }
                break;
                case self::SVCB_PARAM_TLS_SUPP_GROUPS:
                {
                    if (count($values) > 0)
                    {
                        $data .= pack('nn', self::SVCB_PARAM_TLS_SUPP_GROUPS, count($values) * 2);
                        foreach($values as $value)
                        {
                            $data .= pack('n', $value);
                        }
                    }
                }
                break;
                default:
                {
                    //
                    // a key in the generic keyNNNNN form carries its value as it is
                    //
                    $data .= pack('nn', self::service_name_to_id($service), strlen($values)) . $values;
                }
                break;
            }
        }

        $_packet->offset += strlen($data);

        return $data;
    }
}
