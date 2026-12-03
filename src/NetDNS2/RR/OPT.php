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
 * OPT Resource Record - RFC2929 section 3.1
 *
 *    +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
 *    |                          OPTION-CODE                          |
 *    +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
 *    |                         OPTION-LENGTH                         |
 *    +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
 *    |                                                               |
 *    /                          OPTION-DATA                          /
 *    /                                                               /
 *    +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
 *
 * @property \NetDNS2\ENUM\EDNS\Opt $option_code
 * @property int $option_length
 * @property string $option_data
 * @property int $extended_rcode
 * @property int $version
 * @property int $z
 * @property int $do
 * @property int $co
 * @property list<\NetDNS2\RR\OPT> $options
 */
class OPT extends \NetDNS2\RR
{
    /**
     * option code - assigned by IANA
     */
    protected \NetDNS2\ENUM\EDNS\Opt $option_code = \NetDNS2\ENUM\EDNS\Opt::NONE;

    /**
     * the length of the option data
     */
    protected int $option_length = 0;

    /**
     * the option data
     */
    protected string $option_data = '';

    /**
     * the extended response code stored in the TTL
     */
    protected int $extended_rcode;

    /**
     * the implementation level
     */
    protected int $version;

    /**
     * the extended flags (z)
     */
    protected int $z;

    /**
     * the DO bit used for DNSSEC - RFC3225
     */
    protected int $do;

    /**
     * the CO bit used for compact denial of existence - RFC9824
     */
    protected int $co;

    /**
     * the options that followed the first one in a record read from the wire, in the order received; the record itself is
     * the first option (see allOptions())
     *
     * @var list<\NetDNS2\RR\OPT>
     */
    protected array $options = [];

    /**
     * the code and data of each option after the first, as read from the wire; turned into $options by generate_edns()
     *
     * @var list<array{0:int,1:string}>
     */
    private array $m_raw_options = [];

    /**
     * Constructor - builds a new \NetDNS2\RR\OPT object; normally you wouldn't call this directly, but OPT RR's are a little different
     *
     * @param \NetDNS2\Packet &$_packet a \NetDNS2\Packet packet or null to create an empty object
     *
     * @throws \NetDNS2\Exception
     *
     */
    public function __construct(?\NetDNS2\Packet &$_packet = null)
    {
        //
        // this is for when we're manually building an OPT RR object; we aren't
        // passing in binary data to parse, we just want a clean/empty object.
        //
        $this->name           = new \NetDNS2\Data\Domain(\NetDNS2\Data::DATA_TYPE_RFC1035, '');
        $this->type           = \NetDNS2\ENUM\RR\Type::set('OPT');
        $this->class          = \NetDNS2\ENUM\RR\Classes::set('NONE');
        $this->udp_length     = 4000; // default; overridden by Resolver with dnssec_payload_size
        $this->rdlength       = 0;

        $this->option_code    = \NetDNS2\ENUM\EDNS\Opt::NONE;
        $this->option_length  = 0;
        $this->extended_rcode = 0;
        $this->version        = 0;
        $this->z              = 0;
        $this->do             = 0;
        $this->co             = 0;

        //
        // if the current object is not an OPT type, then look it up in the EDNS
        //
        $class = get_class($this);
        if ($class != 'NetDNS2\RR\OPT')
        {
            $this->option_code = \NetDNS2\ENUM\EDNS\Opt::class_id($class);
        }

        //
        // everthing else gets passed through to the parent.
        //
        if (is_null($_packet) == false)
        {
            parent::__construct($_packet);
        }
    }

    /**
     * generate and return an EDNS object based on the stored option code
     */
    public function generate_edns(\NetDNS2\Packet &$_packet): \NetDNS2\RR\OPT
    {
        //
        // the first option decides the class of the record, as it always has; every option after it becomes its own object
        // in $options
        //
        $opt = $this->convert($_packet);

        foreach($this->m_raw_options as $raw)
        {
            $o = new \NetDNS2\RR\OPT();

            $o->name           = $this->name;
            $o->type           = $this->type;
            $o->class          = $this->class;
            $o->ttl            = $this->ttl;
            $o->udp_length     = $this->udp_length;
            $o->extended_rcode = $this->extended_rcode;
            $o->version        = $this->version;
            $o->z              = $this->z;
            $o->do             = $this->do;
            $o->co             = $this->co;

            $o->option_code    = \NetDNS2\ENUM\EDNS\Opt::tryFrom($raw[0]) ?? \NetDNS2\ENUM\EDNS\Opt::NONE;
            $o->option_length  = strlen($raw[1]);
            $o->option_data    = ($o->option_code == \NetDNS2\ENUM\EDNS\Opt::NONE) ? pack('nn', $raw[0], strlen($raw[1])) . $raw[1] : $raw[1];
            $o->rdata          = pack('nn', $raw[0], strlen($raw[1])) . $raw[1];
            $o->rdlength       = strlen($o->rdata);

            $opt->options[]    = ($o->option_code == \NetDNS2\ENUM\EDNS\Opt::NONE) ? $o : $o->convert($_packet);
        }

        $this->m_raw_options = [];
        $opt->m_raw_options  = [];

        return $opt;
    }

    /**
     * every option in the record, in the order received: the record itself, then $options
     *
     * @return list<\NetDNS2\RR\OPT>
     */
    public function allOptions(): array
    {
        return array_merge([ $this ], $this->options);
    }

    /**
     * return this option as an object of the class for its option code; an option the library doesn't implement, or one
     * whose data doesn't parse, stays a generic OPT object
     */
    private function convert(\NetDNS2\Packet &$_packet): \NetDNS2\RR\OPT
    {
        $class = $this->option_code->class();

        if (strlen($class) == 0)
        {
            return $this;
        }

        /**
          * @var \NetDNS2\RR\OPT $opt
          */
        $opt = new ($class)();

        $opt->name           = $this->name;
        $opt->type           = $this->type;
        $opt->class          = $this->class;
        $opt->ttl            = $this->ttl;
        $opt->udp_length     = $this->udp_length;
        $opt->rdlength       = $this->rdlength;
        $opt->rdata          = $this->rdata;
        $opt->extended_rcode = $this->extended_rcode;
        $opt->version        = $this->version;
        $opt->z              = $this->z;
        $opt->do             = $this->do;
        $opt->co             = $this->co;

        $opt->option_code    = $this->option_code;
        $opt->option_length  = $this->option_length;
        $opt->option_data    = $this->option_data;
        $opt->m_raw_options  = $this->m_raw_options;

        try
        {
            if ($opt->rrSet($_packet) == false)
            {
                return $this;
            }

        } catch (\NetDNS2\Exception $e)
        {
            return $this;
        }

        return $opt;
    }

    /**
     * @see \NetDNS2\RR::rrToString()
     */
    protected function rrToString(): string
    {
        return '';
    }

    /**
     * @see \NetDNS2\RR::rrFromString()
     */
    protected function rrFromString(array $_rdata): bool
    {
        return true;
    }

    /**
     * @see \NetDNS2\RR::rrSet()
     */
    protected function rrSet(\NetDNS2\Packet &$_packet): bool
    {
        //
        // parse out the TTL value
        //
        $val = unpack('Cx/Cy/nz', pack('N', $this->ttl));
        if ($val === false)
        {
            return false;
        }

        list('x' => $this->extended_rcode, 'y' => $this->version, 'z' => $this->z) = (array)$val;

        $this->do = ($this->z >> 15) & 0x1;
        $this->co = ($this->z >> 1) & 0x1;

        //
        // parse the data, if there is any
        //
        $this->m_raw_options = [];

        $offset = 0;

        while($offset < $this->rdlength)
        {
            //
            // an option is a 2 octet code, a 2 octet length, and that many octets of data, all inside the record
            //
            if (($offset + 4) > $this->rdlength)
            {
                return false;
            }

            $val = unpack('ny/nz', $this->rdata, $offset);
            if ($val === false)
            {
                return false;
            }

            list('y' => $code, 'z' => $length) = (array)$val;

            if (($offset + 4 + $length) > $this->rdlength)
            {
                return false;
            }

            $data    = substr($this->rdata, $offset + 4, $length);
            $first   = ($offset == 0);
            $offset += 4 + $length;

            //
            // the first option is this record's own; the rest are turned into objects by generate_edns()
            //
            if ($first == true)
            {
                $this->option_code   = \NetDNS2\ENUM\EDNS\Opt::tryFrom($code) ?? \NetDNS2\ENUM\EDNS\Opt::NONE;
                $this->option_length = $length;
                $this->option_data   = $data;

                //
                // an option code with no case (or code 0) is kept whole, header included; rrGet() writes a NONE option's
                // data back as it is
                //
                if ($this->option_code == \NetDNS2\ENUM\EDNS\Opt::NONE)
                {
                    $this->option_data = pack('nn', $code, $length) . $data;
                }

            } else
            {
                $this->m_raw_options[] = [ $code, $data ];
            }
        }

        return true;
    }

    /**
     * pre-builds the TTL value for this record; we needed to separate this out from the rrGet() function, as the logic in the \NetDNS2\RR packs the TTL
     * value before it builds the rdata value.
     */
    protected function pre_build(): void
    {
        $this->z = ($this->do << 15) | ($this->co << 1);

        //
        // build the TTL value based on the local values
        //
        $val = unpack('Nz', pack('CCn', $this->extended_rcode, $this->version, $this->z));
        if ($val === false)
        {
            return;
        }

        list('z' => $this->ttl) = (array)$val;
    }

    /**
     * serialises just the OPTION-CODE + OPTION-LENGTH + OPTION-DATA bytes for this option.
     * Called by \NetDNS2\EDNS::build() to merge all options into one OPT record per RFC 6891 §6.1.1.
     *
     * @throws \NetDNS2\Exception
     *
     */
    public function packOption(): string
    {
        $tmp = new \NetDNS2\Packet();

        return $this->rrGet($tmp);
    }

    /**
     * @see \NetDNS2\RR::rrGet()
     */
    protected function rrGet(\NetDNS2\Packet &$_packet): string
    {
        //
        // if this is a merged OPT carrying pre-built combined option bytes, return them directly
        //
        if ( ($this->option_code == \NetDNS2\ENUM\EDNS\Opt::NONE) && (strlen($this->option_data) > 0) )
        {
            $data = $this->option_data;

        } elseif ($this->option_code == \NetDNS2\ENUM\EDNS\Opt::NONE)
        {
            $data = '';

        } else
        {
            $data = pack('nn', $this->option_code->value, $this->option_length) . $this->option_data;
        }

        //
        // then the options that followed the first one, in the order they were received
        //
        foreach($this->options as $o)
        {
            $data .= $o->packOption();
        }

        $_packet->offset += strlen($data);

        return $data;
    }
}
