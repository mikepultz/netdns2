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
 * WALLET Resource Record (IANA RRTYPE 262)
 *
 * Per the IANA expert-review registration, the wire format is one or more
 * <character-string>s and is identical to TXT (RFC 1035). Applications expect two
 * strings: the first is the abbreviation of the cryptocurrency (e.g. "BTC", "ETH"),
 * the second is the display form of the wallet address. As the format matches TXT,
 * we simply extend the TXT RR.
 *
 */
final class WALLET extends \NetDNS2\RR\TXT
{
}
