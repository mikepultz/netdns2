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

namespace NetDNS2\ENUM\DNSSEC;

/**
 * The four DNSSEC validation states (RFC 4035 §4.3): a richer alternative to the
 * throw/return-void contract of \NetDNS2\DNSSEC\Validator::validate().
 *
 */
enum State: int
{
    use \NetDNS2\ENUM\Base;

    case SECURE        = 0;
    case INSECURE      = 1;
    case BOGUS         = 2;
    case INDETERMINATE = 3;

    public function label(): string
    {
        return match($this)
        {
            self::SECURE        => 'secure',
            self::INSECURE      => 'insecure',
            self::BOGUS         => 'bogus',
            self::INDETERMINATE => 'indeterminate',
        };
    }
}
