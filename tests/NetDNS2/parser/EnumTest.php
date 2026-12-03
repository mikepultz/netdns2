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

namespace NetDNS2\Tests;

/**
 * Round-trip tests for the \NetDNS2\ENUM enums: every case must resolve from both its
 * numeric value and its label, exists() must agree, and an unknown value must fail.
 *
 */
class EnumTest extends \PHPUnit\Framework\TestCase
{
    /**
     * @return array<int,array{0:class-string}>
     */
    public static function enumProvider(): array
    {
        return [
            [ \NetDNS2\ENUM\OpCode::class ],
            [ \NetDNS2\ENUM\RR\Code::class ],
            [ \NetDNS2\ENUM\RR\Classes::class ],
            [ \NetDNS2\ENUM\DNSSEC\Algorithm::class ],
            [ \NetDNS2\ENUM\DNSSEC\Digest::class ],
            [ \NetDNS2\ENUM\DNSSEC\State::class ],
            [ \NetDNS2\ENUM\CertFormat::class ],
            [ \NetDNS2\ENUM\TKEYMode::class ],
            [ \NetDNS2\ENUM\EDNS\Opt::class ],
        ];
    }

    /**
     * every case of every enum round-trips by value and by label, and exists() agrees. We
     * iterate each enum concretely (so the case type, and therefore label()/value, is known)
     * and hand the common checks a pair of typed closures.
     *
     */
    public function testRoundTrip(): void
    {
        foreach(\NetDNS2\ENUM\OpCode::cases() as $c)
        {
            $this->check($c->value, $c->label(),
                fn(int|string $x) => \NetDNS2\ENUM\OpCode::set($x), fn(int|string $x) => \NetDNS2\ENUM\OpCode::exists($x));
        }
        foreach(\NetDNS2\ENUM\RR\Code::cases() as $c)
        {
            $this->check($c->value, $c->label(),
                fn(int|string $x) => \NetDNS2\ENUM\RR\Code::set($x), fn(int|string $x) => \NetDNS2\ENUM\RR\Code::exists($x));
        }
        foreach(\NetDNS2\ENUM\RR\Classes::cases() as $c)
        {
            $this->check($c->value, $c->label(),
                fn(int|string $x) => \NetDNS2\ENUM\RR\Classes::set($x), fn(int|string $x) => \NetDNS2\ENUM\RR\Classes::exists($x));
        }
        foreach(\NetDNS2\ENUM\DNSSEC\Algorithm::cases() as $c)
        {
            $this->check($c->value, $c->label(),
                fn(int|string $x) => \NetDNS2\ENUM\DNSSEC\Algorithm::set($x), fn(int|string $x) => \NetDNS2\ENUM\DNSSEC\Algorithm::exists($x));
        }
        foreach(\NetDNS2\ENUM\DNSSEC\Digest::cases() as $c)
        {
            $this->check($c->value, $c->label(),
                fn(int|string $x) => \NetDNS2\ENUM\DNSSEC\Digest::set($x), fn(int|string $x) => \NetDNS2\ENUM\DNSSEC\Digest::exists($x));
        }
        foreach(\NetDNS2\ENUM\DNSSEC\State::cases() as $c)
        {
            $this->check($c->value, $c->label(),
                fn(int|string $x) => \NetDNS2\ENUM\DNSSEC\State::set($x), fn(int|string $x) => \NetDNS2\ENUM\DNSSEC\State::exists($x));
        }
        foreach(\NetDNS2\ENUM\CertFormat::cases() as $c)
        {
            $this->check($c->value, $c->label(),
                fn(int|string $x) => \NetDNS2\ENUM\CertFormat::set($x), fn(int|string $x) => \NetDNS2\ENUM\CertFormat::exists($x));
        }
        foreach(\NetDNS2\ENUM\TKEYMode::cases() as $c)
        {
            $this->check($c->value, $c->label(),
                fn(int|string $x) => \NetDNS2\ENUM\TKEYMode::set($x), fn(int|string $x) => \NetDNS2\ENUM\TKEYMode::exists($x));
        }
        foreach(\NetDNS2\ENUM\EDNS\Opt::cases() as $c)
        {
            $this->check($c->value, $c->label(),
                fn(int|string $x) => \NetDNS2\ENUM\EDNS\Opt::set($x), fn(int|string $x) => \NetDNS2\ENUM\EDNS\Opt::exists($x));
        }
        foreach(\NetDNS2\ENUM\RR\Type::cases() as $c)
        {
            $this->check($c->value, $c->label(),
                fn(int|string $x) => \NetDNS2\ENUM\RR\Type::set($x), fn(int|string $x) => \NetDNS2\ENUM\RR\Type::exists($x));
        }

        //
        // the error codes have no labels, so they round-trip by value only
        //
        foreach(\NetDNS2\ENUM\Error::cases() as $c)
        {
            $this->assertSame($c, \NetDNS2\ENUM\Error::set($c->value));
            $this->assertTrue(\NetDNS2\ENUM\Error::exists($c->value));
        }
    }

    /**
     * the common per-case checks: resolve from value and label, and confirm exists().
     *
     * @param \Closure(int|string):\BackedEnum $_set
     * @param \Closure(int|string):bool        $_exists
     */
    private function check(int $_value, string $_label, \Closure $_set, \Closure $_exists): void
    {
        //
        // resolve from the numeric value and from the label (compared by value in case a
        // label were ever shared)
        //
        $this->assertSame($_value, $_set($_value)->value, sprintf('set(%d) round-trip', $_value));
        $this->assertSame($_value, $_set($_label)->value, sprintf('set("%s") round-trip', $_label));

        $this->assertTrue($_exists($_value), sprintf('exists(%d)', $_value));
        $this->assertTrue($_exists($_label), sprintf('exists("%s")', $_label));
    }

    /**
     * an unknown numeric value does not exist and set() throws.
     *
     * @param class-string $_enum
     *
     * @dataProvider enumProvider
     */
    public function testUnknownValue(string $_enum): void
    {
        $this->assertFalse($_enum::exists(2147483646),
            sprintf('%s: exists(2147483646) should be false', $_enum));

        $this->expectException(\NetDNS2\Exception::class);
        $this->expectExceptionCode(\NetDNS2\ENUM\Error::INT_INVALID_ENUM->value);

        $_enum::set(2147483646);
    }

    /**
     * the 2025-2026 registry additions carry their IANA values, labels and classes
     *
     */
    public function testRegistryAdditions(): void
    {
        $options = [

            20 => [ 'MQTYPE-QUERY',            \NetDNS2\RR\OPT\MQTYPE::class ],
            21 => [ 'MQTYPE-RESPONSE',         \NetDNS2\RR\OPT\MQTYPE::class ],
            22 => [ 'EDE-EXTRA-TEXT-LANGUAGE', \NetDNS2\RR\OPT\EDETEXTLANG::class ],
            23 => [ 'FILTERING-CONTACT',       \NetDNS2\RR\OPT\FILTERCONTACT::class ],
            24 => [ 'FILTERING-ORGANIZATION',  \NetDNS2\RR\OPT\FILTERORG::class ],
            25 => [ 'FILTERING-DB',            \NetDNS2\RR\OPT\FILTERDB::class ],
            26 => [ 'SDE',                     \NetDNS2\RR\OPT\SDE::class ]
        ];

        foreach($options as $value => $expect)
        {
            $opt = \NetDNS2\ENUM\EDNS\Opt::set($value);

            $this->assertSame($expect[0], $opt->label());
            $this->assertSame($expect[1], $opt->class());
        }

        $this->assertSame(18, \NetDNS2\ENUM\DNSSEC\Algorithm::set('MLDSA44')->value);

        $this->assertSame(65535, \NetDNS2\ENUM\RR\Type::UNKNOWN->value);
        $this->assertSame('TYPE65535', \NetDNS2\ENUM\RR\Type::UNKNOWN->label());
        $this->assertSame(\NetDNS2\RR\UNKNOWN::class, \NetDNS2\ENUM\RR\Type::UNKNOWN->class());
    }
}
