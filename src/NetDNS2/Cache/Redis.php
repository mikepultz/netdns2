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

namespace NetDNS2\Cache;

/**
 * Redis-based (or Valkey) caching for the NetDNS2\Cache class using the PECL redis extension
 *
 */
final class Redis extends \NetDNS2\Cache
{
    /**
     * the local redis object
     */
    private \Redis $m_cache;

    /**
     * @see \NetDNS2\Cache::__construct()
     */
    public function __construct(array $_options = [])
    {
        //
        // copy over the options
        //
        $this->m_options = $_options;

        //
        // make sure we have at at least one server to connect to
        //
        if ( (isset($this->m_options['host']) === false) || (isset($this->m_options['port']) === false) )
        {
            throw new \NetDNS2\Exception('you must provide a redis server and port to connect to.', \NetDNS2\ENUM\Error::INT_PARSE_ERROR);
        }

        try
        {
            //
            // this function will output warnings about skipping unknown config options, so we added the
            // @ to silence those.
            //
            $this->m_cache = @new \Redis($this->m_options);

            //
            // we deliberately do NOT enable Redis::SERIALIZER_PHP here: that makes the
            // extension call unserialize() internally with no class restriction, so a
            // poisoned/shared/MITM'd cache value could trigger PHP object injection. we
            // store an explicit serialize() string instead and decode it on get() with a
            // restricted allowed_classes list (see get()).
            //
            $this->m_cache->setOption(\Redis::OPT_SERIALIZER, \Redis::SERIALIZER_NONE);

        } catch(\RedisException $e)
        {
            throw new \NetDNS2\Exception(sprintf('redis error: %s', $e->getMessage()), \NetDNS2\ENUM\Error::INT_FAILED_REDIS);
        }
    }

    /**
     * @see \NetDNS2\Cache::get()
     */
    public function get(string $_key): \NetDNS2\Packet\Response|false
    {
        try
        {
            $res = $this->m_cache->get($_key);
            if (is_string($res) == true)
            {
                //
                // decode with a restricted class allow-list so a malicious cache value
                // cannot instantiate arbitrary objects (PHP object injection)
                //
                $obj = @unserialize($res, [ 'allowed_classes' => \NetDNS2\Cache::allowedCacheClasses() ]);
                if ($obj instanceof \NetDNS2\Packet\Response)
                {
                    return $obj;
                }
            }

        } catch(\RedisException $e)
        {
            throw new \NetDNS2\Exception(sprintf('redis error: %s', $e->getMessage()), \NetDNS2\ENUM\Error::INT_FAILED_REDIS);
        }

        return false;
    }

    /**
     * @see \NetDNS2\Cache::put()
     */
    public function put(string $_key, \NetDNS2\Packet\Response $_data): void
    {
        //
        // find the TTL
        //
        $ttl = $this->calculate_ttl($_data);

        //
        // a TTL of zero (or less) means "do not cache" per RFC; skip it. this also avoids
        // Redis rejecting an 'ex' => 0 expiry.
        //
        if ($ttl <= 0)
        {
            return;
        }

        try
        {
            $this->m_cache->set($_key, serialize($_data), [ 'ex' => $ttl ]);

        } catch(\RedisException $e)
        {
            throw new \NetDNS2\Exception(sprintf('redis error: %s', $e->getMessage()), \NetDNS2\ENUM\Error::INT_FAILED_REDIS);
        }
    }
}
