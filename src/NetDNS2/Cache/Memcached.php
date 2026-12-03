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
 * Memcache-based caching for the NetDNS2\Cache class using the PECL memcached extension (not memcache)
 *
 */
final class Memcached extends \NetDNS2\Cache
{
    /**
     * the local memcached object
     */
    private \Memcached $m_cache;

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
        if ( (isset($this->m_options['server']) === false) || (count($this->m_options['server']) == 0) )
        {
            throw new \NetDNS2\Exception('you must provide a memcache server list to use.', \NetDNS2\ENUM\Error::INT_PARSE_ERROR);
        }

        try
        {
            $this->m_cache = new \Memcached();

            //
            // store the servers to use
            //
            $this->m_cache->addServers($this->m_options['server']);

            //
            // pass the options array in as Memcache options;
            //
            if ( (isset($_options['options']) === true) && (count($_options['options']) > 0) )
            {
                $this->m_cache->setOptions($_options['options']);
            }

        } catch(\MemcachedException $e)
        {
            throw new \NetDNS2\Exception(sprintf('memcache error: %s', $e->getMessage()), \NetDNS2\ENUM\Error::INT_FAILED_MEMCACHED);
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

        } catch(\MemcachedException $e)
        {
            throw new \NetDNS2\Exception(sprintf('memcache error: %s', $e->getMessage()), \NetDNS2\ENUM\Error::INT_FAILED_MEMCACHED);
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
        // a TTL of zero (or less) means "do not cache" per RFC; with memcached a zero
        // expiry means "store forever", so we must skip it rather than pass it through.
        //
        if ($ttl <= 0)
        {
            return;
        }

        //
        // memcached reads an expiry over 30 days as an absolute Unix time, which for a TTL is long past, so the entry
        // would expire at once; keep it within 30 days
        //
        $ttl = min($ttl, 2592000);

        try
        {
            //
            // store an explicit serialize() string (decoded on get() under a restricted
            // allowed_classes list) rather than letting the extension serialize the object
            // and unserialize() it later with no class restriction
            //
            $this->m_cache->set($_key, serialize($_data), $ttl);

        } catch(\MemcachedException $e)
        {
            throw new \NetDNS2\Exception(sprintf('memcache error: %s', $e->getMessage()), \NetDNS2\ENUM\Error::INT_FAILED_MEMCACHED);
        }
    }
}
