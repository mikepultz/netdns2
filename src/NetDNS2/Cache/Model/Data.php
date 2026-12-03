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

namespace NetDNS2\Cache\Model;

/**
 * data model used by File & Shm based caching
 */
trait Data
{
    /**
     * the local data store for the cache
     *
     * @var array<string,mixed>
     */
    protected array $cache_data = [];

    /**
     * an internal flag to make sure we don't load the cache content more than once per instance.
     */
    protected bool $cache_opened = false;

    /**
     * @see \NetDNS2\Cache::get()
     */
    public function get(string $_key): \NetDNS2\Packet\Response|false
    {
        if ( (isset($this->cache_data[$_key]) === true) && (is_array($this->cache_data[$_key]) == true) &&
            (is_string($this->cache_data[$_key]['object'] ?? null) == true) )
        {
            //
            // expire on read; clean() only runs when the store is loaded and saved, so an entry can outlive its TTL inside
            // one long-running object
            //
            if ( (is_int($this->cache_data[$_key]['cache_date'] ?? null) == false) || (is_int($this->cache_data[$_key]['ttl'] ?? null) == false) ||
                (($this->cache_data[$_key]['cache_date'] + $this->cache_data[$_key]['ttl']) <= time()) )
            {
                unset($this->cache_data[$_key]);

                return false;
            }

            //
            // anything that does not decode to a response object is a cache miss
            //
            try
            {
                $object = @unserialize($this->cache_data[$_key]['object'], ['allowed_classes' => \NetDNS2\Cache::allowedCacheClasses()]);

            } catch (\Throwable $e)
            {
                $object = false;
            }

            if ($object instanceof \NetDNS2\Packet\Response)
            {
                return $object;
            }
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
        // a TTL of zero (or less) means "do not cache"; same rule as the Memcached and Redis backends
        //
        if ($ttl <= 0)
        {
            return;
        }

        //
        // clone the response so we don't mutate the caller's object when we clear the raw message. each record keeps the
        // RDATA it was received with, so DNSSEC validation of a cached response checks the same octets that were signed.
        //
        $data           = clone $_data;
        $data->rdata    = '';
        $data->rdlength = 0;

        $object = serialize($data);

        //
        // drop any earlier entry for this key first, so the new one goes to the end of the list (the newest)
        //
        unset($this->cache_data[$_key]);

        //
        // an entry that cannot share the cache with others is not stored: at eviction time it would push out every
        // other entry
        //
        if (strlen($object) > intdiv(intval($this->m_options['size']), 2))
        {
            return;
        }

        $this->cache_data[$_key] = [

            'cache_date'    => time(),
            'stored'        => time(),
            'ttl'           => $ttl,
            'object'        => $object
        ];

        //
        // keep the in-process copy inside the configured size as well, not only the stored copy: remove the oldest
        // entries (the front of the list) until it fits
        //
        $bytes = 0;

        foreach($this->cache_data as $entry)
        {
            $bytes += (is_array($entry) == true) ? strlen(strval($entry['object'] ?? '')) : 0;
        }

        while( ($bytes > $this->m_options['size']) && (count($this->cache_data) > 1) )
        {
            $first = array_key_first($this->cache_data);

            $bytes -= (is_array($this->cache_data[$first]) == true) ? strlen(strval($this->cache_data[$first]['object'] ?? '')) : 0;
            unset($this->cache_data[$first]);
        }
    }

    /**
     * @see \NetDNS2\Cache::clean()
     */
    protected function clean(): void
    {
        if (count($this->cache_data) > 0)
        {
            //
            // go through each entry and adjust their TTL, and remove entries that
            // have expired
            //
            $now = time();

            foreach($this->cache_data as $key => $data)
            {
                //
                // drop anything that is not an entry written by put()
                //
                if ( (is_array($data) == false) || (is_int($data['cache_date'] ?? null) == false) || (is_int($data['ttl'] ?? null) == false) ||
                    (is_string($data['object'] ?? null) == false) )
                {
                    unset($this->cache_data[$key]);
                    continue;
                }

                $diff = $now - $data['cache_date'];

                if ($data['ttl'] <= $diff)
                {
                    unset($this->cache_data[$key]);
                } else
                {
                    $this->cache_data[$key]['ttl'] -= $diff;
                    $this->cache_data[$key]['cache_date'] = $now;
                }
            }
        }
    }

    /**
     * @see \NetDNS2\Cache::resize()
     */
    protected function resize(): ?string
    {
        if (count($this->cache_data) > 0)
        {
            //
            // serialize the cache data
            //
            $cache = serialize($this->cache_data);

            //
            // only do this part if the size allocated to the cache storage
            // is smaller than the actual cache data
            //
            while( (strlen($cache) > $this->m_options['size']) && (count($this->cache_data) > 0) )
            {
                //
                // remove the entries that were stored first, not the ones with the smallest TTL: a large entry with a
                // long TTL would otherwise push out everything else. the serialized length is reduced by the size of
                // each removed entry, and only serialized again once it should fit.
                //
                $length = strlen($cache);

                while( ($length > $this->m_options['size']) && (count($this->cache_data) > 0) )
                {
                    $oldest_time = PHP_INT_MAX;
                    $oldest_key  = array_key_first($this->cache_data);

                    foreach($this->cache_data as $key => $data)
                    {
                        if (intval($data['stored'] ?? 0) < $oldest_time)
                        {
                            $oldest_time = intval($data['stored'] ?? 0);
                            $oldest_key  = $key;
                        }
                    }

                    $length -= strlen(serialize([ $oldest_key => $this->cache_data[$oldest_key] ])) - strlen(serialize([]));

                    unset($this->cache_data[$oldest_key]);
                }

                $cache = serialize($this->cache_data);
            }

            if ($cache == 'a:0:{}')
            {
                return null;
            } else
            {
                return $cache;
            }
        }

        return null;
    }
}
