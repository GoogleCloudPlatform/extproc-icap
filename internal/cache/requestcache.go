/*
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
*/

package cache

import (
	"fmt"
	"time"

	icapprocessor "github.com/GoogleCloudPlatform/extproc-icap"
	ttlcache "github.com/jellydator/ttlcache/v3"
)

type RequestCacheImpl struct {
	icapprocessor.IcapRequestCache

	cache *ttlcache.Cache[string, icapprocessor.Request]
}

func (r RequestCacheImpl) Get(key string) (*icapprocessor.Request, error) {
	item := r.cache.Get(key)
	if item == nil {
		return nil, fmt.Errorf("Item not found")
	}
	itemValue := item.Value()
	return &itemValue, nil
}

func (r RequestCacheImpl) Set(key string, value icapprocessor.Request) error {
	_ = r.cache.Set(key, value, ttlcache.DefaultTTL)
	return nil
}

func (r RequestCacheImpl) Keys() ([]string, error) {
	return r.cache.Keys(), nil
}

func (r RequestCacheImpl) Delete(key string) error {
	r.cache.Delete(key)
	return nil
}

func (r RequestCacheImpl) Finalize() error {
	r.cache.Stop()
	return nil
}

func NewRequestCache(ttl time.Duration) (RequestCacheImpl, error) {
	cache := ttlcache.New[string, icapprocessor.Request](
		ttlcache.WithTTL[string, icapprocessor.Request](ttl),
	)
	requestCache := RequestCacheImpl{
		cache: cache,
	}
	go func() {
		cache.Start()
	}()
	return requestCache, nil
}
