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

type IcapReplyCacheImpl struct {
	icapprocessor.IcapRequestCache

	cache *ttlcache.Cache[string, icapprocessor.IcapReply]
}

func (r IcapReplyCacheImpl) Get(key string) (*icapprocessor.IcapReply, error) {
	item := r.cache.Get(key)
	if item == nil {
		return nil, fmt.Errorf("Item not found")
	}
	itemValue := item.Value()
	return &itemValue, nil
}

func (r IcapReplyCacheImpl) Set(key string, value icapprocessor.IcapReply) error {
	_ = r.cache.Set(key, value, ttlcache.DefaultTTL)
	return nil
}

func (r IcapReplyCacheImpl) Keys() ([]string, error) {
	return r.cache.Keys(), nil
}

func (r IcapReplyCacheImpl) Delete(key string) error {
	r.cache.Delete(key)
	return nil
}

func (r IcapReplyCacheImpl) Finalize() error {
	r.cache.Stop()
	return nil
}

func NewIcapReplyCache(ttl time.Duration, capacity uint64) (IcapReplyCacheImpl, error) {
	cache := ttlcache.New[string, icapprocessor.IcapReply](
		ttlcache.WithTTL[string, icapprocessor.IcapReply](ttl),
		ttlcache.WithCapacity[string, icapprocessor.IcapReply](capacity),
	)
	replyCache := IcapReplyCacheImpl{
		cache: cache,
	}
	go func() {
		cache.Start()
	}()
	return replyCache, nil
}
