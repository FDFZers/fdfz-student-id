package user

import (
	"context"
	"sync"

	"fdfz-student-id/internal/model"
)

// followRelationshipKey 按 viewer/target 方向区分缓存项。
type followRelationshipKey struct {
	viewerID int64
	targetID int64
}

type followRelationshipCache struct {
	mu     sync.RWMutex
	values map[followRelationshipKey]model.Relationship
}

type followRelationshipCacheContextKey struct{}

// WithFollowRelationshipCache 为一次请求启用关注关系请求级缓存。
// UsersJSON、在线状态和统计可见性都会查询同一 viewer/target 关系，使用该缓存可避免重复访问 Redis。
func WithFollowRelationshipCache(ctx context.Context) context.Context {
	if ctx.Value(followRelationshipCacheContextKey{}) != nil {
		return ctx
	}
	return context.WithValue(ctx, followRelationshipCacheContextKey{}, &followRelationshipCache{
		values: make(map[followRelationshipKey]model.Relationship),
	})
}

func getCachedFollowRelationship(
	ctx context.Context,
	viewerID, targetID int64,
) (model.Relationship, bool) {
	cache, ok := ctx.Value(followRelationshipCacheContextKey{}).(*followRelationshipCache)
	if !ok || cache == nil {
		return "", false
	}
	cache.mu.RLock()
	defer cache.mu.RUnlock()
	rel, ok := cache.values[followRelationshipKey{viewerID: viewerID, targetID: targetID}]
	return rel, ok
}

func setCachedFollowRelationship(
	ctx context.Context,
	viewerID, targetID int64,
	rel model.Relationship,
) {
	cache, ok := ctx.Value(followRelationshipCacheContextKey{}).(*followRelationshipCache)
	if !ok || cache == nil {
		return
	}
	cache.mu.Lock()
	cache.values[followRelationshipKey{viewerID: viewerID, targetID: targetID}] = rel
	cache.mu.Unlock()
}
