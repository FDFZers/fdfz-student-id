package stats

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	permsvc "fdfz-student-id/internal/service/perm"
	statsvc "fdfz-student-id/internal/service/stats"
)

func infoHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)

	stats, err := statsvc.ListUserStats(c.Request.Context(), claims, claims.UserID)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, gin.H{
		"user_id":   claims.UserID,
		"count":     len(stats),
		"pin_limit": statsvc.PinLimit,
		"stats":     stats,
	})
	return nil
}

func userInfoHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	targetUserID, err := httpx.ParseID(c, "userID", "用户")
	if err != nil {
		return err
	}

	var allowed bool
	if targetUserID == claims.UserID {
		allowed = permsvc.HasPermission(claims, permsvc.PermUserStatsRead)
	} else {
		allowed = permsvc.HasPermission(claims, permsvc.PermUsersStatsReadAllowed)
	}
	if !allowed {
		return errs.PermissionDeniedError().AppendDetails("权限不足", "鉴权失败").Seal()
	}

	if targetUserID != claims.UserID {
		if err := httpx.EnsureUserExists(c, targetUserID); err != nil {
			return err
		}
	}

	stats, err := statsvc.ListUserStats(c.Request.Context(), claims, targetUserID)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, gin.H{
		"user_id":   targetUserID,
		"count":     len(stats),
		"pin_limit": statsvc.PinLimit,
		"stats":     stats,
	})
	return nil
}

func sidebarHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)

	stats, err := statsvc.ListPinnedStats(c.Request.Context(), claims.UserID)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, gin.H{
		"user_id": claims.UserID,
		"limit":   statsvc.PinLimit,
		"count":   len(stats),
		"stats":   stats,
	})
	return nil
}

func userSidebarHandler(c *gin.Context) *errs.Error {
	claims := httpx.MustGetClaims(c)
	targetUserID, err := httpx.ParseID(c, "userID", "用户")
	if err != nil {
		return err
	}

	var allowed bool
	if targetUserID == claims.UserID {
		allowed = permsvc.HasPermission(claims, permsvc.PermUserStatsRead)
	} else {
		allowed = permsvc.HasPermission(claims, permsvc.PermUsersStatsRead)
	}
	if !allowed {
		return errs.PermissionDeniedError().AppendDetails("权限不足", "鉴权失败").Seal()
	}

	if targetUserID != claims.UserID {
		if err := httpx.EnsureUserExists(c, targetUserID); err != nil {
			return err
		}
	}

	stats, err := statsvc.ListPinnedStats(c.Request.Context(), targetUserID)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, gin.H{
		"user_id": targetUserID,
		"limit":   statsvc.PinLimit,
		"count":   len(stats),
		"stats":   stats,
	})
	return nil
}
