package stats

import (
	"net/http"
	"strings"
	"unicode/utf8"

	"fdfz-student-id/internal/errs"
	oauthsvc "fdfz-student-id/internal/service/oauth"
	searchsvc "fdfz-student-id/internal/service/search"
	statsvc "fdfz-student-id/internal/service/stats"
	"fdfz-student-id/internal/util/handling"

	"github.com/gin-gonic/gin"
)

type writeValueItem struct {
	Key   string  `json:"key"`
	Op    string  `json:"op"`
	Value float64 `json:"value"`
}

type writeValuesRequest struct {
	ClientID     string           `json:"client_id"`
	ClientSecret string           `json:"client_secret"`
	Values       []writeValueItem `json:"values"`
}

type clearValuesRequest struct {
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	Keys         []string `json:"keys"`
}

// writeValuesHandler 校验应用密钥与用户授权后批量写入统计值。
func writeValuesHandler(c *gin.Context) *errs.Error {
	var req writeValuesRequest
	if err := handling.BindJSON(c, &req); err != nil {
		return err
	}

	userID, err := handling.ParseID(c, "userID", "用户")
	if err != nil {
		return err
	}

	app, err := oauthsvc.AuthenticateClientWithSecret(c.Request.Context(), req.ClientID, req.ClientSecret)
	if err != nil {
		return err
	}
	if err := statsvc.TryAcquireWriteRateLimit(c.Request.Context(), app.ID, userID); err != nil {
		return err
	}
	if err := handling.EnsureUserExists(c, userID); err != nil {
		return err
	}
	if err := statsvc.EnsureWriteConsent(c.Request.Context(), app, userID); err != nil {
		return err
	}

	inputs := make([]statsvc.ValueInput, 0, len(req.Values))
	for _, item := range req.Values {
		inputs = append(inputs, statsvc.ValueInput{
			Key:   item.Key,
			Op:    item.Op,
			Value: item.Value,
		})
	}

	results, err := statsvc.WriteValues(c.Request.Context(), app, userID, inputs)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, gin.H{
		"user_id": userID,
		"values":  results,
	})
	return nil
}

// clearValuesHandler 清除应用为该用户写入的统计值；keys 为空时清除该应用的全部值。
func clearValuesHandler(c *gin.Context) *errs.Error {
	var req clearValuesRequest
	if err := handling.BindJSON(c, &req); err != nil {
		return err
	}

	userID, err := handling.ParseID(c, "userID", "用户")
	if err != nil {
		return err
	}

	app, err := oauthsvc.AuthenticateClientWithSecret(c.Request.Context(), req.ClientID, req.ClientSecret)
	if err != nil {
		return err
	}
	if err := statsvc.TryAcquireWriteRateLimit(c.Request.Context(), app.ID, userID); err != nil {
		return err
	}
	if err := handling.EnsureUserExists(c, userID); err != nil {
		return err
	}
	if err := statsvc.EnsureWriteConsent(c.Request.Context(), app, userID); err != nil {
		return err
	}

	deleted, err := statsvc.ClearValues(c.Request.Context(), app, userID, req.Keys)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, gin.H{
		"user_id": userID,
		"deleted": deleted,
	})
	return nil
}

// userValuesHandler 返回某用户的原始统计值；本人、管理员或应用拥有者可查看。
func userValuesHandler(c *gin.Context) *errs.Error {
	claims := handling.MustGetClaims(c)
	userID, err := handling.ParseID(c, "userID", "用户")
	if err != nil {
		return err
	}
	if err := handling.EnsureUserExists(c, userID); err != nil {
		return err
	}

	appID, err := parseOptionalQueryID(c, "app_id", "应用")
	if err != nil {
		return err
	}
	definitionID, err := parseOptionalQueryID(c, "definition_id", "统计项")
	if err != nil {
		return err
	}
	limit, offset := searchsvc.ParseQueryPagination(c)

	values, total, err := statsvc.ListUserValues(c.Request.Context(), claims, userID, appID, definitionID, limit, offset)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, gin.H{
		"user_id": userID,
		"count":   total,
		"values":  values,
	})
	return nil
}

// listValuesHandler 是管理侧跨用户的原始值列表。
func listValuesHandler(c *gin.Context) *errs.Error {
	claims := handling.MustGetClaims(c)

	appID, err := parseOptionalQueryID(c, "app_id", "应用")
	if err != nil {
		return err
	}
	definitionID, err := parseOptionalQueryID(c, "definition_id", "统计项")
	if err != nil {
		return err
	}
	userID, err := parseOptionalQueryID(c, "user_id", "用户")
	if err != nil {
		return err
	}

	query := strings.TrimSpace(c.Query("query"))
	if utf8.RuneCountInString(query) > 128 {
		return errs.BadRequestError().AppendDetails("搜索关键词过长")
	}
	limit, offset := searchsvc.ParseQueryPagination(c)

	values, total, err := statsvc.ListValues(c.Request.Context(), claims, appID, definitionID, userID, query, limit, offset)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, gin.H{
		"count":  total,
		"values": values,
	})
	return nil
}
