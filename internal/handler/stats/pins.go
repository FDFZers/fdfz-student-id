package stats

import (
	"fdfz-student-id/internal/errs"
	statsvc "fdfz-student-id/internal/service/stats"
	"fdfz-student-id/internal/util/handling"

	"github.com/gin-gonic/gin"
)

type setPinsRequest struct {
	DefinitionIDs []int64 `json:"definition_ids"`
}

type pinRequest struct {
	Position *int16 `json:"position"`
}

// setPinsHandler 全量替换置顶列表，数组顺序即侧边栏顺序。
func setPinsHandler(c *gin.Context) *errs.Error {
	var req setPinsRequest
	if err := handling.BindJSON(c, &req); err != nil {
		return err
	}

	claims := handling.MustGetClaims(c)
	stats, err := statsvc.SetPins(c.Request.Context(), claims.UserID, req.DefinitionIDs)
	if err != nil {
		return err
	}

	respondPins(c, claims.UserID, stats)
	return nil
}

// pinHandler 置顶单个统计项；可选 position 指定插入位置，缺省追加到末尾。
func pinHandler(c *gin.Context) *errs.Error {
	definitionID, err := handling.ParseID(c, "id", "统计项")
	if err != nil {
		return err
	}

	var req pinRequest
	if c.Request.ContentLength > 0 {
		if err := handling.BindJSON(c, &req); err != nil {
			return err
		}
	}

	claims := handling.MustGetClaims(c)
	stats, err := statsvc.SetPin(c.Request.Context(), claims.UserID, definitionID, true, req.Position)
	if err != nil {
		return err
	}

	respondPins(c, claims.UserID, stats)
	return nil
}

// movePinHandler 调整已置顶统计项的位置。
func movePinHandler(c *gin.Context) *errs.Error {
	definitionID, err := handling.ParseID(c, "id", "统计项")
	if err != nil {
		return err
	}

	var req pinRequest
	if err := handling.BindJSON(c, &req); err != nil {
		return err
	}
	if req.Position == nil {
		return errs.BadRequestError().AppendDetails("缺少置顶位置")
	}

	claims := handling.MustGetClaims(c)
	stats, err := statsvc.SetPin(c.Request.Context(), claims.UserID, definitionID, true, req.Position)
	if err != nil {
		return err
	}

	respondPins(c, claims.UserID, stats)
	return nil
}

// unpinHandler 取消单个统计项置顶。
func unpinHandler(c *gin.Context) *errs.Error {
	definitionID, err := handling.ParseID(c, "id", "统计项")
	if err != nil {
		return err
	}

	claims := handling.MustGetClaims(c)
	stats, err := statsvc.SetPin(c.Request.Context(), claims.UserID, definitionID, false, nil)
	if err != nil {
		return err
	}

	respondPins(c, claims.UserID, stats)
	return nil
}
