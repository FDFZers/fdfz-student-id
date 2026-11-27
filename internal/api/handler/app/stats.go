package app

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/guregu/null/v6"

	"fdfz-student-id/internal/api/httpx"
	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	statsvc "fdfz-student-id/internal/service/stats"
	"fdfz-student-id/internal/validation"
)

// createStatDefinitionRequest 是创建统计定义的请求体；未提供的可选项使用默认值。
type createStatDefinitionRequest struct {
	Key               string              `json:"key"`
	Name              string              `json:"name"`
	Description       string              `json:"description"`
	Icon              string              `json:"icon"`
	Unit              string              `json:"unit"`
	ValueType         model.StatValueType `json:"value_type"`
	Decimals          *int16              `json:"decimals"`
	DefaultVisibility *model.Visibility   `json:"default_visibility"`
	UserConfigurable  *bool               `json:"user_configurable"`
	AllowPin          *bool               `json:"allow_pin"`
}

// updateStatDefinitionRequest 是修改统计定义的请求体；nil 表示不修改，key 只用于校验不可变。
type updateStatDefinitionRequest struct {
	Key               *string              `json:"key"`
	Name              *string              `json:"name"`
	Description       *string              `json:"description"`
	Icon              *string              `json:"icon"`
	Unit              *string              `json:"unit"`
	ValueType         *model.StatValueType `json:"value_type"`
	Decimals          *int16               `json:"decimals"`
	SortOrder         *int32               `json:"sort_order"`
	DefaultVisibility *model.Visibility    `json:"default_visibility"`
	UserConfigurable  *bool                `json:"user_configurable"`
	AllowPin          *bool                `json:"allow_pin"`
	Status            *model.StatStatus    `json:"status"`
}

func (r *updateStatDefinitionRequest) empty() bool {
	return r.Key == nil &&
		r.Name == nil &&
		r.Description == nil &&
		r.Icon == nil &&
		r.Unit == nil &&
		r.ValueType == nil &&
		r.Decimals == nil &&
		r.SortOrder == nil &&
		r.DefaultVisibility == nil &&
		r.UserConfigurable == nil &&
		r.AllowPin == nil &&
		r.Status == nil
}

type reorderStatDefinitionsRequest struct {
	DefinitionIDs []int64 `json:"definition_ids"`
}

func listStatDefinitionsHandler(c *gin.Context) *errs.Error {
	a, err := managedApp(c, false)
	if err != nil {
		return err
	}

	definitions, err := statsvc.ListDefinitions(c.Request.Context(), a.ID)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, gin.H{
		"count":       len(definitions),
		"definitions": definitions,
	})
	return nil
}

func createStatDefinitionHandler(c *gin.Context) *errs.Error {
	var req createStatDefinitionRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}

	a, err := managedApp(c, true)
	if err != nil {
		return err
	}
	claims := httpx.MustGetClaims(c)

	key := strings.TrimSpace(req.Key)
	name := strings.TrimSpace(req.Name)
	icon := strings.TrimSpace(req.Icon)
	unit := strings.TrimSpace(req.Unit)
	if err := validation.ValidateStatKey(key); err != nil {
		return err
	}
	if err := validation.ValidateStatName(name); err != nil {
		return err
	}
	if err := validation.ValidateStatDescription(req.Description); err != nil {
		return err
	}
	if err := validation.ValidateStatIcon(icon); err != nil {
		return err
	}
	if err := validation.ValidateStatUnit(unit); err != nil {
		return err
	}

	valueType := model.StatValueTypeInteger
	if req.ValueType != "" {
		valueType = req.ValueType
	}
	if err := validation.ValidateStatValueType(valueType); err != nil {
		return err
	}

	decimals := int16(0)
	if req.Decimals != nil {
		decimals = *req.Decimals
	}
	if err := validation.ValidateStatDecimals(decimals); err != nil {
		return err
	}

	visibility := model.VisibilityPublic
	if req.DefaultVisibility != nil {
		visibility = *req.DefaultVisibility
	}
	if err := validation.ValidateVisibility(visibility); err != nil {
		return err
	}

	userConfigurable := true
	if req.UserConfigurable != nil {
		userConfigurable = *req.UserConfigurable
	}
	allowPin := true
	if req.AllowPin != nil {
		allowPin = *req.AllowPin
	}

	definition := &model.StatDefinition{
		AppID:             a.ID,
		Key:               key,
		Name:              name,
		Description:       req.Description,
		Icon:              icon,
		Unit:              unit,
		ValueType:         valueType,
		Decimals:          decimals,
		DefaultVisibility: visibility,
		UserConfigurable:  userConfigurable,
		AllowPin:          allowPin,
		Status:            model.StatStatusActive,
		CreatedBy:         null.IntFrom(claims.UserID),
	}

	created, err := statsvc.CreateDefinition(c.Request.Context(), definition)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, created)
	return nil
}

func updateStatDefinitionHandler(c *gin.Context) *errs.Error {
	var req updateStatDefinitionRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}
	if req.empty() {
		return errs.BadRequestError().AppendDetails("没有需要更新的字段")
	}

	a, err := managedApp(c, true)
	if err != nil {
		return err
	}
	definitionID, err := httpx.ParseID(c, "statID", "统计项")
	if err != nil {
		return err
	}

	current, err := statsvc.GetDefinition(c.Request.Context(), a.ID, definitionID)
	if err != nil {
		return err
	}
	if current == nil {
		return errs.NotFoundError().AppendDetails("统计项不存在")
	}
	if req.Key != nil && strings.TrimSpace(*req.Key) != current.Key {
		return errs.BadRequestError().AppendDetails("统计项 key 不允许修改")
	}

	update := statsvc.DefinitionUpdate{
		ValueType:         req.ValueType,
		Decimals:          req.Decimals,
		SortOrder:         req.SortOrder,
		DefaultVisibility: req.DefaultVisibility,
		UserConfigurable:  req.UserConfigurable,
		AllowPin:          req.AllowPin,
		Status:            req.Status,
	}
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if err := validation.ValidateStatName(name); err != nil {
			return err
		}
		update.Name = &name
	}
	if req.Description != nil {
		if err := validation.ValidateStatDescription(*req.Description); err != nil {
			return err
		}
		update.Description = req.Description
	}
	if req.Icon != nil {
		icon := strings.TrimSpace(*req.Icon)
		if err := validation.ValidateStatIcon(icon); err != nil {
			return err
		}
		update.Icon = &icon
	}
	if req.Unit != nil {
		unit := strings.TrimSpace(*req.Unit)
		if err := validation.ValidateStatUnit(unit); err != nil {
			return err
		}
		update.Unit = &unit
	}
	if req.ValueType != nil {
		if err := validation.ValidateStatValueType(*req.ValueType); err != nil {
			return err
		}
	}
	if req.Decimals != nil {
		if err := validation.ValidateStatDecimals(*req.Decimals); err != nil {
			return err
		}
	}
	if req.SortOrder != nil && *req.SortOrder < 0 {
		return errs.BadRequestError().AppendDetails("排序值不能为负数")
	}
	if req.DefaultVisibility != nil {
		if err := validation.ValidateVisibility(*req.DefaultVisibility); err != nil {
			return err
		}
	}
	if req.Status != nil {
		if err := validation.ValidateStatStatus(*req.Status); err != nil {
			return err
		}
	}

	updated, err := statsvc.UpdateDefinition(c.Request.Context(), a.ID, definitionID, update)
	if err != nil {
		return err
	}

	c.JSON(http.StatusOK, updated)
	return nil
}

func deleteStatDefinitionHandler(c *gin.Context) *errs.Error {
	a, err := managedApp(c, true)
	if err != nil {
		return err
	}
	definitionID, err := httpx.ParseID(c, "statID", "统计项")
	if err != nil {
		return err
	}

	if err := statsvc.DeleteDefinition(c.Request.Context(), a.ID, definitionID, c.Query("confirm_key")); err != nil {
		return err
	}

	httpx.RespondOK(c)
	return nil
}

func reorderStatDefinitionsHandler(c *gin.Context) *errs.Error {
	var req reorderStatDefinitionsRequest
	if err := httpx.BindJSON(c, &req); err != nil {
		return err
	}
	if len(req.DefinitionIDs) == 0 {
		return errs.BadRequestError().AppendDetails("未提供统计项顺序")
	}

	a, err := managedApp(c, true)
	if err != nil {
		return err
	}

	if err := statsvc.ReorderDefinitions(c.Request.Context(), a.ID, req.DefinitionIDs); err != nil {
		return err
	}

	definitions, err := statsvc.ListDefinitions(c.Request.Context(), a.ID)
	if err != nil {
		return err
	}
	c.JSON(http.StatusOK, gin.H{
		"count":       len(definitions),
		"definitions": definitions,
	})
	return nil
}
