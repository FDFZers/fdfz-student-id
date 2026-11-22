//go:generate go tool go-enum --names --values --marshal --sql
package model

import (
	"time"

	"github.com/guregu/null/v6"
)

// StatValueType 统计值类型：integer 整数、decimal 小数、duration 时长（秒）、percent 百分比（0..100）。
// ENUM(integer, decimal, duration, percent)
type StatValueType string

// StatStatus 统计项状态：active 正常、archived 已归档（不展示、不可写入）。
// ENUM(active, archived)
type StatStatus string

// StatDefinition 是应用定义的统计项，对应 stat_definitions 表。
// Key 在应用内唯一且创建后不可修改；ValueType 在已有统计数据后不可修改。
type StatDefinition struct {
	ID    int64 `json:"id" db:"id"`
	AppID int64 `json:"app_id" db:"app_id"`

	Key         string `json:"key" db:"key"`                 // 应用内稳定标识
	Name        string `json:"name" db:"name"`               // 展示名称
	Description string `json:"description" db:"description"` // 展示说明，纯文本
	Icon        string `json:"icon" db:"icon"`               // Lucide 图标名，可空
	Unit        string `json:"unit" db:"unit"`               // 单位，可空

	ValueType StatValueType `json:"value_type" db:"value_type"`
	Decimals  int16         `json:"decimals" db:"decimals"` // decimal 的展示小数位

	SortOrder         int32      `json:"sort_order" db:"sort_order"`
	DefaultVisibility Visibility `json:"default_visibility" db:"default_visibility"`
	UserConfigurable  bool       `json:"user_configurable" db:"user_configurable"`
	AllowPin          bool       `json:"allow_pin" db:"allow_pin"`
	Status            StatStatus `json:"status" db:"status"`
	CreatedBy         null.Int64 `json:"created_by" db:"created_by"`
	CreatedAt         time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at" db:"updated_at"`
	DeletedAt         null.Time  `json:"deleted_at" db:"deleted_at"`
}

// StatValue 是用户统计项的当前值，对应 stat_values 表；Value 在读取时由 NUMERIC 转为 float64。
type StatValue struct {
	UserID         int64      `json:"user_id" db:"user_id"`
	DefinitionID   int64      `json:"definition_id" db:"definition_id"`
	Value          float64    `json:"value" db:"value"`
	UpdatedByAppID null.Int64 `json:"updated_by_app_id" db:"updated_by_app_id"`
	CreatedAt      time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at" db:"updated_at"`
}

// UserStatSetting 是用户对统计项的展示设置，对应 user_stat_settings 表。
// Visibility 为 NULL 表示沿用统计定义的默认可见性。
type UserStatSetting struct {
	UserID       int64       `json:"user_id" db:"user_id"`
	DefinitionID int64       `json:"definition_id" db:"definition_id"`
	Visibility   null.String `json:"visibility" db:"visibility"`
	Pinned       bool        `json:"pinned" db:"pinned"`
	PinPosition  null.Int    `json:"pin_position" db:"pin_position"`
	CreatedAt    time.Time   `json:"created_at" db:"created_at"`
	UpdatedAt    time.Time   `json:"updated_at" db:"updated_at"`
}
