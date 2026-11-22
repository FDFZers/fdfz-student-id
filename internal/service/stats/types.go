package stats

import (
	"time"

	"fdfz-student-id/internal/model"
)

// PinLimit 是每个用户最多可置顶的统计项数量，与数据库 pin_position 0..5 约束一致。
const PinLimit = 6

const (
	MaxDefinitionsPerApp = 200 // 单个应用允许定义的统计项数量
	MaxValuesPerRequest  = 50  // 单次应用写入允许的统计值数量
	MaxKeysPerClear      = 200 // 单次应用清除允许的 key 数量
	MaxValue             = 1e15
)

// StatApp 是统计项所属应用的展示摘要。
type StatApp struct {
	ID        int64  `json:"id"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	IconURL   string `json:"icon_url"`
}

// UserStat 是用户主页统计页中的一条数据。
// Pinned/PinPosition 仅本人视图返回；他人视图不暴露置顶设置。
type UserStat struct {
	DefinitionID int64               `json:"definition_id"`
	Key          string              `json:"key"`
	Name         string              `json:"name"`
	Description  string              `json:"description"`
	Icon         string              `json:"icon"`
	Unit         string              `json:"unit"`
	ValueType    model.StatValueType `json:"value_type"`
	Decimals     int16               `json:"decimals"`

	Value            float64          `json:"value"`
	Visibility       model.Visibility `json:"visibility"`
	VisibilitySource string           `json:"visibility_source"` // user / definition
	UserConfigurable bool             `json:"user_configurable"`
	AllowPin         bool             `json:"allow_pin"`

	Pinned      *bool  `json:"pinned,omitempty"`
	PinPosition *int16 `json:"pin_position,omitempty"`

	UpdatedAt time.Time `json:"updated_at"`
	App       StatApp   `json:"app"`
}

// ValueUser 是管理侧查看原始值时的用户摘要。
type ValueUser struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Nickname string `json:"nickname"`
}

// ValueRow 是管理侧查看原始统计值的一行。
type ValueRow struct {
	DefinitionID int64               `json:"definition_id"`
	Key          string              `json:"key"`
	Name         string              `json:"name"`
	Unit         string              `json:"unit"`
	ValueType    model.StatValueType `json:"value_type"`
	Decimals     int16               `json:"decimals"`
	Status       model.StatStatus    `json:"status"`

	Value          float64   `json:"value"`
	UpdatedByAppID *int64    `json:"updated_by_app_id"`
	UpdatedAt      time.Time `json:"updated_at"`

	App  StatApp    `json:"app"`
	User *ValueUser `json:"user,omitempty"`
}

// VisibilityInfo 是管理侧查看某个用户某个统计项可见性设置的结果。
type VisibilityInfo struct {
	UserID            int64            `json:"user_id"`
	DefinitionID      int64            `json:"definition_id"`
	AppID             int64            `json:"app_id"`
	Visibility        model.Visibility `json:"visibility"`
	Source            string           `json:"source"` // user / definition
	DefinitionDefault model.Visibility `json:"definition_default"`
	UserConfigurable  bool             `json:"user_configurable"`
}

// ValueInput 是应用写入单个统计值的输入。
type ValueInput struct {
	Key   string
	Op    string // set（默认）或 increment
	Value float64
}

// ValueResult 是应用写入后的结果，PreviousValue 为写入前的值（无历史值时为 0）。
type ValueResult struct {
	DefinitionID  int64     `json:"definition_id"`
	Key           string    `json:"key"`
	Value         float64   `json:"value"`
	PreviousValue float64   `json:"previous_value"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// DefinitionUpdate 是管理侧修改统计定义时的可选字段；nil 表示不修改。
type DefinitionUpdate struct {
	Name              *string
	Description       *string
	Icon              *string
	Unit              *string
	ValueType         *model.StatValueType
	Decimals          *int16
	SortOrder         *int32
	DefaultVisibility *model.Visibility
	UserConfigurable  *bool
	AllowPin          *bool
	Status            *model.StatStatus
}
