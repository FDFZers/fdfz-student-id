package user

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"

	"fdfz-student-id/internal/errs"
	"fdfz-student-id/internal/model"
	"fdfz-student-id/internal/platform/db"
)

const listUserRemarksSQL = `
SELECT owner_user_id, target_user_id, remark, created_at, updated_at
FROM user_remarks
WHERE owner_user_id = $1
ORDER BY target_user_id
`

const getUserRemarkSQL = `
SELECT owner_user_id, target_user_id, remark, created_at, updated_at
FROM user_remarks
WHERE owner_user_id = $1 AND target_user_id = $2
`

const upsertUserRemarkSQL = `
INSERT INTO user_remarks (owner_user_id, target_user_id, remark)
VALUES ($1, $2, $3)
ON CONFLICT (owner_user_id, target_user_id) DO UPDATE
SET remark = EXCLUDED.remark
RETURNING owner_user_id, target_user_id, remark, created_at, updated_at
`

const deleteUserRemarkSQL = `
DELETE FROM user_remarks
WHERE owner_user_id = $1 AND target_user_id = $2
`

// validateRemarkPair 校验备注所有者与目标用户的 ID 组合。
func validateRemarkPair(ownerUserID, targetUserID int64) *errs.Error {
	if ownerUserID <= 0 || targetUserID <= 0 {
		return errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}
	if ownerUserID == targetUserID {
		return errs.BadRequestError().AppendDetails("不能给自己设置备注")
	}
	return nil
}

// ListRemarks 返回某用户为他人设置的全部备注名称，按目标用户 ID 升序。
func ListRemarks(ctx context.Context, ownerUserID int64) ([]*model.UserRemark, *errs.Error) {
	if ownerUserID <= 0 {
		return nil, errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}

	rows, err := db.R.Query(ctx, listUserRemarksSQL, ownerUserID)
	if err != nil {
		return nil, errs.CreatePGError(err, "备注", "Failed to list user remarks")
	}
	defer rows.Close()

	remarks := make([]*model.UserRemark, 0)
	for rows.Next() {
		var remark model.UserRemark
		if err := rows.Scan(&remark.OwnerUserID, &remark.TargetUserID, &remark.Remark, &remark.CreatedAt, &remark.UpdatedAt); err != nil {
			return nil, errs.CreatePGError(err, "备注", "Failed to scan user remark")
		}
		remarks = append(remarks, &remark)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.CreatePGError(err, "备注", "Failed to iterate user remarks")
	}
	return remarks, nil
}

// GetRemark 返回所有者对目标用户的备注；未设置时返回 (nil, nil)。
func GetRemark(ctx context.Context, ownerUserID, targetUserID int64) (*model.UserRemark, *errs.Error) {
	if ownerUserID <= 0 || targetUserID <= 0 {
		return nil, errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}

	var remark model.UserRemark
	err := db.R.QueryRow(ctx, getUserRemarkSQL, ownerUserID, targetUserID).
		Scan(&remark.OwnerUserID, &remark.TargetUserID, &remark.Remark, &remark.CreatedAt, &remark.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, errs.CreatePGError(err, "备注", "Failed to get user remark")
	}
	return &remark, nil
}

// SetRemark 设置或更新所有者对目标用户的备注名称；同一对用户只保留一条记录。
func SetRemark(ctx context.Context, ownerUserID, targetUserID int64, remark string) (*model.UserRemark, *errs.Error) {
	if err := validateRemarkPair(ownerUserID, targetUserID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(remark) == "" {
		return nil, errs.BadRequestError().AppendDetails("未提供备注名称")
	}

	var result model.UserRemark
	err := db.R.QueryRow(ctx, upsertUserRemarkSQL, ownerUserID, targetUserID, remark).
		Scan(&result.OwnerUserID, &result.TargetUserID, &result.Remark, &result.CreatedAt, &result.UpdatedAt)
	if err != nil {
		return nil, errs.CreatePGError(err, "备注", "Failed to set user remark")
	}
	return &result, nil
}

// DeleteRemark 删除所有者对目标用户的备注；未设置时视为成功（幂等）。
func DeleteRemark(ctx context.Context, ownerUserID, targetUserID int64) *errs.Error {
	if ownerUserID <= 0 || targetUserID <= 0 {
		return errs.BadRequestError().AppendDetails("用户 ID 格式错误")
	}
	if _, err := db.R.Exec(ctx, deleteUserRemarkSQL, ownerUserID, targetUserID); err != nil {
		return errs.CreatePGError(err, "备注", "Failed to delete user remark")
	}
	return nil
}
