package app

import (
	"time"

	"fdfz-student-id/internal/model"
)

// AppInfo 是应用对外的统一表示。
type AppInfo struct {
	ID                int64           `json:"id"`
	Namespace         string          `json:"namespace"`
	OwnerUserID       int64           `json:"owner_user_id"`
	Name              string          `json:"name"`
	Description       string          `json:"description"`
	HomepageURL       string          `json:"homepage_url"`
	ClientType        model.AppType   `json:"client_type"`
	RedirectURIs      []string        `json:"redirect_uris"`
	RequestedPerms    []string        `json:"requested_perms"`
	Status            model.AppStatus `json:"status"`
	HasSecret         bool            `json:"has_secret"`
	ExperienceEnabled bool            `json:"experience_enabled"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

func AppJSON(app *model.OAuthApp) *AppInfo {
	if app == nil {
		return nil
	}

	redirectURIs := app.RedirectURIs
	if redirectURIs == nil {
		redirectURIs = []string{}
	}
	requestedPerms := app.RequestedPerms
	if requestedPerms == nil {
		requestedPerms = []string{}
	}

	return &AppInfo{
		ID:                app.ID,
		Namespace:         app.Namespace,
		OwnerUserID:       app.OwnerUserID,
		Name:              app.Name,
		Description:       app.Description,
		HomepageURL:       app.HomepageURL,
		ClientType:        app.ClientType,
		RedirectURIs:      redirectURIs,
		RequestedPerms:    requestedPerms,
		Status:            app.Status,
		HasSecret:         app.SecretHash.Valid && app.SecretHash.String != "",
		ExperienceEnabled: app.ExperienceEnabled,
		CreatedAt:         app.CreatedAt,
		UpdatedAt:         app.UpdatedAt,
	}
}

func AppsJSON(apps []*model.OAuthApp) []*AppInfo {
	result := make([]*AppInfo, 0, len(apps))
	for _, app := range apps {
		result = append(result, AppJSON(app))
	}
	return result
}
