package authgate

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"netedgemanager/internal/forward"
)

const (
	MethodUnconfigured = "unconfigured"
	MethodPassword     = "password"
	MethodBark         = "bark"
	MethodMulti        = "multi"
)

var ErrUserNotFound = errors.New("认证用户不存在")

// ValidationError 描述认证用户配置错误。
type ValidationError struct {
	Message string
}

func (err *ValidationError) Error() string {
	return err.Message
}

func userValidationError(format string, args ...any) error {
	return &ValidationError{Message: fmt.Sprintf(format, args...)}
}

// UserView 描述管理页面展示的认证用户。
type UserView struct {
	ID              int       `json:"id"`
	Username        string    `json:"username"`
	PasswordEnabled bool      `json:"password_enabled"`
	BarkEnabled     bool      `json:"bark_enabled"`
	BarkURL         string    `json:"bark_url,omitempty"`
	TokenTTLSeconds int       `json:"token_ttl_seconds"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// UserInput 描述新增认证用户时提交的字段。
type UserInput struct {
	Username string `json:"username"`
}

// UserPatch 描述修改认证用户时提交的字段。
type UserPatch struct {
	Username        *string `json:"username"`
	PasswordEnabled *bool   `json:"password_enabled"`
	BarkEnabled     *bool   `json:"bark_enabled"`
	Password        *string `json:"password"`
	BarkURL         *string `json:"bark_url"`
	TokenTTLSeconds *int    `json:"token_ttl_seconds"`
}

// Empty 返回本次修改是否没有任何字段。
func (patch UserPatch) Empty() bool {
	return patch.Username == nil &&
		patch.PasswordEnabled == nil &&
		patch.BarkEnabled == nil &&
		patch.Password == nil &&
		patch.BarkURL == nil &&
		patch.TokenTTLSeconds == nil
}

type authUser struct {
	ID              int
	Username        string
	UsernameKey     string
	PasswordHash    string
	BarkURL         string
	TokenTTLSeconds int
	TokenVersion    int
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

func (user authUser) view() UserView {
	view := UserView{
		ID:              user.ID,
		Username:        user.Username,
		PasswordEnabled: user.PasswordHash != "",
		BarkEnabled:     user.BarkURL != "",
		TokenTTLSeconds: user.TokenTTLSeconds,
		CreatedAt:       user.CreatedAt,
		UpdatedAt:       user.UpdatedAt,
	}
	if user.BarkURL != "" {
		view.BarkURL = user.BarkURL
	}
	return view
}

func userMethodValue(user authUser) string {
	passwordEnabled := user.PasswordHash != ""
	barkEnabled := user.BarkURL != ""
	switch {
	case passwordEnabled && barkEnabled:
		return MethodMulti
	case passwordEnabled:
		return MethodPassword
	case barkEnabled:
		return MethodBark
	default:
		return MethodUnconfigured
	}
}

func ensureAuthUsersSchema(database *sql.DB) error {
	_, err := database.Exec(`CREATE TABLE IF NOT EXISTS access_auth_users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT NOT NULL,
		username_key TEXT NOT NULL UNIQUE,
		method TEXT NOT NULL,
		password_hash TEXT NOT NULL DEFAULT '',
		bark_url TEXT NOT NULL DEFAULT '',
		token_ttl_seconds INTEGER NOT NULL DEFAULT 43200,
		token_version INTEGER NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`)
	if err != nil {
		return fmt.Errorf("初始化认证用户表: %w", err)
	}
	rows, err := database.Query(`PRAGMA table_info(access_auth_users)`)
	if err != nil {
		return fmt.Errorf("检查认证用户表结构: %w", err)
	}
	hasTokenTTL := false
	for rows.Next() {
		var cid int
		var name string
		var columnType string
		var notNull int
		var defaultValue sql.NullString
		var primaryKey int
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return fmt.Errorf("读取认证用户表结构: %w", err)
		}
		if name == "token_ttl_seconds" {
			hasTokenTTL = true
		}
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("关闭认证用户表结构查询: %w", err)
	}
	if !hasTokenTTL {
		if _, err := database.Exec(
			`ALTER TABLE access_auth_users
			 ADD COLUMN token_ttl_seconds INTEGER NOT NULL DEFAULT 43200`,
		); err != nil {
			return fmt.Errorf("补充认证用户 Token 有效期字段: %w", err)
		}
	}
	return nil
}

func loadAuthUsers(database *sql.DB) (map[int]*authUser, map[string]int, error) {
	rows, err := database.Query(
		`SELECT id, username, username_key, password_hash, bark_url,
		        token_ttl_seconds, token_version, created_at, updated_at
		 FROM access_auth_users ORDER BY id ASC`,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("读取认证用户: %w", err)
	}
	defer rows.Close()

	users := make(map[int]*authUser)
	usernameIDs := make(map[string]int)
	for rows.Next() {
		var user authUser
		var createdAt int64
		var updatedAt int64
		if err := rows.Scan(
			&user.ID,
			&user.Username,
			&user.UsernameKey,
			&user.PasswordHash,
			&user.BarkURL,
			&user.TokenTTLSeconds,
			&user.TokenVersion,
			&createdAt,
			&updatedAt,
		); err != nil {
			return nil, nil, fmt.Errorf("读取认证用户行: %w", err)
		}
		if err := validateStoredUser(&user); err != nil {
			return nil, nil, fmt.Errorf("认证用户 %d 无效: %w", user.ID, err)
		}
		user.CreatedAt = time.Unix(createdAt, 0)
		user.UpdatedAt = time.Unix(updatedAt, 0)
		users[user.ID] = &user
		usernameIDs[user.UsernameKey] = user.ID
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("遍历认证用户: %w", err)
	}
	return users, usernameIDs, nil
}

func validateStoredUser(user *authUser) error {
	username, _, err := normalizeUsername(user.Username)
	if err != nil {
		return err
	}
	user.Username = username
	user.UsernameKey = strings.ToLower(username)
	if user.PasswordHash != "" {
		if !forward.IsValidAdminPasswordHash(user.PasswordHash) {
			return errors.New("密码哈希无效")
		}
	}
	if user.BarkURL != "" {
		barkURL, err := normalizeBarkURL(user.BarkURL)
		if err != nil {
			return err
		}
		user.BarkURL = barkURL
	}
	if user.TokenVersion < 1 {
		return errors.New("Token 版本无效")
	}
	if user.TokenTTLSeconds < MinTokenTTLSeconds || user.TokenTTLSeconds > MaxTokenTTLSeconds {
		return errors.New("Token 有效期无效")
	}
	return nil
}

// ListUsers 返回全部认证用户。
func (manager *Manager) ListUsers() []UserView {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	ids := make([]int, 0, len(manager.users))
	for id := range manager.users {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	users := make([]UserView, 0, len(ids))
	for _, id := range ids {
		users = append(users, manager.users[id].view())
	}
	return users
}

// CreateUser 新增认证用户。
func (manager *Manager) CreateUser(input UserInput) (UserView, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()

	username, usernameKey, err := normalizeUsername(input.Username)
	if err != nil {
		return UserView{}, err
	}
	if _, exists := manager.usernameIDs[usernameKey]; exists {
		return UserView{}, userValidationError("用户名 %s 已存在", username)
	}
	user := &authUser{
		Username:        username,
		UsernameKey:     usernameKey,
		TokenTTLSeconds: DefaultTokenTTLSeconds,
		TokenVersion:    1,
	}
	now := manager.nowTime()
	user.CreatedAt = now
	user.UpdatedAt = now

	result, err := manager.database.Exec(
		`INSERT INTO access_auth_users (
			username, username_key, method, password_hash, bark_url,
			token_ttl_seconds, token_version, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		user.Username,
		user.UsernameKey,
		userMethodValue(*user),
		user.PasswordHash,
		user.BarkURL,
		user.TokenTTLSeconds,
		user.TokenVersion,
		now.Unix(),
		now.Unix(),
	)
	if err != nil {
		return UserView{}, fmt.Errorf("保存认证用户: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return UserView{}, fmt.Errorf("读取认证用户 ID: %w", err)
	}
	user.ID = int(id)
	manager.users[user.ID] = user
	manager.usernameIDs[user.UsernameKey] = user.ID
	return user.view(), nil
}

// UpdateUser 修改认证用户。
func (manager *Manager) UpdateUser(id int, patch UserPatch) (UserView, error) {
	if patch.Empty() {
		return UserView{}, userValidationError("至少需要提供一个要修改的字段")
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()

	current, exists := manager.users[id]
	if !exists {
		return UserView{}, ErrUserNotFound
	}
	next := *current
	if patch.Username != nil {
		username, usernameKey, err := normalizeUsername(*patch.Username)
		if err != nil {
			return UserView{}, err
		}
		if owner, exists := manager.usernameIDs[usernameKey]; exists && owner != id {
			return UserView{}, userValidationError("用户名 %s 已存在", username)
		}
		next.Username = username
		next.UsernameKey = usernameKey
	}
	passwordEnabled := current.PasswordHash != ""
	if patch.PasswordEnabled != nil {
		passwordEnabled = *patch.PasswordEnabled
	}
	barkEnabled := current.BarkURL != ""
	if patch.BarkEnabled != nil {
		barkEnabled = *patch.BarkEnabled
	}
	if patch.Password != nil && *patch.Password != "" {
		passwordHash, err := forward.HashAdminPassword(*patch.Password)
		if err != nil {
			return UserView{}, userValidationError("密码无效: %v", err)
		}
		next.PasswordHash = passwordHash
	}
	if patch.BarkURL != nil {
		if strings.TrimSpace(*patch.BarkURL) == "" {
			next.BarkURL = ""
		} else {
			barkURL, err := normalizeBarkURL(*patch.BarkURL)
			if err != nil {
				return UserView{}, err
			}
			next.BarkURL = barkURL
		}
	}
	if passwordEnabled && next.PasswordHash == "" {
		return UserView{}, userValidationError("启用密码认证需要设置密码")
	}
	if barkEnabled && next.BarkURL == "" {
		return UserView{}, userValidationError("启用 Bark 通知需要配置 Bark 地址")
	}
	if !passwordEnabled {
		next.PasswordHash = ""
	}
	if !barkEnabled {
		next.BarkURL = ""
	}
	if patch.TokenTTLSeconds != nil {
		if *patch.TokenTTLSeconds < MinTokenTTLSeconds ||
			*patch.TokenTTLSeconds > MaxTokenTTLSeconds {
			return UserView{}, userValidationError(
				"Token 有效期必须在 %d 到 %d 秒之间",
				MinTokenTTLSeconds,
				MaxTokenTTLSeconds,
			)
		}
		next.TokenTTLSeconds = *patch.TokenTTLSeconds
	}
	sameUsername := next.UsernameKey == current.UsernameKey
	samePassword := next.PasswordHash == current.PasswordHash
	sameBarkURL := next.BarkURL == current.BarkURL
	sameTokenTTL := next.TokenTTLSeconds == current.TokenTTLSeconds
	if sameUsername && samePassword && sameBarkURL && sameTokenTTL {
		return current.view(), nil
	}
	next.TokenVersion++
	next.UpdatedAt = manager.nowTime()
	if _, err := manager.database.Exec(
		`UPDATE access_auth_users SET
			username = ?, username_key = ?, method = ?, password_hash = ?,
			bark_url = ?, token_ttl_seconds = ?, token_version = ?, updated_at = ?
		 WHERE id = ?`,
		next.Username,
		next.UsernameKey,
		userMethodValue(next),
		next.PasswordHash,
		next.BarkURL,
		next.TokenTTLSeconds,
		next.TokenVersion,
		next.UpdatedAt.Unix(),
		id,
	); err != nil {
		return UserView{}, fmt.Errorf("更新认证用户: %w", err)
	}
	if next.UsernameKey != current.UsernameKey {
		delete(manager.usernameIDs, current.UsernameKey)
		manager.usernameIDs[next.UsernameKey] = id
	}
	manager.users[id] = &next
	delete(manager.otps, id)
	return next.view(), nil
}

// DeleteUser 删除认证用户。
func (manager *Manager) DeleteUser(id int) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	user, exists := manager.users[id]
	if !exists {
		return ErrUserNotFound
	}
	if _, err := manager.database.Exec(`DELETE FROM access_auth_users WHERE id = ?`, id); err != nil {
		return fmt.Errorf("删除认证用户: %w", err)
	}
	delete(manager.users, id)
	delete(manager.usernameIDs, user.UsernameKey)
	delete(manager.otps, id)
	return nil
}

func normalizeUsername(value string) (string, string, error) {
	username := strings.TrimSpace(value)
	if username == "" {
		return "", "", userValidationError("用户名不能为空")
	}
	if utf8.RuneCountInString(username) > 64 {
		return "", "", userValidationError("用户名不能超过 64 个字符")
	}
	for _, character := range username {
		if unicode.IsSpace(character) || unicode.IsControl(character) {
			return "", "", userValidationError("用户名不能包含空白或控制字符")
		}
	}
	return username, strings.ToLower(username), nil
}

func normalizeBarkURL(value string) (string, error) {
	raw := strings.TrimSpace(value)
	if raw == "" {
		return "", userValidationError("Bark 地址不能为空")
	}
	parsed, err := url.ParseRequestURI(raw)
	if err != nil ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Host == "" ||
		parsed.RawQuery != "" ||
		parsed.Fragment != "" ||
		parsed.User != nil {
		return "", userValidationError("Bark 地址应为不带查询参数和认证信息的 http/https 地址")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	return parsed.String(), nil
}

func (manager *Manager) findUserByUsernameLocked(username string) *authUser {
	_, usernameKey, err := normalizeUsername(username)
	if err != nil {
		return nil
	}
	id, exists := manager.usernameIDs[usernameKey]
	if !exists {
		return nil
	}
	return manager.users[id]
}
