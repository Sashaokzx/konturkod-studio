package config

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
)

const (
	EnvDevelopment = "development"
	EnvProduction  = "production"

	DefaultAddr        = "127.0.0.1:8080"
	DefaultDataFile    = "data/store.json"
	DefaultAdminUser   = "admin"
	DefaultAdminPath   = "/ops-9c4e7a2b8f1d"
	DefaultPBKDF2Iters = 600000
	MinDevPBKDF2Iters  = 10000
	MinProdPBKDF2Iters = 600000
	MaxPBKDF2Iters     = 5000000
	MinProdPassLen     = 12
	MinSecretBytes     = 32
	DevGenPassLen      = 20
)

// Config holds runtime configuration loaded from environment variables.
type Config struct {
	Env                       string
	Addr                      string
	DataFile                  string
	AdminUser                 string
	AdminPath                 string
	AdminPassword             string
	AdminPasswordHash         string
	AdminTOTPSecret           string
	DevGeneratedAdminPassword string
	SessionSecret             []byte
	SealKey                   [32]byte
	CookieSecure              bool
	PBKDF2Iters               int
}

// LogValue implements slog.LogValuer so secrets are never leaked in structured logs.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("env", c.Env),
		slog.String("addr", c.Addr),
		slog.String("data_file", c.DataFile),
		slog.String("admin_user", c.AdminUser),
		slog.Bool("has_custom_admin_path", c.AdminPath != DefaultAdminPath),
		slog.Bool("has_admin_password", c.AdminPassword != ""),
		slog.Bool("has_admin_password_hash", c.AdminPasswordHash != ""),
		slog.Bool("has_admin_totp", c.AdminTOTPSecret != ""),
		slog.Bool("dev_generated_password", c.DevGeneratedAdminPassword != ""),
		slog.Bool("cookie_secure", c.CookieSecure),
		slog.Int("pbkdf2_iters", c.PBKDF2Iters),
	)
}

// IsProduction reports whether the server is running in production mode.
func (c Config) IsProduction() bool {
	return c.Env == EnvProduction
}

// Load reads configuration from process environment variables and validates fail-closed invariants.
func Load() (Config, error) {
	return LoadFromLookup(os.LookupEnv)
}

// LoadFromLookup reads configuration from a provided lookup function (for deterministic testing).
func LoadFromLookup(lookup func(string) (string, bool)) (Config, error) {
	env := EnvDevelopment
	if raw, ok := lookup("ROASTCRAFT_ENV"); ok && strings.TrimSpace(raw) != "" {
		env = strings.ToLower(strings.TrimSpace(raw))
	}
	if env != EnvDevelopment && env != EnvProduction {
		return Config{}, fmt.Errorf("invalid ROASTCRAFT_ENV %q: must be %q or %q", env, EnvDevelopment, EnvProduction)
	}

	addr := DefaultAddr
	if raw, ok := lookup("ROASTCRAFT_ADDR"); ok && strings.TrimSpace(raw) != "" {
		addr = strings.TrimSpace(raw)
	}

	dataFile := DefaultDataFile
	if raw, ok := lookup("ROASTCRAFT_DATA_FILE"); ok && strings.TrimSpace(raw) != "" {
		dataFile = strings.TrimSpace(raw)
	}

	adminUser := DefaultAdminUser
	if raw, ok := lookup("ROASTCRAFT_ADMIN_USER"); ok && strings.TrimSpace(raw) != "" {
		adminUser = strings.TrimSpace(raw)
	}
	if len(adminUser) < 2 || len(adminUser) > 64 {
		return Config{}, errors.New("ROASTCRAFT_ADMIN_USER must be between 2 and 64 characters")
	}

	adminPath := DefaultAdminPath
	if raw, ok := lookup("ROASTCRAFT_ADMIN_PATH"); ok && strings.TrimSpace(raw) != "" {
		normalized, err := validateAdminPath(strings.TrimSpace(raw))
		if err != nil {
			return Config{}, err
		}
		adminPath = normalized
	}

	adminPass, _ := lookup("ROASTCRAFT_ADMIN_PASSWORD")
	adminPassHash, _ := lookup("ROASTCRAFT_ADMIN_PASSWORD_HASH")
	adminPassHash = strings.TrimSpace(adminPassHash)
	adminTOTPSecret, _ := lookup("ROASTCRAFT_ADMIN_TOTP_SECRET")
	adminTOTPSecret = strings.TrimSpace(adminTOTPSecret)

	var devGeneratedPass string
	if env == EnvProduction {
		if adminPassHash == "" && len(adminPass) < MinProdPassLen {
			return Config{}, fmt.Errorf("production requires ROASTCRAFT_ADMIN_PASSWORD_HASH or ROASTCRAFT_ADMIN_PASSWORD (>= %d chars)", MinProdPassLen)
		}
		if adminPassHash != "" {
			if err := validateAdminPasswordHash(adminPassHash, MinProdPBKDF2Iters); err != nil {
				return Config{}, fmt.Errorf("invalid ROASTCRAFT_ADMIN_PASSWORD_HASH for production: %w", err)
			}
		}
	} else {
		if adminPassHash != "" {
			if err := validateAdminPasswordHash(adminPassHash, MinDevPBKDF2Iters); err != nil {
				return Config{}, fmt.Errorf("invalid ROASTCRAFT_ADMIN_PASSWORD_HASH: %w", err)
			}
		}
		if adminPassHash == "" && adminPass == "" {
			gen, err := generateRandomPassword(DevGenPassLen)
			if err != nil {
				return Config{}, fmt.Errorf("generate development admin password: %w", err)
			}
			adminPass = gen
			devGeneratedPass = gen
		}
	}

	cookieSecure := env == EnvProduction
	if raw, ok := lookup("ROASTCRAFT_COOKIE_SECURE"); ok && strings.TrimSpace(raw) != "" {
		parsed, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			return Config{}, fmt.Errorf("invalid ROASTCRAFT_COOKIE_SECURE %q: %w", raw, err)
		}
		cookieSecure = parsed
	}

	pbkdf2Iters := DefaultPBKDF2Iters
	if raw, ok := lookup("ROASTCRAFT_PBKDF2_ITERS"); ok && strings.TrimSpace(raw) != "" {
		parsed, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			return Config{}, fmt.Errorf("invalid ROASTCRAFT_PBKDF2_ITERS %q: %w", raw, err)
		}
		pbkdf2Iters = parsed
	}
	if env == EnvProduction && pbkdf2Iters < MinProdPBKDF2Iters {
		return Config{}, fmt.Errorf("ROASTCRAFT_PBKDF2_ITERS must be >= %d in production", MinProdPBKDF2Iters)
	}
	if pbkdf2Iters < MinDevPBKDF2Iters {
		return Config{}, fmt.Errorf("ROASTCRAFT_PBKDF2_ITERS must be >= %d", MinDevPBKDF2Iters)
	}

	var sessionSecret []byte
	rawSecret, hasSecret := lookup("ROASTCRAFT_SESSION_SECRET")
	if hasSecret && rawSecret != "" {
		if len(rawSecret) < MinSecretBytes {
			return Config{}, fmt.Errorf("ROASTCRAFT_SESSION_SECRET must be at least %d bytes", MinSecretBytes)
		}
		sessionSecret = []byte(rawSecret)
	} else {
		if env == EnvProduction {
			return Config{}, fmt.Errorf("ROASTCRAFT_SESSION_SECRET is required (>= %d bytes) in production", MinSecretBytes)
		}
		buf := make([]byte, MinSecretBytes)
		if _, err := rand.Read(buf); err != nil {
			return Config{}, fmt.Errorf("generate development session secret: %w", err)
		}
		sessionSecret = []byte(hex.EncodeToString(buf))
	}

	sealKey := deriveSealKey(sessionSecret)

	return Config{
		Env:                       env,
		Addr:                      addr,
		DataFile:                  dataFile,
		AdminUser:                 adminUser,
		AdminPath:                 adminPath,
		AdminPassword:             adminPass,
		AdminPasswordHash:         adminPassHash,
		AdminTOTPSecret:           adminTOTPSecret,
		DevGeneratedAdminPassword: devGeneratedPass,
		SessionSecret:             sessionSecret,
		SealKey:                   sealKey,
		CookieSecure:              cookieSecure,
		PBKDF2Iters:               pbkdf2Iters,
	}, nil
}

func deriveSealKey(sessionSecret []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("roastcraft:seal-key:v1:"))
	h.Write(sessionSecret)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func validateAdminPath(raw string) (string, error) {
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	raw = strings.TrimRight(raw, "/")
	if len(raw) < 8 || len(raw) > 64 {
		return "", errors.New("ROASTCRAFT_ADMIN_PATH must be between 8 and 64 characters (e.g. /ops-9c4e7a2b8f1d)")
	}
	seg := raw[1:]
	if strings.Contains(seg, "/") {
		return "", errors.New("ROASTCRAFT_ADMIN_PATH must be a single URL segment without nested slashes")
	}
	for _, r := range seg {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return "", errors.New("ROASTCRAFT_ADMIN_PATH may contain only letters, digits, '-' and '_'")
		}
	}
	lower := strings.ToLower(seg)
	switch lower {
	case "admin", "api", "static", "cart", "checkout", "products", "orders", "healthz", "login":
		return "", fmt.Errorf("ROASTCRAFT_ADMIN_PATH cannot use reserved or predictable path %q", raw)
	}
	return raw, nil
}

func validateAdminPasswordHash(encoded string, minIters int) error {
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "" || parts[1] != "pbkdf2-sha256" {
		return errors.New("must be PHC $pbkdf2-sha256$i=<iters>$<salt>$<hash>")
	}
	if !strings.HasPrefix(parts[2], "i=") {
		return errors.New("missing iteration parameter")
	}
	iters, err := strconv.Atoi(strings.TrimPrefix(parts[2], "i="))
	if err != nil || iters < minIters || iters > MaxPBKDF2Iters {
		return fmt.Errorf("iteration count must be between %d and %d", minIters, MaxPBKDF2Iters)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) < 8 || len(salt) > 128 {
		return errors.New("invalid base64 salt")
	}
	hash, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(hash) != 32 {
		return errors.New("invalid base64 hash digest")
	}
	return nil
}

func generateRandomPassword(length int) (string, error) {
	const charset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+"
	out := make([]byte, length)
	buf := make([]byte, length)
	for i := 0; i < length; {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			// Rejection sampling to avoid modulo bias (256 / 69 = 3, limit = 207).
			const limit = (256 / len(charset)) * len(charset)
			if int(b) >= limit {
				continue
			}
			out[i] = charset[int(b)%len(charset)]
			i++
			if i == length {
				break
			}
		}
	}
	return string(out), nil
}
