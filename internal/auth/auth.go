package auth

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	UserID      string   `json:"uid"`
	OrgID       string   `json:"oid"`
	SessionID   string   `json:"sid,omitempty"`
	Role        string   `json:"role"`
	Permissions []string `json:"permissions"`
	jwt.RegisteredClaims
}

func Sign(secret, userID, orgID, role string, permissions []string, ttl time.Duration) (string, error) {
	return sign(secret, userID, orgID, "", role, permissions, ttl)
}

func SignForSession(secret, userID, orgID, sessionID, role string, permissions []string, ttl time.Duration) (string, error) {
	if sessionID == "" {
		return "", errors.New("session ID is required")
	}
	return sign(secret, userID, orgID, sessionID, role, permissions, ttl)
}

func sign(secret, userID, orgID, sessionID, role string, permissions []string, ttl time.Duration) (string, error) {
	claims := Claims{
		UserID:      userID,
		OrgID:       orgID,
		SessionID:   sessionID,
		Role:        role,
		Permissions: permissions,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(ttl)),
			Issuer:    "infrapilot",
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(secret))
}

func Verify(tokenString, secret string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodHS256 {
			return nil, errors.New("unexpected JWT signing method")
		}
		return []byte(secret), nil
	})
	if err != nil {
		return nil, err
	}
	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid JWT")
	}
	return claims, nil
}
