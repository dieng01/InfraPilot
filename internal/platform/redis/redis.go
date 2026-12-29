package redis

import (
	"github.com/redis/go-redis/v9"
)

func New(url string) *redis.Client {
	options, err := redis.ParseURL(url)
	if err != nil {
		options = &redis.Options{Addr: "redis:6379"}
	}
	return redis.NewClient(options)
}
