package buildsandbox

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/distribution/reference"
	"github.com/google/uuid"
)

const (
	MaxSourceArchiveBytes int64 = 50 << 20
	MaxBuildLogBytes            = 64 << 10
)

var sha256Digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type Quotas struct {
	VCPUs     int
	MemoryMiB int
	DiskMiB   int
	Timeout   time.Duration
	Network   string
}

func DefaultQuotas() Quotas {
	return Quotas{
		VCPUs:     2,
		MemoryMiB: 2048,
		DiskMiB:   4096,
		Timeout:   15 * time.Minute,
		Network:   "none",
	}
}

func (q Quotas) Validate() error {
	if q.VCPUs < 1 || q.VCPUs > 4 {
		return errors.New("build vCPU quota must be between 1 and 4")
	}
	if q.MemoryMiB < 512 || q.MemoryMiB > 8192 {
		return errors.New("build memory quota must be between 512 and 8192 MiB")
	}
	if q.DiskMiB < 512 || q.DiskMiB > 16384 {
		return errors.New("build disk quota must be between 512 and 16384 MiB")
	}
	if q.Timeout < time.Minute || q.Timeout > time.Hour {
		return errors.New("build timeout must be between 1 minute and 1 hour")
	}
	if q.Network != "none" {
		return errors.New("build network policy must be none")
	}
	return nil
}

type BuildRequest struct {
	DeploymentID  uuid.UUID
	TenantID      uuid.UUID
	ApplicationID uuid.UUID
	ArtifactID    uuid.UUID
	ImageName     string
	SourceBytes   int64
}

func (r BuildRequest) Validate(registryHost, repositoryPrefix string, quotas Quotas) error {
	if r.DeploymentID == uuid.Nil || r.TenantID == uuid.Nil ||
		r.ApplicationID == uuid.Nil || r.ArtifactID == uuid.Nil {
		return errors.New("build request contains an invalid identifier")
	}
	if r.SourceBytes < 1 || r.SourceBytes > MaxSourceArchiveBytes {
		return errors.New("source archive exceeds the 50 MiB build limit")
	}
	if err := quotas.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(registryHost) != registryHost || registryHost == "" ||
		strings.ContainsAny(registryHost, "/:@") {
		return errors.New("invalid private registry host")
	}
	if strings.Trim(repositoryPrefix, "/") != repositoryPrefix ||
		repositoryPrefix == "" || strings.Contains(repositoryPrefix, "..") {
		return errors.New("invalid private registry repository prefix")
	}
	named, err := reference.ParseNormalizedNamed(r.ImageName)
	if err != nil {
		return fmt.Errorf("invalid build image reference: %w", err)
	}
	if reference.Domain(named) != registryHost {
		return errors.New("build image must use the configured private registry")
	}
	repository := reference.Path(named)
	if repository != repositoryPrefix && !strings.HasPrefix(repository, repositoryPrefix+"/") {
		return errors.New("build image is outside the configured repository prefix")
	}
	if _, tagged := named.(reference.NamedTagged); !tagged {
		return errors.New("build image must have an explicit tag")
	}
	return nil
}

type BuildResult struct {
	ImageRef string
	Digest   string
	Log      string
}

func (r BuildResult) Validate(expectedImageRef string) error {
	if r.ImageRef != expectedImageRef {
		return errors.New("sandbox returned an unexpected image reference")
	}
	if !sha256Digest.MatchString(r.Digest) {
		return errors.New("sandbox returned an invalid image digest")
	}
	if len(r.Log) > MaxBuildLogBytes {
		return errors.New("sandbox build log exceeds 64 KiB limit")
	}
	return nil
}
