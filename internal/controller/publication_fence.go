package controller

import (
	"errors"
	"fmt"
	"regexp"
)

var ErrPublicationFence = errors.New("publication writer fence does not match the independently approved ConfigMap UID and writer identity")

var fenceToken = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)

// PublicationFence limits a cooperating writer to one operator-approved
// assignment on one existing ConfigMap. The update must also carry the exact
// resourceVersion read with this identity. The fence is not authorization for
// API credentials, and does not survive a stale Kubernetes datastore restore.
type PublicationFence struct {
	Writer string
	UID    string
}

func (f PublicationFence) required() bool { return f.Writer != "" || f.UID != "" }

func (f PublicationFence) Validate() error {
	if f.required() && (!fenceToken.MatchString(f.Writer) || !fenceToken.MatchString(f.UID)) {
		return fmt.Errorf("%w: supply both UID and unique writer identity", ErrPublicationFence)
	}
	return nil
}

func (f PublicationFence) check(cm *ConfigMap) error {
	if err := f.Validate(); err != nil {
		return err
	}
	writer, marked := cm.Metadata.Annotations[AnnotationWriter]
	if f.required() {
		if !marked || writer != f.Writer || cm.Metadata.UID != f.UID || cm.Metadata.ResourceVersion == "" {
			return ErrPublicationFence
		}
	} else if marked {
		return ErrPublicationFence
	}
	return nil
}
