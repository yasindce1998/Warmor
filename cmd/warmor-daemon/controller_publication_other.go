//go:build !linux

package main

import (
	"context"
	"errors"

	"github.com/yasindce1998/warmor/internal/enforcer"
	"github.com/yasindce1998/warmor/internal/nodereceipt"
)

type controllerPublicationManager struct{}

var errControllerPublicationPlatform = errors.New("signed controller publications require Linux")

func enrollControllerPublication() error { return errControllerPublicationPlatform }

func openControllerPublication() (*controllerPublicationManager, error) {
	return nil, errControllerPublicationPlatform
}

func (*controllerPublicationManager) close() {}

func (*controllerPublicationManager) initialize(context.Context, *enforcer.Options) (*enforcer.Enforcer, error) {
	return nil, errControllerPublicationPlatform
}

func (*controllerPublicationManager) start(*enforcer.Enforcer) error {
	return errControllerPublicationPlatform
}

func (*controllerPublicationManager) receipt(*enforcer.Enforcer) func() (nodereceipt.Manifest, nodereceipt.Activation, error) {
	return func() (nodereceipt.Manifest, nodereceipt.Activation, error) {
		return nodereceipt.Manifest{}, nodereceipt.Activation{}, errControllerPublicationPlatform
	}
}

func (*controllerPublicationManager) watch(context.Context, *enforcer.Enforcer) (<-chan error, func()) {
	return nil, func() {}
}
