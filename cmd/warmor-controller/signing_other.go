//go:build !linux

package main

import (
	"context"
	"errors"

	"github.com/yasindce1998/warmor/internal/controller"
)

func configureSigning(*controller.Controller, controller.Options) (func(), error) {
	return nil, errors.New("signed controller publications require Linux")
}

func repairPublication(context.Context, *controller.Controller, controller.Options) error {
	return errors.New("signed controller publication repair requires Linux")
}
