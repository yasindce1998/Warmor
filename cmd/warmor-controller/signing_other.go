//go:build !linux

package main

import (
	"errors"

	"github.com/yasindce1998/warmor/internal/controller"
)

func configureSigning(*controller.Controller, controller.Options) (func(), error) {
	return nil, errors.New("signed controller publications require Linux")
}
