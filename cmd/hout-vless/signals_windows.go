//go:build windows

package main

import (
	"os"
	"os/signal"
)

func watchSignals(_ func()) <-chan os.Signal {
	stopCh := make(chan os.Signal, 2)
	signal.Notify(stopCh, os.Interrupt)
	return stopCh
}
