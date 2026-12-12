//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func watchSignals(onReload func()) <-chan os.Signal {
	stopCh := make(chan os.Signal, 2)
	reloadCh := make(chan os.Signal, 2)

	signal.Notify(stopCh, syscall.SIGINT, syscall.SIGTERM)
	signal.Notify(reloadCh, syscall.SIGHUP)

	go func() {
		for range reloadCh {
			if onReload != nil {
				onReload()
			}
		}
	}()

	return stopCh
}
