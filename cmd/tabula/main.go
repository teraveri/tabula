// Tabula serves the upstream provisioning and CoSERV APIs.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	service "github.com/jandigitrust/tabula"
	"github.com/spf13/viper"
	upstreamlog "github.com/veraison/services/log"
)

func run() error {
	path := flag.String("config", "", "service configuration JSON")
	flag.Parse()
	if *path == "" {
		return fmt.Errorf("--config required")
	}
	syscall.Umask(0077)
	cfg, err := service.LoadConfig(*path)
	if err != nil {
		return err
	}
	e, err := service.Open(context.Background(), cfg)
	if err != nil {
		return err
	}
	defer e.Close()
	// Configure upstream logging once, at application startup, never per request.
	gin.SetMode(gin.ReleaseMode)
	gin.DefaultWriter = io.Discard
	gin.DefaultErrorWriter = io.Discard
	logging := viper.New()
	logging.Set("output-paths", []string{os.DevNull})
	logging.Set("err-output-paths", []string{os.DevNull})
	if err := upstreamlog.Init(logging, nil); err != nil {
		return fmt.Errorf("cannot initialize upstream logging")
	}
	handler := e.Handler()
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 64 * 1024, ErrorLog: log.New(io.Discard, "", 0), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"listen": listener.Addr().String(), "tls": cfg.TLSCertificate != ""})
	stopped := make(chan os.Signal, 1)
	signal.Notify(stopped, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(stopped)
	done := make(chan error, 1)
	go func() {
		if cfg.TLSCertificate != "" {
			done <- server.ServeTLS(listener, cfg.TLSCertificate, cfg.TLSKey)
		} else {
			done <- server.Serve(listener)
		}
	}()
	select {
	case err := <-done:
		if err != http.ErrServerClosed {
			return err
		}
	case <-stopped:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(ctx)
	}
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "tabula:", err)
		os.Exit(1)
	}
}
