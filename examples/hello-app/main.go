package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	greeting := os.Getenv("APP_GREETING")
	if greeting == "" {
		greeting = "Hello from Nostreka Kottos"
	}
	overlay := os.Getenv("KOTTOS_OVERLAY")
	sessionID := os.Getenv("KOTTOS_SESSION_ID")
	volume := os.Getenv("KOTTOS_VOLUME")
	slot := os.Getenv("KOTTOS_SLOT")
	owner := os.Getenv("KOTTOS_OWNER")

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status": "ok",
		})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]string{
			"greeting": greeting,
		}
		if overlay != "" {
			resp["overlay"] = overlay
		}
		if sessionID != "" {
			resp["session_id"] = sessionID
		}
		if volume != "" {
			resp["volume"] = volume
		}
		if slot != "" {
			resp["slot"] = slot
		}
		if owner != "" {
			resp["owner"] = owner
		}
		_ = json.NewEncoder(w).Encode(resp)
	})

	srv := &http.Server{
		Addr:              "127.0.0.1:" + port,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("hello-app listening on http://%s", srv.Addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}
