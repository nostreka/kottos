// Command echo is the application that the tests run. It answers with what it
// saw of the request, its overlay and the volumes in its reach.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	volume := os.Getenv("KOTTOS_VOLUME")
	message, _ := os.ReadFile(filepath.Join(os.Getenv("KOTTOS_OVERLAY"), "message.txt"))
	_ = os.WriteFile(filepath.Join(volume, "message.txt"), message, 0o644)
	_ = os.WriteFile(filepath.Join(os.Getenv("KOTTOS_ARTIFACTS"), "message.txt"), message, 0o644)
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		overlay, _ := os.ReadFile(filepath.Join(os.Getenv("KOTTOS_OVERLAY"), "message.txt"))
		stored, _ := os.ReadFile(filepath.Join(volume, "message.txt"))
		volumes, _ := filepath.Glob(filepath.Join(filepath.Dir(volume), "*"))
		_ = json.NewEncoder(w).Encode(map[string]string{
			"host": r.Host, "origin": r.Header.Get("Origin"), "overlay": string(overlay),
			"stored": string(stored), "volumes": strings.Join(volumes, " "),
		})
	})
	_ = os.WriteFile(filepath.Join(os.Getenv("KOTTOS_ARTIFACTS"), "from-app.txt"), []byte("made on the host\n"), 0o644)
	log.Fatal(http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), nil))
}
