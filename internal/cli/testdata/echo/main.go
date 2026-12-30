// Command echo is the application that the tests of remote hosts run. It
// answers with what it saw of the request and its overlay.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
)

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		overlay, _ := os.ReadFile(filepath.Join(os.Getenv("KOTTOS_OVERLAY"), "message.txt"))
		_ = json.NewEncoder(w).Encode(map[string]string{
			"host": r.Host, "origin": r.Header.Get("Origin"), "overlay": string(overlay),
		})
	})
	_ = os.WriteFile(filepath.Join(os.Getenv("KOTTOS_ARTIFACTS"), "from-app.txt"), []byte("made on the host\n"), 0o644)
	log.Fatal(http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), nil))
}
