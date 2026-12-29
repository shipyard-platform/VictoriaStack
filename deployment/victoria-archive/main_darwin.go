package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"
)

func main() {
	port := flag.Int("port", 18439, "loopback HTTP port")
	archive := flag.String("archive", "", "local archive replica or read-only mount")
	auth := flag.String("auth-config", "", "required reader Basic Auth file")
	flag.Parse()
	if *archive == "" || *auth == "" {
		log.Fatal("both -archive and -auth-config are required")
	}
	users, err := loadAuthUsers(*auth)
	if err != nil {
		log.Fatal(err)
	}
	root, err := os.OpenRoot(*archive)
	if err != nil {
		log.Fatal(err)
	}
	defer root.Close()
	server := http.Server{
		Addr:              net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)),
		Handler:           newReadGateway(root, users),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	log.Fatal(server.ListenAndServe())
}
