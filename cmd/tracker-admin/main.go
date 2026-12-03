package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"tracker.local/backend/internal/tracker"
)

func main() {
	id := flag.String("device", "", "12-character firmware device ID to provision")
	flag.Parse()
	if *id == "" {
		flag.Usage()
		os.Exit(2)
	}
	uri := os.Getenv("MONGO_URI")
	if uri == "" {
		uri = "mongodb://127.0.0.1:27128"
	}
	database := os.Getenv("MONGO_DATABASE")
	if database == "" {
		database = "tracker"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s, err := tracker.Open(ctx, uri, database)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot connect to MongoDB or create required indexes")
		os.Exit(1)
	}
	defer s.Client.Disconnect(context.Background())
	p, err := s.Provision(ctx, *id)
	if err != nil {
		fmt.Fprintln(os.Stderr, "provisioning failed: check device ID, duplicate ID and database availability")
		os.Exit(1)
	}
	if err = json.NewEncoder(os.Stdout).Encode(p); err != nil {
		fmt.Fprintln(os.Stderr, "cannot write provisioning credentials")
		os.Exit(1)
	}
}
