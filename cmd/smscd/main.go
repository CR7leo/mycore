package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"smsc.local/centre/internal/server"
	"syscall"
)

func main() {
	path := flag.String("config", "smsc.json", "site configuration")
	importRoutes := flag.Bool("provision-routes", false, "atomically import configured subscriber routes, then exit")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := server.Run(ctx, *path, *importRoutes); err != nil {
		log.Fatal(err)
	}
}
