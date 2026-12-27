package cli

import (
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/fritzevan9555-svg/msfirmware/internal/api"
)

func cmdServe(fs *flag.FlagSet, stdout, stderr io.Writer) int {
	addr := fs.String("addr", "127.0.0.1:8765", "address to listen on")
	fs.Parse(restArgs())
	srv, err := api.New()
	if err != nil {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return 1
	}
	httpSrv := &http.Server{
		Addr:         *addr,
		Handler:      srv.Handler(),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(stderr, "listen %s: %v\n", *addr, err)
		return 1
	}
	fmt.Fprintf(stdout, "msfirmware dashboard: http://%s/\n", ln.Addr())
	fmt.Fprintln(stdout, "Endpoints: /api/report  /api/real  /api/sensors  /api/status")
	if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return 1
	}
	return 0
}
