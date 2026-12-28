// A web server and a client of it, for encrypted.sh. Go's encryption is in the program itself, and it speaks HTTP/2.
package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
)

func main() {
	if len(os.Args) < 3 {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			fmt.Fprintf(w, "answer to %s of %d bytes", r.URL.Path, len(b))
		}))
		s.EnableHTTP2 = true
		s.StartTLS()
		fmt.Println(s.URL)
		select {}
	}
	url, secret := os.Args[1], os.Args[2]
	t := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}
	c := &http.Client{Transport: t}
	// Many at once on one connection, so that goroutines wait and go on in other threads.
	var all sync.WaitGroup
	for i := range 20 {
		all.Go(func() {
			r, _ := http.NewRequest("POST", fmt.Sprintf("%s/path-%02d", url, i), strings.NewReader(fmt.Sprintf("body-%02d", i)))
			if i == 7 {
				r.Header.Set("x-token", secret)
			}
			a, err := c.Do(r)
			if err != nil {
				panic(err)
			}
			b, _ := io.ReadAll(a.Body)
			if want := fmt.Sprintf("answer to /path-%02d of 7 bytes", i); a.ProtoMajor != 2 || string(b) != want {
				panic(string(b))
			}
		})
	}
	all.Wait()
	t.CloseIdleConnections()
}
