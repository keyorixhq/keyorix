// Command nbddisk is a virtual disk with a volatile write cache, for pull tests.
// Writes stay in memory until the kernel sends FLUSH (or FUA). SIGUSR1 "pulls"
// the disk: unflushed sectors are lost except a random share (-keep), which
// reach the medium in no particular order, and the connection drops.
// -lie acknowledges FLUSH at once and saves the cache only every -lieevery.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"math/rand" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- picks which sectors survive, must repeat for a seed; nothing secret
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

const sec = 512

type disk struct {
	mu                         sync.Mutex
	f                          *os.File
	cache                      map[int64][]byte
	flushes, writes, lied, fua int
	dead, lie                  bool
	delay                      time.Duration
}

func die(a ...any) { fmt.Fprintln(os.Stderr, a...); os.Exit(1) }

func (d *disk) put(s int64, b []byte) {
	if _, err := d.f.WriteAt(b, s*sec); err != nil {
		die("medium", err)
	}
}

func (d *disk) saveAll() {
	for s, b := range d.cache {
		d.put(s, b)
	}
	clear(d.cache)
}

func ioctl(fd, req, arg uintptr) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, arg); e != 0 {
		return e
	}
	return nil
}

func main() {
	dev := flag.String("dev", "/dev/nbd3", "")
	img := flag.String("img", "", "")
	size := flag.Int64("mb", 512, "")
	lie := flag.Bool("lie", false, "")
	lieEvery := flag.Duration("lieevery", 500*time.Millisecond, "")
	delay := flag.Duration("flushdelay", 0, "")
	keep := flag.Float64("keep", 0, "")
	tear := flag.Float64("tear", 0, "chance that a kept sector is half new, half old")
	seed := flag.Int64("seed", 1, "")
	clearIt := flag.Bool("clear", false, "disconnect -dev and exit")
	flag.Parse()
	if *clearIt {
		nd, err := os.OpenFile(*dev, os.O_RDWR, 0)
		if err != nil {
			die(err)
		}
		fmt.Println("disconnect", ioctl(nd.Fd(), 0xab08, 0), "clear", ioctl(nd.Fd(), 0xab04, 0))
		return
	}
	f, err := os.OpenFile(*img, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		die(err)
	}
	if err := f.Truncate(*size << 20); err != nil {
		die(err)
	}
	d := &disk{f: f, cache: map[int64][]byte{}, lie: *lie, delay: *delay}
	sp, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		die(err)
	}
	nd, err := os.OpenFile(*dev, os.O_RDWR, 0)
	if err != nil {
		die(err)
	}
	n := nd.Fd()
	_ = ioctl(n, 0xab04, 0)
	for _, c := range [][2]uintptr{{0xab01, sec}, {0xab07, uintptr(*size << 20 / sec)}, {0xab00, uintptr(sp[0])}, {0xab0a, 1 | 4 | 8}} { // #nosec G115 -- the sector count of the operator's own -mb flag
		if err := ioctl(n, c[0], c[1]); err != nil {
			die("ioctl", fmt.Sprintf("%#x", c[0]), err)
		}
	}
	done := make(chan struct{})
	go func() {
		_ = ioctl(n, 0xab03, 0)
		_ = ioctl(n, 0xab04, 0)
		close(done)
	}()
	srv := os.NewFile(uintptr(sp[1]), "srv")

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGUSR1, syscall.SIGTERM)
	go func() {
		s := <-sig
		d.mu.Lock()
		d.dead = true
		un, kept, torn := len(d.cache), 0, 0
		if s == syscall.SIGTERM {
			d.saveAll()
			kept = un
		} else {
			r := rand.New(rand.NewSource(*seed)) // #nosec G404 -- picks which sectors survive, must repeat for a seed; nothing secret
			for k, b := range d.cache {
				if r.Float64() < *keep {
					if r.Float64() < *tear {
						old := make([]byte, sec)
						if _, err := d.f.ReadAt(old, k*sec); err != nil && err != io.EOF {
							die("read", err)
						}
						cut := 1 + r.Intn(sec-1)
						b = append(append([]byte(nil), b[:cut]...), old[cut:]...)
						torn++
					}
					d.put(k, b)
					kept++
				}
			}
		}
		fmt.Printf("DISK_OFF flushes=%d fua=%d writes=%d lied=%d unsaved_sectors=%d kept=%d torn=%d\n", d.flushes, d.fua, d.writes, d.lied, un, kept, torn)
		d.mu.Unlock()
		if s == syscall.SIGUSR1 {
			<-sig // pulled: answer every request with an I/O error until told to go
		}
		_ = ioctl(n, 0xab08, 0)
		_ = syscall.Shutdown(sp[1], syscall.SHUT_RDWR)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			fmt.Println("nbd still busy")
		}
		os.Exit(0)
	}()
	if *lie {
		go func() {
			for range time.Tick(*lieEvery) {
				d.mu.Lock()
				if !d.dead {
					d.saveAll()
				}
				d.mu.Unlock()
			}
		}()
	}
	fmt.Println("READY")
	h := make([]byte, 28)
	for {
		if _, err := io.ReadFull(srv, h); err != nil {
			select {}
		}
		if binary.BigEndian.Uint32(h) != 0x25609513 {
			die("bad magic")
		}
		fua := binary.BigEndian.Uint16(h[4:])&1 != 0
		typ := binary.BigEndian.Uint16(h[6:])
		off, ln := int64(binary.BigEndian.Uint64(h[16:])), int(binary.BigEndian.Uint32(h[24:])) // #nosec G115 -- a request from the kernel, inside the size set above
		out := make([]byte, 16)
		binary.BigEndian.PutUint32(out, 0x67446698)
		copy(out[8:], h[8:16])
		buf := []byte(nil)
		if typ < 2 {
			buf = make([]byte, ln)
		}
		if typ == 1 {
			if _, err := io.ReadFull(srv, buf); err != nil {
				select {}
			}
		}
		if !d.lie && (typ == 3 || typ == 1 && fua) {
			time.Sleep(d.delay) // a pull may land here: nothing was acknowledged yet
		}
		d.mu.Lock()
		if typ == 2 {
			d.mu.Unlock()
			select {}
		}
		if d.dead {
			binary.BigEndian.PutUint32(out[4:], 5) // EIO
			_, err := srv.Write(out)
			d.mu.Unlock()
			if err != nil {
				select {}
			}
			continue
		}
		switch typ {
		case 0:
			if _, err := f.ReadAt(buf, off); err != nil && err != io.EOF {
				die("read", err)
			}
			for i := 0; i < ln; i += sec {
				if b, ok := d.cache[(off+int64(i))/sec]; ok {
					copy(buf[i:], b)
				}
			}
			out = append(out, buf...)
		case 1:
			d.writes++
			if fua {
				d.fua++
			}
			for i := 0; i < ln; i += sec {
				s := (off + int64(i)) / sec
				if fua && !d.lie {
					d.put(s, buf[i:i+sec])
					delete(d.cache, s)
				} else {
					d.cache[s] = buf[i : i+sec : i+sec]
				}
			}
			if fua && d.lie {
				d.lied++
			}
		case 3:
			d.flushes++
			if d.lie {
				d.lied++
			} else {
				d.saveAll()
			}
		}
		// The reply leaves under the lock, so a pull cannot fall between
		// "saved" and "acknowledged" in a way the counters do not show.
		_, err := srv.Write(out)
		d.mu.Unlock()
		if err != nil {
			select {}
		}
	}
}
