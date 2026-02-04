//go:build linux && amd64 && musl

package bpftime

/*
#cgo CFLAGS: -I${SRCDIR}
#cgo CXXFLAGS: -I${SRCDIR} -std=c++17
#cgo LDFLAGS: -L${SRCDIR}/deps/linux-amd64-musl/lib -lbpftime -lstdc++ -lm -ldl -lpthread -lrt -lelf -lz
*/
import "C"
