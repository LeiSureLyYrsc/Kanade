//go:build !windows

// Package ipc on non-Windows platforms refuses to operate. The product sidecar is
// Windows x64 only; this stub exists so the tree still type-checks and so a
// non-Windows test run cannot silently "pass" an unimplemented pipe path.
package ipc

import (
	"errors"
	"time"
)

const (
	PipeNameHexLen          = 32
	FlagRejectRemoteClients = 0x00000008
	FlagFirstPipeInstance   = 0x00080000
)

var (
	ErrPeerPIDMismatch = errors.New("ipc: named pipes require Windows")
	ErrPipeNameInvalid = errors.New("ipc: named pipes require Windows")
	ErrPipeDACLInvalid = errors.New("ipc: named pipes require Windows")
	ErrAcceptTimeout   = errors.New("ipc: named pipes require Windows")
	ErrAcceptAborted   = errors.New("ipc: named pipes require Windows")
)

type PipeInfo struct {
	MaxInstances   uint32
	OutBufferBytes uint32
	InBufferBytes  uint32
}

type AllowedACE struct {
	SID  string
	Mask uint32
}

type SecurityReport struct {
	Present   bool
	Protected bool
	NullDACL  bool
	OwnerSID  string
	Allowed   []AllowedACE
}

type PipeError struct {
	Op    string
	Errno uint32
}

func (e *PipeError) Error() string { return "ipc: " + e.Op + " requires Windows" }

type Server struct {
	name string
	path string
}

func NewPipeName() (string, error)        { return "", ErrPipeNameInvalid }
func PipePath(name string) (string, error) { return "", ErrPipeNameInvalid }
func Listen(name string) (*Server, error) { return nil, ErrPipeNameInvalid }

func (s *Server) Path() string           { return "" }
func (s *Server) Name() string           { return "" }
func (s *Server) CurrentUserSID() string { return "" }
func (s *Server) OpenMode() uintptr      { return 0 }
func (s *Server) PipeMode() uintptr      { return 0 }
func (s *Server) HandedOver() bool       { return false }

func (s *Server) ClientPID() (uint32, error) { return 0, ErrPipeNameInvalid }
func (s *Server) ServerPID() (uint32, error) { return 0, ErrPipeNameInvalid }
func (s *Server) Info() (PipeInfo, error)    { return PipeInfo{}, ErrPipeNameInvalid }
func (s *Server) Security() (SecurityReport, error) {
	return SecurityReport{}, ErrPipeNameInvalid
}
func (s *Server) Accept(uint32) (*Conn, error) { return nil, ErrPipeNameInvalid }
func (s *Server) AcceptWithin(uint32, time.Duration, <-chan struct{}) (*Conn, error) {
	return nil, ErrPipeNameInvalid
}
func (s *Server) Close() error { return nil }

type Conn struct{}

func (c *Conn) Read(p []byte) (int, error)           { return 0, ErrPipeNameInvalid }
func (c *Conn) Write(p []byte) (int, error)          { return 0, ErrPipeNameInvalid }
func (c *Conn) Path() string                         { return "" }
func (c *Conn) Close() error                         { return nil }
func (c *Conn) ServerPID() (uint32, error)           { return 0, ErrPipeNameInvalid }
func (c *Conn) ValidateServer(pid uint32) error      { return ErrPipeNameInvalid }

func Dial(name string) (*Conn, error) { return nil, ErrPipeNameInvalid }

func WatchProcess(pid uint32) (<-chan struct{}, func(), error) {
	return nil, nil, ErrPipeNameInvalid
}

func CurrentPID() uint32 { return 0 }
