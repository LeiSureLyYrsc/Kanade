//go:build windows

package ipc

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Fixed wire parameters. There is no configuration file, no environment variable
// and no CLI switch that can widen any of these.
const (
	pipePrefix       = `\\.\pipe\Kanade-REM2-`
	PipeNameHexLen   = 32
	pipeBufferBytes  = 64 * 1024
	pipeMaxInstances = 1

	// dwOpenMode bits.
	pipeAccessDuplex      = 0x00000003
	FlagFirstPipeInstance = 0x00080000
	// FlagOverlapped makes the pipe handle overlapped-capable. This is a
	// liveness requirement, not an optimisation: Go's os.NewFile detects the
	// overlapped handle and moves it to the IOCP, so the blocking read loop
	// and the controller's writes on the same Conn can proceed concurrently.
	// On a synchronous handle a pending ReadFile serializes against any
	// WriteFile on that handle and deadlocks the protocol loop.
	FlagOverlapped = 0x40000000

	// dwPipeMode bits.
	pipeTypeByte            = 0x00000000
	pipeReadmodeByte        = 0x00000000
	pipeWaitMode            = 0x00000000
	FlagRejectRemoteClients = 0x00000008

	errPipeConnected      = 535
	errInvalidHandle      = 6
	errPipeNotConnected   = 233
	errIOPending          = 997
	errorInvalidParameter = 87
	errAccessDenied       = 5

	tokenQuery                 = 0x0008
	tokenUserClass             = 1
	seDaclProtected            = 0x1000
	securityDescriptorRevision = 1
	daclSecurityInformation    = 0x00000004
	ownerSecurityInformation   = 0x00000001
	seKernelObject             = 6
	processSynchronize         = 0x00100000
	infiniteWait               = 0xFFFFFFFF
)

var (
	// ErrPeerPIDMismatch means the process on the other end is not the one the
	// caller named. The connection is already closed when this is returned.
	ErrPeerPIDMismatch = errors.New("ipc: pipe peer process id does not match")
	// ErrPipeNameInvalid means the name was not 32 lowercase hex characters.
	ErrPipeNameInvalid = errors.New("ipc: pipe name must be 32 lowercase hex characters")
	// ErrPipeDACLInvalid means the live DACL was not the expected explicit
	// current-user-only DACL.
	ErrPipeDACLInvalid = errors.New("ipc: pipe DACL is not the explicit current-user DACL")
	// ErrAcceptTimeout means no client connected in time.
	ErrAcceptTimeout = errors.New("ipc: no client connected before the accept deadline")
	// ErrAcceptAborted means the accept was stopped because the parent process
	// disappeared. The caller must exit.
	ErrAcceptAborted = errors.New("ipc: accept aborted because the parent is gone")
)

var (
	modkernel32 = syscall.NewLazyDLL("kernel32.dll")
	modadvapi32 = syscall.NewLazyDLL("advapi32.dll")

	procCreateNamedPipeW            = modkernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe            = modkernel32.NewProc("ConnectNamedPipe")
	procGetNamedPipeClientProcessID = modkernel32.NewProc("GetNamedPipeClientProcessId")
	procGetNamedPipeServerProcessID = modkernel32.NewProc("GetNamedPipeServerProcessId")
	procGetNamedPipeInfo            = modkernel32.NewProc("GetNamedPipeInfo")
	procCreateFileW                 = modkernel32.NewProc("CreateFileW")
	procLocalFree                   = modkernel32.NewProc("LocalFree")
	procOpenProcess                 = modkernel32.NewProc("OpenProcess")
	procWaitForSingleObject         = modkernel32.NewProc("WaitForSingleObject")

	procOpenProcessToken           = modadvapi32.NewProc("OpenProcessToken")
	procGetTokenInformation        = modadvapi32.NewProc("GetTokenInformation")
	procGetSecurityInfo            = modadvapi32.NewProc("GetSecurityInfo")
	procGetAce                     = modadvapi32.NewProc("GetAce")
	procConvertSidToStringSidW     = modadvapi32.NewProc("ConvertSidToStringSidW")
	procConvertStringSDToSDW       = modadvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procCreateEventW               = modkernel32.NewProc("CreateEventW")
	procGetOverlappedResult        = modkernel32.NewProc("GetOverlappedResult")
)

// securityDescriptor is only used to read the Control flags of a live descriptor.
// Descriptors we *create* come from SDDL, so no field of this struct is ever
// written by hand.
type securityDescriptor struct {
	Revision byte
	Sbz1     byte
	Control  uint16
	Owner    uintptr
	Group    uintptr
	Sacl     uintptr
	Dacl     uintptr
}

type securityAttributes struct {
	Length             uint32
	SecurityDescriptor uintptr
	InheritHandle      uint32
}

// sidAndAttributes is TOKEN_USER: a single SID_AND_ATTRIBUTES.
type sidAndAttributes struct {
	Sid        uintptr
	Attributes uint32
}

// NewPipeName returns 16 random bytes as 32 lowercase hex characters. This is the
// only part of the pipe path a caller chooses, and it is never reused.
func NewPipeName() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// PipePath validates the hex name and returns the full Windows pipe path. The
// namespace is `\\.\pipe\<name>`: no NUL, no suffix, no subdirectory.
func PipePath(name string) (string, error) {
	if len(name) != PipeNameHexLen {
		return "", ErrPipeNameInvalid
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return "", ErrPipeNameInvalid
		}
	}
	return pipePrefix + name, nil
}

// selfToken returns a TOKEN_QUERY handle for this process's primary token.
//
// It deliberately opens a *real* process handle for our own pid instead of using
// the GetCurrentProcess pseudo-handle: the pseudo-handle is (HANDLE)-1, which is
// indistinguishable from INVALID_HANDLE_VALUE, so any validity check on it would
// misfire. A real handle keeps the failure paths honest.
func selfToken() (syscall.Handle, error) {
	const processQueryLimitedInformation = 0x1000
	process, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(os.Getpid()))
	if err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(process)

	var token syscall.Handle
	if err := callBool(procOpenProcessToken, uintptr(process), tokenQuery,
		uintptr(unsafe.Pointer(&token))); err != nil {
		return 0, err
	}
	if isInvalidHandle(uintptr(token)) {
		return 0, errors.New("ipc: OpenProcessToken returned no handle")
	}
	return token, nil
}

// currentUserSIDText returns the token SID as canonical `S-1-5-…` text.
func currentUserSIDText() (string, error) {
	token, err := selfToken()
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(token)

	var needed uint32
	_, _, _ = procGetTokenInformation.Call(uintptr(token), tokenUserClass, 0, 0,
		uintptr(unsafe.Pointer(&needed)))
	if needed == 0 {
		return "", errors.New("ipc: token user size unavailable")
	}
	sidBuf := make([]byte, needed)
	if err := callBool(procGetTokenInformation, uintptr(token), tokenUserClass,
		uintptr(unsafe.Pointer(&sidBuf[0])), uintptr(needed),
		uintptr(unsafe.Pointer(&needed))); err != nil {
		return "", err
	}
	user := (*sidAndAttributes)(unsafe.Pointer(&sidBuf[0]))
	if user.Sid == 0 {
		return "", errors.New("ipc: token carries no user SID")
	}
	text := sidToString(user.Sid)
	runtime.KeepAlive(sidBuf)
	if text == "" {
		return "", errors.New("ipc: user SID text unavailable")
	}
	return text, nil
}

// createPipeWithUserDACL creates the pipe with a *protected* DACL that grants
// FILE_ALL_ACCESS to the current user SID and nothing else.
//
// The descriptor is expressed as SDDL (`O:<sid>D:P(A;;FA;;;<sid>)`), which is
// parsed by the OS into a self-relative descriptor. That avoids hand-building
// SECURITY_DESCRIPTOR/ACL/ACE structures and the ownership rules that go with
// them: "O" pins the owner to the same current-user SID (without it Windows
// defaults the owner to BUILTIN\Administrators on machines where the user is an
// admin, making the object metadata depend on the token's default owner), "P"
// blocks inherited ACEs, and the single ACE names exactly one SID.
// Windows copies the descriptor into the pipe object, so it is freed here.
func createPipeWithUserDACL(path string, openMode, pipeMode uintptr) (syscall.Handle, string, error) {
	invalid := syscall.Handle(syscall.InvalidHandle)

	sidText, err := currentUserSIDText()
	if err != nil {
		return invalid, "", err
	}

	sddl := "O:" + sidText + "D:P(A;;FA;;;" + sidText + ")"
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return invalid, "", err
	}
	var sd uintptr
	// ConvertStringSecurityDescriptorToSecurityDescriptorW takes four arguments;
	// the last (descriptor size) is optional and may be NULL.
	if rc, _, _ := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddlPtr)), securityDescriptorRevision,
		uintptr(unsafe.Pointer(&sd)), 0); rc == 0 {
		return invalid, "", errors.New("ipc: cannot build the pipe DACL")
	}
	if sd == 0 {
		return invalid, "", ErrPipeDACLInvalid
	}
	defer func() { _, _, _ = procLocalFree.Call(sd) }()

	sa := securityAttributes{
		Length:             uint32(unsafe.Sizeof(securityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return invalid, "", err
	}
	handle, _, callErr := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		openMode,
		pipeMode,
		pipeMaxInstances,
		pipeBufferBytes,
		pipeBufferBytes,
		0,
		uintptr(unsafe.Pointer(&sa)),
	)
	// CreateNamedPipeW reports failure as INVALID_HANDLE_VALUE (all bits set),
	// never as a zero handle. Both are treated as failure so a hypothetical zero
	// return cannot be mistaken for a live pipe.
	if isInvalidHandle(handle) {
		if callErr != syscall.Errno(0) {
			return invalid, "", pipeError("CreateNamedPipeW", callErr)
		}
		return invalid, "", errors.New("ipc: CreateNamedPipeW failed")
	}
	return syscall.Handle(handle), sidText, nil
}

// isInvalidHandle recognises the two ways a HANDLE-returning call can fail: the
// documented INVALID_HANDLE_VALUE and a zero handle.
func isInvalidHandle(handle uintptr) bool {
	return handle == 0 || handle == uintptr(syscall.InvalidHandle)
}

// Server is the single-instance, single-client pipe one sidecar process creates.
type Server struct {
	mu       sync.Mutex
	handle   syscall.Handle
	name     string
	path     string
	sid      string
	openMode uintptr
	pipeMode uintptr
	handed   bool
	closed   bool
	// connecting is true while a blocking ConnectNamedPipe is in flight on
	// `handle`. CloseHandle must not race with it (the handle value could be
	// reused by another thread), so Close defers to process exit in that case.
	connecting bool
}

// Listen creates the one and only instance with an explicit protected current
// user DACL and PIPE_REJECT_REMOTE_CLIENTS. FILE_FLAG_FIRST_PIPE_INSTANCE makes a
// squatted path fail instead of silently attaching to another process's pipe.
func Listen(name string) (*Server, error) {
	path, err := PipePath(name)
	if err != nil {
		return nil, err
	}
	openMode := uintptr(pipeAccessDuplex | FlagFirstPipeInstance | FlagOverlapped)
	pipeMode := uintptr(pipeTypeByte | pipeReadmodeByte | pipeWaitMode | FlagRejectRemoteClients)
	handle, sid, err := createPipeWithUserDACL(path, openMode, pipeMode)
	if err != nil {
		return nil, err
	}
	return &Server{
		handle:   handle,
		name:     name,
		path:     path,
		sid:      sid,
		openMode: openMode,
		pipeMode: pipeMode,
	}, nil
}

// Path is the full `\\.\pipe\…` path, for diagnostics only.
func (s *Server) Path() string { return s.path }

// Name is the 32-hex pipe name.
func (s *Server) Name() string { return s.name }

// CurrentUserSID is the only SID the DACL grants.
func (s *Server) CurrentUserSID() string { return s.sid }

// OpenMode and PipeMode report the exact flags handed to CreateNamedPipeW, so a
// test can assert them instead of guessing.
func (s *Server) OpenMode() uintptr { return s.openMode }
func (s *Server) PipeMode() uintptr { return s.pipeMode }

// AcceptWithin waits for the single permitted client, proves it is the expected
// process and hands the handle to a Conn. A PID mismatch, a failed lookup or a
// timeout closes the pipe: there is no "unverifiable but allowed" fallback.
//
// abort, when non-nil, stops the wait as soon as it is closed. The parent-loss
// watcher closes it, so a parent that dies before connecting is detected without
// waiting out the timeout.
//
// Cancellation note: the connect blocks in GetOverlappedResult, and Windows
// does not guarantee that closing the handle from another thread releases a
// blocked call. The caller of an aborted accept must therefore exit the
// process promptly; process exit is what guarantees the blocked call and its
// handle are reclaimed. Service.Run does exactly that, and keeps the blocked
// accept in a goroutine so Run itself returns.
func (s *Server) AcceptWithin(expectedClientPID uint32, timeout time.Duration, abort <-chan struct{}) (*Conn, error) {
	if expectedClientPID == 0 {
		return nil, ErrPeerPIDMismatch
	}
	handle := s.liveHandle()
	if isInvalidHandle(uintptr(handle)) {
		return nil, ErrAcceptTimeout
	}

	type connectResult struct {
		err error
	}
	connected := make(chan connectResult, 1)
	s.beginConnect(handle)
	go func() {
		defer s.endConnect()
		connected <- connectResult{connectNamedPipeOverlapped(handle)}
	}()

	var timeoutCh <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		timeoutCh = timer.C
	}

	select {
	case res := <-connected:
		if res.err != nil {
			_ = s.Close()
			return nil, res.err
		}
	case <-abort:
		// The parent is gone. Do not close the handle under a blocked
		// ConnectNamedPipe: that is exactly the stale-handle race. Mark the
		// server unusable, return, and let process exit reclaim the handle and
		// the blocked call (see the note on AcceptWithin).
		s.abandon()
		return nil, ErrAcceptAborted
	case <-timeoutCh:
		s.abandon()
		return nil, ErrAcceptTimeout
	}

	pid, err := s.ClientPID()
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	if pid != expectedClientPID {
		_ = s.Close()
		return nil, ErrPeerPIDMismatch
	}
	if !s.takeHandle() {
		return nil, ErrAcceptTimeout
	}
	return newConn(handle, s.path), nil
}

// connectNamedPipeOverlapped blocks until the single client connects, using
// the OVERLAPPED form the overlapped handle requires. On ERROR_IO_PENDING the
// wait is GetOverlappedResult's own blocking wait (bWait=TRUE): that call
// owns the completion wait, so no separate event wait can be ignored, and the
// same OVERLAPPED stays alive from submission through completion. The
// original AcceptWithin select keeps the same ownership rules: an aborted or
// timed-out accept still abandons the handle and lets process exit reclaim
// the pending connect.
func connectNamedPipeOverlapped(handle syscall.Handle) error {
	event, _, callErr := procCreateEventW.Call(0, 1, 0, 0)
	if isInvalidHandle(event) {
		if callErr != syscall.Errno(0) {
			return pipeError("CreateEventW", callErr)
		}
		return errors.New("ipc: CreateEventW failed")
	}
	defer syscall.CloseHandle(syscall.Handle(event))

	var ovl syscall.Overlapped
	ovl.HEvent = syscall.Handle(event)
	r1, _, callErr := procConnectNamedPipe.Call(uintptr(handle), uintptr(unsafe.Pointer(&ovl)))
	if r1 != 0 {
		return nil
	}
	switch callErr {
	case syscall.Errno(errPipeConnected):
		// The client connected between create and connect: success.
		return nil
	case syscall.Errno(errIOPending):
		// The connect is in flight; block until it completes and collect
		// the real completion status in one call.
		var transferred uint32
		ok, _, resErr := procGetOverlappedResult.Call(uintptr(handle),
			uintptr(unsafe.Pointer(&ovl)), uintptr(unsafe.Pointer(&transferred)), 1)
		if ok == 0 {
			if resErr != syscall.Errno(0) {
				return pipeError("ConnectNamedPipe", resErr)
			}
			return errors.New("ipc: ConnectNamedPipe failed")
		}
		return nil
	case syscall.Errno(errInvalidHandle), syscall.Errno(errPipeNotConnected):
		return ErrAcceptAborted
	default:
		if callErr == syscall.Errno(0) {
			return errors.New("ipc: ConnectNamedPipe failed")
		}
		return pipeError("ConnectNamedPipe", callErr)
	}
}

// Accept is AcceptWithin with the standard 15 s window and no abort channel.
func (s *Server) Accept(expectedClientPID uint32) (*Conn, error) {
	return s.AcceptWithin(expectedClientPID, 15*time.Second, nil)
}

// ClientPID reports the connected client's process id.
func (s *Server) ClientPID() (uint32, error) {
	return namedPipePID(procGetNamedPipeClientProcessID, s.liveHandle())
}

// ServerPID reports this process's own side of the pipe.
func (s *Server) ServerPID() (uint32, error) {
	return namedPipePID(procGetNamedPipeServerProcessID, s.liveHandle())
}

// Info reports the live instance limit and buffer sizes.
func (s *Server) Info() (PipeInfo, error) {
	return pipeInfoFor(s.liveHandle())
}

// Security reads the DACL that is actually attached to the live handle.
func (s *Server) Security() (SecurityReport, error) {
	return securityReportFor(s.liveHandle())
}

// Close releases the pipe handle unless it was handed to a Conn. Idempotent, so a
// watchdog and the normal path can both call it.
//
// It refuses to close while a blocking ConnectNamedPipe is in flight: closing a
// handle another thread is blocked on can, on Windows, release a handle value
// that has already been recycled. In that state the handle is left to process
// exit instead (see abandon and the AcceptWithin note).
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handed {
		return nil
	}
	if s.closed {
		return nil
	}
	s.closed = true
	if s.connecting {
		// Do not race the blocked call. The process is about to exit; this only
		// leaks one handle for the remaining lifetime of the process.
		return nil
	}
	handle := s.handle
	s.handle = 0
	if isInvalidHandle(uintptr(handle)) {
		return nil
	}
	err := syscall.CloseHandle(handle)
	// ERROR_INVALID_HANDLE means it was already closed by another path; that is
	// the intended end state, not a failure.
	if err != nil && errors.Is(err, syscall.Errno(errInvalidHandle)) {
		return nil
	}
	return err
}

// abandon marks the server unusable without closing the handle, for the case
// where a blocked ConnectNamedPipe still owns it.
func (s *Server) abandon() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

func (s *Server) beginConnect(_ syscall.Handle) {
	s.mu.Lock()
	s.connecting = true
	s.mu.Unlock()
}

func (s *Server) endConnect() {
	s.mu.Lock()
	s.connecting = false
	s.mu.Unlock()
}

func (s *Server) liveHandle() syscall.Handle {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.handed {
		return 0
	}
	return s.handle
}

func (s *Server) takeHandle() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.handed = true
	return true
}

// Conn is one duplex pipe connection. Reads and writes are raw byte streams;
// framing is the caller's job (see ReadFrame/EncodeFrame).
type Conn struct {
	file *os.File
	path string
	once sync.Once
}

func newConn(handle syscall.Handle, path string) *Conn {
	return &Conn{file: os.NewFile(uintptr(handle), path), path: path}
}

func (c *Conn) Read(p []byte) (int, error)  { return c.file.Read(p) }
func (c *Conn) Write(p []byte) (int, error) { return c.file.Write(p) }
func (c *Conn) Path() string                { return c.path }

// Close closes the connection. Idempotent for callers that fan in teardown.
func (c *Conn) Close() error {
	if c == nil {
		return nil
	}
	var err error
	c.once.Do(func() {
		if c.file != nil {
			err = c.file.Close()
		}
	})
	if err != nil && errors.Is(err, os.ErrClosed) {
		return nil
	}
	return err
}

// ServerPID reports the process on the other end of a client connection.
func (c *Conn) ServerPID() (uint32, error) {
	if c == nil || c.file == nil {
		return 0, ErrPipeDACLInvalid
	}
	return namedPipePID(procGetNamedPipeServerProcessID, syscall.Handle(c.file.Fd()))
}

// ClientPID reports the client process id of the accepted pipe. It runs on the
// handle this Conn owns, borrowed through os.File.SyscallConn().Control: the
// File reference (incref + KeepAlive) guarantees the handle cannot be closed or
// recycled while the kernel query runs, so the PID can never come from a stale
// or reused handle. The query itself is the same namedPipePID used by Accept,
// so the invalid-handle and zero-PID refusals cannot drift between the two.
func (c *Conn) ClientPID() (uint32, error) {
	if c == nil || c.file == nil {
		return 0, ErrPeerPIDMismatch
	}
	rc, err := c.file.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid uint32
	var queryErr error
	if err := rc.Control(func(fd uintptr) {
		pid, queryErr = namedPipePID(procGetNamedPipeClientProcessID, syscall.Handle(fd))
	}); err != nil {
		return 0, err
	}
	if queryErr != nil {
		return 0, queryErr
	}
	return pid, nil
}

// ValidateServer refuses a connection whose server is not the expected process.
func (c *Conn) ValidateServer(expectedServerPID uint32) error {
	if expectedServerPID == 0 {
		return ErrPeerPIDMismatch
	}
	pid, err := c.ServerPID()
	if err != nil {
		return err
	}
	if pid != expectedServerPID {
		return ErrPeerPIDMismatch
	}
	return nil
}

// Dial connects to an existing pipe as the client. A missing or busy pipe is a
// hard failure: the sidecar owns the only instance.
func Dial(name string) (*Conn, error) {
	path, err := PipePath(name)
	if err != nil {
		return nil, err
	}
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	const (
		genericRead      = 0x80000000
		genericWrite     = 0x40000000
		openExisting     = 3
		fileAttribNormal = 0x80
	)
	handle, _, callErr := procCreateFileW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		genericRead|genericWrite,
		0,
		0,
		openExisting,
		fileAttribNormal,
		0,
	)
	if isInvalidHandle(handle) {
		if callErr != syscall.Errno(0) {
			return nil, pipeError("CreateFileW", callErr)
		}
		return nil, errors.New("ipc: CreateFileW failed")
	}
	return newConn(syscall.Handle(handle), path), nil
}

// PipeInfo is the subset of GetNamedPipeInfo the contract depends on.
type PipeInfo struct {
	MaxInstances   uint32
	OutBufferBytes uint32
	InBufferBytes  uint32
}

func pipeInfoFor(handle syscall.Handle) (PipeInfo, error) {
	if isInvalidHandle(uintptr(handle)) {
		return PipeInfo{}, ErrPipeDACLInvalid
	}
	var flags, outSize, inSize, maxInstances uint32
	if err := callBool(procGetNamedPipeInfo, uintptr(handle),
		uintptr(unsafe.Pointer(&flags)), uintptr(unsafe.Pointer(&outSize)),
		uintptr(unsafe.Pointer(&inSize)), uintptr(unsafe.Pointer(&maxInstances))); err != nil {
		return PipeInfo{}, err
	}
	return PipeInfo{
		MaxInstances:   maxInstances,
		OutBufferBytes: outSize,
		InBufferBytes:  inSize,
	}, nil
}

// SecurityReport is a read-only view of the live DACL, for tests and diagnostics.
type SecurityReport struct {
	Present   bool
	Protected bool
	NullDACL  bool
	OwnerSID  string
	Allowed   []AllowedACE
}

// AllowedACE is one ACCESS_ALLOWED ACE.
type AllowedACE struct {
	SID  string
	Mask uint32
}

// securityReportFor uses GetSecurityInfo + GetAce, so the ACE walk is the OS's
// rather than hand-rolled pointer arithmetic.
func securityReportFor(handle syscall.Handle) (SecurityReport, error) {
	if isInvalidHandle(uintptr(handle)) {
		return SecurityReport{}, ErrPipeDACLInvalid
	}
	var owner, group, dacl, sacl, sd uintptr
	rc, _, _ := procGetSecurityInfo.Call(
		uintptr(handle), seKernelObject,
		daclSecurityInformation|ownerSecurityInformation,
		uintptr(unsafe.Pointer(&owner)), uintptr(unsafe.Pointer(&group)),
		uintptr(unsafe.Pointer(&dacl)), uintptr(unsafe.Pointer(&sacl)),
		uintptr(unsafe.Pointer(&sd)),
	)
	if rc != 0 {
		return SecurityReport{}, syscall.Errno(rc)
	}
	if sd == 0 {
		return SecurityReport{}, errors.New("ipc: no security descriptor")
	}
	defer func() { _, _, _ = procLocalFree.Call(sd) }()

	desc := (*securityDescriptor)(unsafe.Pointer(sd))
	report := SecurityReport{
		Present:   dacl != 0,
		Protected: desc.Control&seDaclProtected != 0,
		NullDACL:  dacl == 0,
	}
	if owner != 0 {
		report.OwnerSID = sidToString(owner)
	}
	if dacl == 0 {
		return report, nil
	}

	// ACL layout: AclRevision(1) Sbz1(1) AclSize(2) AceCount(2) Sbz2(2).
	aceCount := *(*uint16)(unsafe.Add(unsafe.Pointer(dacl), 4))
	const accessAllowedAceType = 0x00
	for i := 0; i < int(aceCount); i++ {
		var ace uintptr
		r1, _, _ := procGetAce.Call(dacl, uintptr(i), uintptr(unsafe.Pointer(&ace)))
		if r1 == 0 || ace == 0 {
			return SecurityReport{}, ErrPipeDACLInvalid
		}
		// ACCESS_ALLOWED_ACE: AceType(1) AceFlags(1) AceSize(2) Mask(4) SidStart(4).
		if *(*byte)(unsafe.Pointer(ace)) != accessAllowedAceType {
			continue
		}
		mask := *(*uint32)(unsafe.Add(unsafe.Pointer(ace), 4))
		report.Allowed = append(report.Allowed, AllowedACE{
			SID:  sidToString(uintptr(unsafe.Add(unsafe.Pointer(ace), 8))),
			Mask: mask,
		})
	}
	return report, nil
}

func namedPipePID(proc *syscall.LazyProc, handle syscall.Handle) (uint32, error) {
	if isInvalidHandle(uintptr(handle)) {
		return 0, ErrPeerPIDMismatch
	}
	var pid uint32
	if err := callBool(proc, uintptr(handle), uintptr(unsafe.Pointer(&pid))); err != nil {
		return 0, err
	}
	if pid == 0 {
		return 0, errors.New("ipc: peer pid unavailable")
	}
	return pid, nil
}

func sidToString(sid uintptr) string {
	if sid == 0 {
		return ""
	}
	var out *uint16
	r1, _, _ := procConvertSidToStringSidW.Call(sid, uintptr(unsafe.Pointer(&out)))
	if r1 == 0 || out == nil {
		return ""
	}
	defer func() { _, _, _ = procLocalFree.Call(uintptr(unsafe.Pointer(out))) }()
	return syscall.UTF16ToString((*[1 << 16]uint16)(unsafe.Pointer(out))[:])
}

func callBool(proc *syscall.LazyProc, args ...uintptr) error {
	r1, _, callErr := proc.Call(args...)
	if r1 == 0 {
		return pipeError(proc.Name, callErr)
	}
	return nil
}

func pipeError(op string, err error) error {
	if errno, ok := err.(syscall.Errno); ok && errno != 0 {
		return &PipeError{Op: op, Errno: errno}
	}
	return &PipeError{Op: op}
}

// PipeError carries only the API name and the Win32 code, never payload bytes.
type PipeError struct {
	Op    string
	Errno syscall.Errno
}

func (e *PipeError) Error() string {
	if e.Errno != 0 {
		return "ipc: " + e.Op + " failed (win32 " + utoa(uint32(e.Errno)) + ")"
	}
	return "ipc: " + e.Op + " failed"
}

// Unwrap exposes the Win32 error for errors.Is/As callers.
func (e *PipeError) Unwrap() error {
	if e.Errno != 0 {
		return e.Errno
	}
	return nil
}

func utoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var buf [10]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

// WatchProcess reports when pid exits. It waits synchronously on the process
// handle, so suspend/resume cannot delay the signal and no polling is needed.
func WatchProcess(pid uint32) (<-chan struct{}, func(), error) {
	done := make(chan struct{})
	if pid == 0 {
		close(done)
		return done, func() {}, nil
	}
	handle, _, callErr := procOpenProcess.Call(processSynchronize, 0, uintptr(pid))
	if isInvalidHandle(handle) {
		if callErr == syscall.Errno(errorInvalidParameter) || callErr == syscall.Errno(errAccessDenied) {
			// Already gone (or not observable): treat as "parent is gone" rather
			// than waiting forever for a process that will never exit.
			close(done)
			return done, func() {}, nil
		}
		if callErr != syscall.Errno(0) {
			return nil, nil, pipeError("OpenProcess", callErr)
		}
		return nil, nil, errors.New("ipc: OpenProcess failed")
	}
	go func() {
		defer syscall.CloseHandle(syscall.Handle(handle))
		_, _, _ = procWaitForSingleObject.Call(handle, infiniteWait)
		close(done)
	}()
	return done, func() {}, nil
}

// CurrentPID is this process's id.
func CurrentPID() uint32 { return uint32(syscall.Getpid()) }

// HandedOver reports whether the server handle was transferred to a Conn; used by
// tests to assert the lifecycle rather than by product code.
func (s *Server) HandedOver() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handed
}
