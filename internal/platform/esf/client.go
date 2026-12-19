//go:build darwin

package esf

/*
#cgo CFLAGS: -fblocks
#cgo LDFLAGS: -framework EndpointSecurity
#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>

// Receives every message on the ESF queue. Defined by the //export below.
extern void goEventHandler(es_client_t *client, es_message_t *message);

// es_new_client takes an Objective-C block; cgo cannot build one directly.
static es_new_client_result_t warmor_new_client(es_client_t **client) {
    return es_new_client(client, ^(es_client_t *c, const es_message_t *m) {
        goEventHandler(c, (es_message_t *)m);
    });
}

// Answers an AUTH message with ALLOW. AUTH_OPEN takes a flags response, and
// the auth-result call fails for it, so it is masked with its own flags.
static es_respond_result_t warmor_respond_allow(es_client_t *client, const es_message_t *message) {
    if (message->event_type == ES_EVENT_TYPE_AUTH_OPEN) {
        return es_respond_flags_result(client, message, (uint32_t)message->event.open.fflag, false);
    }
    return es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false);
}

// The file a message is about: open, write or unlink target, the socket file
// of a UNIX connect, or an existing file being created.
static const es_file_t *warmor_message_file(const es_message_t *message) {
    switch (message->event_type) {
    case ES_EVENT_TYPE_AUTH_OPEN:
        return message->event.open.file;
    case ES_EVENT_TYPE_NOTIFY_WRITE:
        return message->event.write.target;
    case ES_EVENT_TYPE_NOTIFY_UNLINK:
        return message->event.unlink.target;
    case ES_EVENT_TYPE_NOTIFY_UIPC_CONNECT:
        return message->event.uipc_connect.file;
    case ES_EVENT_TYPE_AUTH_CREATE:
        if (message->event.create.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE) {
            return message->event.create.destination.existing_file;
        }
        return NULL;
    default:
        return NULL;
    }
}

// For a file not created yet: its directory and new name.
static const es_file_t *warmor_create_dir(const es_message_t *message, es_string_token_t *name) {
    if (message->event_type != ES_EVENT_TYPE_AUTH_CREATE ||
        message->event.create.destination_type != ES_DESTINATION_TYPE_NEW_PATH) {
        return NULL;
    }
    *name = message->event.create.destination.new_path.filename;
    return message->event.create.destination.new_path.dir;
}

static const es_process_t *warmor_exec_target(const es_message_t *message) {
    return message->event.exec.target;
}

static uint32_t warmor_exec_argc(const es_message_t *message) {
    return es_exec_arg_count(&message->event.exec);
}

static es_string_token_t warmor_exec_arg(const es_message_t *message, uint32_t index) {
    return es_exec_arg(&message->event.exec, index);
}
*/
import "C"
import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/yasindce1998/warmor/pkg/api"
)

// maxExecArgs caps the argv copied into one exec event; more is reported as
// a truncated process.args field.
const maxExecArgs = 64

// ESF delivers messages serially on one queue. The handler must answer AUTH
// messages before it returns, or the kernel times the client out.
var (
	globalClientMu sync.RWMutex
	globalClient   *Client
)

func registerClient(c *Client) {
	globalClientMu.Lock()
	globalClient = c
	globalClientMu.Unlock()
}

func unregisterClient() {
	globalClientMu.Lock()
	globalClient = nil
	globalClientMu.Unlock()
}

// Client represents an Endpoint Security Framework client
type Client struct {
	client    *C.es_client_t
	eventChan chan<- *api.Event
	stopChan  chan struct{}
	mu        sync.Mutex
	running   bool
}

// NewClient creates a new ESF client
func NewClient() (*Client, error) {
	return &Client{
		stopChan: make(chan struct{}),
	}, nil
}

// Start creates the ESF client. Subscriptions are added separately.
func (c *Client) Start(ctx context.Context, eventChan chan<- *api.Event) error {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return fmt.Errorf("client already running")
	}
	c.eventChan = eventChan
	c.stopChan = make(chan struct{})
	c.mu.Unlock()

	var client *C.es_client_t
	if result := C.warmor_new_client(&client); result != C.ES_NEW_CLIENT_RESULT_SUCCESS {
		return fmt.Errorf("failed to create ESF client: %d", result)
	}

	c.mu.Lock()
	c.client = client
	c.running = true
	c.mu.Unlock()
	registerClient(c)

	log.Println("ESF: client created successfully")
	return nil
}

// Stop removes the subscriptions and deletes the ESF client
func (c *Client) Stop() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.running {
		return nil
	}

	unregisterClient()
	close(c.stopChan)

	if c.client != nil {
		C.es_unsubscribe_all(c.client)
		C.es_delete_client(c.client)
		c.client = nil
	}

	c.running = false
	log.Println("ESF: client stopped")
	return nil
}

// SubscribeToProcessEvents subscribes to process execution. Only AUTH_EXEC is
// subscribed, so each exec reaches the event channel once.
func (c *Client) SubscribeToProcessEvents() error {
	return c.subscribe("process", []C.es_event_type_t{
		C.ES_EVENT_TYPE_AUTH_EXEC,
	})
}

// SubscribeToFileEvents subscribes to file open, create, write and unlink
func (c *Client) SubscribeToFileEvents() error {
	return c.subscribe("file", []C.es_event_type_t{
		C.ES_EVENT_TYPE_AUTH_OPEN,
		C.ES_EVENT_TYPE_AUTH_CREATE,
		C.ES_EVENT_TYPE_NOTIFY_WRITE,
		C.ES_EVENT_TYPE_NOTIFY_UNLINK,
	})
}

// SubscribeToNetworkEvents subscribes to UNIX-socket connects. ESF has no
// TCP or UDP events.
func (c *Client) SubscribeToNetworkEvents() error {
	return c.subscribe("network", []C.es_event_type_t{
		C.ES_EVENT_TYPE_NOTIFY_UIPC_CONNECT,
	})
}

func (c *Client) subscribe(kind string, events []C.es_event_type_t) error {
	if c.client == nil {
		return fmt.Errorf("client not initialized")
	}

	result := C.es_subscribe(c.client, &events[0], C.uint32_t(len(events)))
	if result != C.ES_RETURN_SUCCESS {
		return fmt.Errorf("failed to subscribe to %s events: %d", kind, result)
	}

	log.Printf("✓ Subscribed to %s events", kind)
	return nil
}

//export goEventHandler
func goEventHandler(client *C.es_client_t, message *C.es_message_t) {
	if isAuthEvent(message.event_type) {
		if err := respondAllow(client, message); err != nil {
			log.Printf("ESF: %v", err)
		}
	}

	globalClientMu.RLock()
	c := globalClient
	globalClientMu.RUnlock()
	if c != nil {
		c.handleEvent(message)
	}
}

// handleEvent converts a message and hands it to the event channel. It never
// blocks the ESF queue.
func (c *Client) handleEvent(message *C.es_message_t) {
	event := parseMessage(message)
	if event == nil {
		return
	}

	select {
	case c.eventChan <- event:
	case <-c.stopChan:
	default:
		log.Println("Warning: Event channel full, dropping event")
	}
}

func respondAllow(client *C.es_client_t, message *C.es_message_t) error {
	if ret := C.warmor_respond_allow(client, message); ret != C.ES_RESPOND_RESULT_SUCCESS {
		return fmt.Errorf("failed to respond to auth event %d: result %d", message.event_type, ret)
	}
	return nil
}

func isAuthEvent(eventType C.es_event_type_t) bool {
	return eventType == C.ES_EVENT_TYPE_AUTH_EXEC ||
		eventType == C.ES_EVENT_TYPE_AUTH_OPEN ||
		eventType == C.ES_EVENT_TYPE_AUTH_CREATE
}

func parseMessage(message *C.es_message_t) *api.Event {
	ts := time.Unix(int64(message.time.tv_sec), int64(message.time.tv_nsec))
	switch message.event_type {
	case C.ES_EVENT_TYPE_AUTH_EXEC:
		return parseExec(message, ts)
	case C.ES_EVENT_TYPE_AUTH_OPEN, C.ES_EVENT_TYPE_AUTH_CREATE,
		C.ES_EVENT_TYPE_NOTIFY_WRITE, C.ES_EVENT_TYPE_NOTIFY_UNLINK:
		return parseFile(message, ts)
	case C.ES_EVENT_TYPE_NOTIFY_UIPC_CONNECT:
		return parseUnixConnect(message, ts)
	}
	return nil
}

// parseExec reads the new image from exec.target. message.process is the
// caller before the image is replaced, so it does not describe the new one.
func parseExec(message *C.es_message_t, ts time.Time) *api.Event {
	target := C.warmor_exec_target(message)
	pid, uid, gid := tokenIdentity(target.audit_token)
	path, truncated := filePath(target.executable)

	var truncatedFields []string
	if truncated {
		truncatedFields = append(truncatedFields, "filename")
	}
	argc := uint32(C.warmor_exec_argc(message))
	if argc > maxExecArgs {
		argc = maxExecArgs
		truncatedFields = append(truncatedFields, "process.args")
	}
	args := make([]string, 0, argc)
	for i := uint32(0); i < argc; i++ {
		args = append(args, esfString(C.warmor_exec_arg(message, C.uint32_t(i))))
	}

	comm := commFromPath(path)
	return &api.Event{
		Type:            api.EventTypeProcess,
		PID:             pid,
		UID:             uid,
		GID:             gid,
		Comm:            comm,
		Filename:        path,
		Timestamp:       ts,
		PPID:            uint32(target.ppid),
		TruncatedFields: truncatedFields,
		Process: &api.ProcessEvent{
			BaseEvent: api.BaseEvent{
				Type:      api.EventTypeProcess,
				PID:       pid,
				UID:       uid,
				GID:       gid,
				Comm:      comm,
				Timestamp: ts,
			},
			Filename: path,
			Args:     args,
		},
	}
}

func parseFile(message *C.es_message_t, ts time.Time) *api.Event {
	var op string
	switch message.event_type {
	case C.ES_EVENT_TYPE_AUTH_OPEN:
		op = "open"
	case C.ES_EVENT_TYPE_AUTH_CREATE:
		op = "create"
	case C.ES_EVENT_TYPE_NOTIFY_WRITE:
		op = "write"
	case C.ES_EVENT_TYPE_NOTIFY_UNLINK:
		op = "delete"
	}

	path, truncated := messagePath(message)
	pid, uid, gid := tokenIdentity(message.process.audit_token)
	comm := processComm(message.process)
	event := &api.Event{
		Type:      api.EventTypeFile,
		PID:       pid,
		UID:       uid,
		GID:       gid,
		Comm:      comm,
		Filename:  path,
		Timestamp: ts,
		PPID:      uint32(message.process.ppid),
		File: &api.FileEvent{
			BaseEvent: api.BaseEvent{
				Type:      api.EventTypeFile,
				PID:       pid,
				UID:       uid,
				GID:       gid,
				Comm:      comm,
				Timestamp: ts,
			},
			Operation: op,
			Path:      path,
		},
	}
	if truncated {
		event.TruncatedFields = []string{"filename"}
	}
	return event
}

// parseUnixConnect reports a UNIX-socket connect. Hook matches the Linux
// connect_unix hook so the same escape and streaming rules apply.
func parseUnixConnect(message *C.es_message_t, ts time.Time) *api.Event {
	path, truncated := messagePath(message)
	pid, uid, gid := tokenIdentity(message.process.audit_token)
	comm := processComm(message.process)
	event := &api.Event{
		Type:      api.EventTypeNetwork,
		PID:       pid,
		UID:       uid,
		GID:       gid,
		Comm:      comm,
		Filename:  path,
		Timestamp: ts,
		PPID:      uint32(message.process.ppid),
		Hook:      "connect_unix",
		Network: &api.NetworkEvent{
			BaseEvent: api.BaseEvent{
				Type:      api.EventTypeNetwork,
				PID:       pid,
				UID:       uid,
				GID:       gid,
				Comm:      comm,
				Timestamp: ts,
			},
			Operation: "connect",
			Protocol:  "unix",
		},
	}
	if truncated {
		event.TruncatedFields = []string{"filename"}
	}
	return event
}

// messagePath returns the path a message is about, with the truncation flag
// ESF sets when the path did not fit.
func messagePath(message *C.es_message_t) (string, bool) {
	if f := C.warmor_message_file(message); f != nil {
		return filePath(f)
	}
	var name C.es_string_token_t
	if dir := C.warmor_create_dir(message, &name); dir != nil {
		dirPath, truncated := filePath(dir)
		return createPath(dirPath, esfString(name)), truncated
	}
	return "", false
}

func tokenIdentity(token C.audit_token_t) (pid, uid, gid uint32) {
	return uint32(C.audit_token_to_pid(token)),
		uint32(C.audit_token_to_euid(token)),
		uint32(C.audit_token_to_egid(token))
}

func processComm(process *C.es_process_t) string {
	path, _ := filePath(process.executable)
	return commFromPath(path)
}

func filePath(f *C.es_file_t) (string, bool) {
	if f == nil {
		return "", false
	}
	return esfString(f.path), bool(f.path_truncated)
}

func esfString(tok C.es_string_token_t) string {
	if tok.data == nil {
		return ""
	}
	return C.GoStringN(tok.data, C.int(tok.length))
}
