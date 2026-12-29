package privilege

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

type Handler func(context.Context, string, json.RawMessage) (json.RawMessage, error)

func SystemdListener() (net.Listener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return nil, errors.New("privileged helper requires one systemd-activated socket")
	}
	file := os.NewFile(3, "infrapilot-privileged.socket")
	if file == nil {
		return nil, errors.New("systemd socket descriptor is unavailable")
	}
	defer file.Close()
	listener, err := net.FileListener(file)
	if err != nil {
		return nil, fmt.Errorf("read systemd socket descriptor: %w", err)
	}
	if listener.Addr().Network() != "unix" {
		_ = listener.Close()
		return nil, errors.New("systemd activation socket must use Unix domain sockets")
	}
	address, ok := listener.Addr().(*net.UnixAddr)
	if !ok || address.Name != defaultSocketPath {
		_ = listener.Close()
		return nil, fmt.Errorf("systemd activation socket must use %s", defaultSocketPath)
	}
	for _, name := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		if err := os.Unsetenv(name); err != nil {
			_ = listener.Close()
			return nil, fmt.Errorf("clear systemd socket activation environment: %w", err)
		}
	}
	return listener, nil
}

func Serve(ctx context.Context, listener net.Listener, handler Handler) error {
	if listener == nil || handler == nil {
		return errors.New("privileged helper requires a listener and request handler")
	}
	defer listener.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-done:
		}
	}()

	semaphore := make(chan struct{}, 16)
	var workers sync.WaitGroup
	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				workers.Wait()
				return nil
			}
			return fmt.Errorf("accept privileged connection: %w", err)
		}
		select {
		case semaphore <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-semaphore }()
				handleConnection(ctx, connection, handler)
			}()
		case <-ctx.Done():
			_ = connection.Close()
			workers.Wait()
			return nil
		}
	}
}

func handleConnection(parent context.Context, connection net.Conn, handler Handler) {
	defer connection.Close()
	if err := connection.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		slog.Warn("set privileged request read deadline", "error", err)
		return
	}

	raw, err := bufio.NewReader(io.LimitReader(connection, maxMessageSize+1)).ReadBytes('\n')
	if err != nil {
		if len(raw) > maxMessageSize {
			writeError(connection, "privileged request exceeds 256 KiB limit")
			return
		}
		writeError(connection, "could not read privileged request")
		return
	}
	if len(raw) > maxMessageSize+1 {
		writeError(connection, "privileged request exceeds 256 KiB limit")
		return
	}
	raw = raw[:len(raw)-1]
	var input request
	if err := decodeMessage(raw, &input); err != nil {
		writeError(connection, "invalid privileged request")
		return
	}
	if !Allows(input.Operation) {
		writeError(connection, "operation is not available through the privileged helper")
		return
	}
	if len(input.Payload) > maxMessageSize {
		writeError(connection, "privileged payload exceeds 256 KiB limit")
		return
	}

	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	if err := connection.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
		slog.Warn("set privileged response deadline", "error", err)
		return
	}
	result, err := handler(ctx, input.Operation, input.Payload)
	if err != nil {
		writeError(connection, err.Error())
		return
	}
	if len(result) == 0 || !json.Valid(result) {
		writeError(connection, "privileged handler returned an invalid result")
		return
	}
	if len(result) > maxMessageSize {
		writeError(connection, "privileged result exceeds 256 KiB limit")
		return
	}
	if err := writeResponse(connection, response{Result: result}); err != nil {
		slog.Warn("write privileged result", "error", err)
	}
}

func writeError(connection net.Conn, message string) {
	if err := writeResponse(connection, response{Error: message}); err != nil {
		slog.Warn("write privileged error response", "error", err)
	}
}

func writeResponse(connection net.Conn, result response) error {
	encoded, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if len(encoded) > maxMessageSize {
		encoded, err = json.Marshal(response{Error: "privileged response exceeds 256 KiB limit"})
		if err != nil {
			return err
		}
	}
	encoded = append(encoded, '\n')
	for len(encoded) > 0 {
		written, err := connection.Write(encoded)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		encoded = encoded[written:]
	}
	return nil
}
