package cloud

import (
	"context"
	"testing"
)

type mockCustomBackend struct{}

func (m *mockCustomBackend) Descriptor() BackendDescriptor {
	return BackendDescriptor{ID: "mock-s3", DisplayName: "Mock S3", AuthKind: "token", Order: 99}
}
func (m *mockCustomBackend) List(context.Context, BackendAuth, string, string) ([]CloudFileEntry, error) {
	return nil, nil
}
func (m *mockCustomBackend) Download(context.Context, BackendAuth, CloudFileEntry) ([]byte, error) {
	return nil, nil
}
func (m *mockCustomBackend) Upload(context.Context, BackendAuth, string, []byte, string, string) (string, error) {
	return "ok", nil
}
func (m *mockCustomBackend) Share(context.Context, BackendAuth, CloudFileEntry) (string, error) {
	return "https://example.invalid/ok", nil
}

func TestStorageBackendRegistry(t *testing.T) {
	list := ListBackends()
	if len(list) < 2 {
		t.Fatalf("expected built-in google & dropbox backends, got %d", len(list))
	}
	if _, ok := GetBackend("google"); !ok {
		t.Fatalf("expected google backend registered")
	}
	if _, ok := GetBackend("dropbox"); !ok {
		t.Fatalf("expected dropbox backend registered")
	}

	RegisterBackend(&mockCustomBackend{})
	defer func() {
		backendsMu.Lock()
		delete(backends, "mock-s3")
		backendsMu.Unlock()
	}()
	if b, ok := GetBackend("mock-s3"); !ok || b.Descriptor().DisplayName != "Mock S3" {
		t.Fatalf("expected dynamically registered backend to be retrievable")
	}
}
