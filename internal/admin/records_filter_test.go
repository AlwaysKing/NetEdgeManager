package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"netedgemanager/internal/forward"
)

func TestHandleRecordsTimeQueryValidation(t *testing.T) {
	manager := forward.NewManager(nil)
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("manager.Close() error = %v", err)
		}
	})
	server := &Server{manager: manager}

	for _, test := range []struct {
		name   string
		target string
		want   int
	}{
		{name: "invalid start", target: "/api/records?start=bad", want: http.StatusBadRequest},
		{name: "invalid end", target: "/api/records?end=bad", want: http.StatusBadRequest},
		{
			name:   "start after end",
			target: "/api/records?start=2026-01-02T00:00:00Z&end=2026-01-01T00:00:00Z",
			want:   http.StatusBadRequest,
		},
		{
			name:   "valid range",
			target: "/api/records?start=2026-01-01T00:00:00Z&end=2026-01-02T00:00:00Z",
			want:   http.StatusOK,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.target, nil)
			recorder := httptest.NewRecorder()
			server.handleRecords(recorder, request)
			if recorder.Code != test.want {
				t.Fatalf("status = %d, want %d, body = %q", recorder.Code, test.want, recorder.Body.String())
			}
		})
	}
}
