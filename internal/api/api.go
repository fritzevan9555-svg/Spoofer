// Package api serves the spoofed hardware report and live sensors over HTTP.
package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/fritzevan9555-svg/msfirmware/internal/detect"
	"github.com/fritzevan9555-svg/msfirmware/internal/model"
	"github.com/fritzevan9555-svg/msfirmware/internal/spoof"
)

// Server exposes spoofed hardware data on localhost.
type Server struct {
	Engine *spoof.Engine
	Sim    *spoof.SensorSimulator
	Real   *model.Report
}

// New creates a server, detecting real hardware and loading any active spoof.
func New() (*Server, error) {
	real, err := detect.Report()
	if err != nil {
		return nil, err
	}
	engine, err := spoof.NewEngine()
	if err != nil {
		return nil, err
	}
	report := engine.CurrentReport(real)
	return &Server{
		Engine: engine,
		Sim:    spoof.NewSensorSimulator(&report.Sensors),
		Real:   real,
	}, nil
}

// Handler returns the HTTP handler with all routes registered.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/report", s.handleReport)
	mux.HandleFunc("/api/real", s.handleReal)
	mux.HandleFunc("/api/sensors", s.handleSensors)
	mux.HandleFunc("/api/status", s.handleStatus)
	return mux
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, indexHTML)
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	st, _ := s.Engine.LoadState()
	out := s.Real
	if st != nil && st.Report != nil {
		out = st.Report
	}
	writeJSON(w, out)
}

func (s *Server) handleReal(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.Real)
}

func (s *Server) handleSensors(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.Sim.Live())
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.Engine.LoadState()
	if err != nil {
		writeJSON(w, map[string]interface{}{"applied": false, "error": err.Error()})
		return
	}
	if st == nil {
		writeJSON(w, map[string]interface{}{"applied": false})
		return
	}
	writeJSON(w, map[string]interface{}{
		"applied":    true,
		"profile":    st.ProfileName,
		"appliedAt":  st.AppliedAt,
		"backups":    len(st.Backups),
		"envVars":    len(st.EnvVars),
		"serverTime": time.Now().UTC(),
	})
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
