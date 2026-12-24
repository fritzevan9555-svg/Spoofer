// Package api serves the spoofed hardware report and live sensors over HTTP.
package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/fritzevan9555-svg/spoofer/internal/detect"
	"github.com/fritzevan9555-svg/spoofer/internal/model"
	"github.com/fritzevan9555-svg/spoofer/internal/spoof"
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

const indexHTML = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Spoofer Dashboard</title>
<style>
  body { font-family: -apple-system, "Segoe UI", Roboto, monospace; background: #0d1117; color: #c9d1d9; margin: 0; padding: 24px; }
  h1 { color: #58a6ff; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(340px, 1fr)); gap: 16px; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }
  .card h2 { margin-top: 0; color: #58a6ff; font-size: 15px; text-transform: uppercase; letter-spacing: 1px; }
  .row { display: flex; justify-content: space-between; padding: 3px 0; font-size: 13px; border-bottom: 1px solid #21262d; }
  .row:last-child { border-bottom: none; }
  .k { color: #8b949e; }
  .v { color: #c9d1d9; text-align: right; max-width: 60%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .badge { display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 12px; }
  .spoofed { background: #1f6feb33; color: #58a6ff; border: 1px solid #1f6feb; }
  .real { background: #23863633; color: #3fb950; border: 1px solid #238636; }
  #status { margin-bottom: 16px; }
</style>
</head>
<body>
<h1>Spoofer Dashboard</h1>
<div id="status"></div>
<div class="grid" id="grid"></div>
<script>
async function load() {
  const status = await (await fetch('/api/status')).json();
  const report = await (await fetch('/api/report')).json();
  const sensors = await (await fetch('/api/sensors')).json();
  document.getElementById('status').innerHTML = status.applied
    ? '<span class="badge spoofed">SPOOFED: ' + status.profile + '</span> applied ' + (status.appliedAt || '').slice(0, 19).replace('T', ' ')
    : '<span class="badge real">REAL HARDWARE</span>';
  const g = document.getElementById('grid');
  g.innerHTML = '';
  const card = (title, rows) => {
    const div = document.createElement('div');
    div.className = 'card';
    div.innerHTML = '<h2>' + title + '</h2>' + rows.map(r =>
      '<div class="row"><span class="k">' + r[0] + '</span><span class="v" title="' + esc(r[1]) + '">' + esc(r[1]) + '</span></div>'
    ).join('');
    g.appendChild(div);
  };
  const esc = s => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/\n/g,' ');
  card('CPU', [
    ['Model', report.cpu?.model], ['Vendor', report.cpu?.vendor],
    ['Cores/Threads', (report.cpu?.coresPerSocket || '?') + 'C/' + (report.cpu?.logicalProcessors || '?') + 'T'],
    ['Clock', (report.cpu?.baseClockMHz || '?') + ' / ' + (report.cpu?.boostClockMHz || '?') + ' MHz'],
    ['Temp', (report.cpu?.tempC ?? '?').toFixed?.(1) + ' °C'],
  ]);
  card('GPU', [
    ['Model', report.gpu?.name], ['Memory', (report.gpu?.memoryMB || '?') + ' MB ' + (report.gpu?.memoryType || '')],
    ['Driver', report.gpu?.driverVersion], ['Temp', (report.gpu?.tempC ?? '?').toFixed?.(1) + ' °C'],
  ]);
  card('RAM', [
    ['Total', (report.ram?.totalGB || '?') + ' GB ' + (report.ram?.type || '')],
    ['Speed', (report.ram?.speedMHz || '?') + ' MHz'],
    ['Modules', (report.ram?.modules || []).length],
  ]);
  card('NPU', [
    ['Model', report.npu?.present ? report.npu?.name : 'None'],
    ['TOPS', report.npu?.tops],
  ]);
  card('Storage', (report.storage?.drives || []).map(d => [d.model, d.capacityGB + ' GB ' + d.mediaType]));
  card('Motherboard', [
    ['Board', (report.motherboard?.manufacturer || '') + ' ' + (report.motherboard?.model || '')],
    ['Serial', report.motherboard?.serial],
  ]);
  card('BIOS / UEFI', [
    ['Vendor', report.bios?.vendor], ['Version', report.bios?.version],
    ['Type', report.bios?.firmimeType], ['Secure Boot', report.bios?.secureBoot],
  ]);
  card('TPM', [
    ['Present', report.tpm?.present], ['Spec', report.tpm?.specVersion],
    ['Manufacturer', report.tpm?.manufacturer],
  ]);
  card('Power', [
    ['PSU', (report.power?.psuVendor || '') + ' ' + (report.power?.psuModel || '')],
    ['Wattage', (report.power?.psuWattage || '?') + ' W ' + (report.power?.psuEfficiency || '')],
  ]);
  card('Network', (report.network?.adapters || []).map(a => [a.name, a.adapterType + ' ' + (a.mac || '')]));
  card('Displays', (report.displays || []).map(d => [d.name, d.resolution + ' @ ' + d.refreshHz + 'Hz']));
  card('Audio', (report.audio || []).map(a => [a.name, a.deviceType]));
  card('Webcams', (report.webcams || []).map(c => [c.name, c.resolution]));
  card('USB', (report.usb || []).map(u => [u.name, (u.vendorId || '') + ':' + (u.productId || '')]));
  card('Sensors', (sensors.temperatures || []).map(t => [t.name, t.value.toFixed(1) + ' ' + t.unit])
    .concat((sensors.powerDraws || []).map(p => [p.name, p.value.toFixed(1) + ' ' + p.unit])));
  card('Health', (report.health?.components || []).map(c => [c.component, c.status + ' ' + c.healthPercent + '%']));
}
load();
setInterval(load, 3000);
</script>
</body>
</html>`
