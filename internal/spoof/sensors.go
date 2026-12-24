package spoof

import (
	"math"
	mrand "math/rand/v2"
	"time"

	"github.com/fritzevan9555-svg/spoofer/internal/model"
)

// SensorSimulator produces live sensor readings with realistic jitter around
// the baseline values from the active (or generated) profile.
type SensorSimulator struct {
	base  *model.Sensors
	rng   *mrand.Rand
	start time.Time
}

// NewSensorSimulator creates a simulator from a sensor baseline.
func NewSensorSimulator(base *model.Sensors) *SensorSimulator {
	return &SensorSimulator{
		base:  base,
		rng:   mrand.New(mrand.NewPCG(uint64(time.Now().UnixNano()), uint64(time.Now().UnixNano()>>32))),
		start: time.Now(),
	}
}

// Live returns the sensor set with jitter applied, simulating real polling.
func (s *SensorSimulator) Live() *model.Sensors {
	if s == nil || s.base == nil {
		return &model.Sensors{}
	}
	jitter := func(base, amp float64) float64 {
		if base == 0 {
			return 0
		}
		v := base + (s.rng.Float64()*2-1)*amp*base*0.03
		if v < 0 {
			v = 0
		}
		return math.Round(v*100) / 100
	}
	out := &model.Sensors{}
	for _, r := range s.base.Temperatures {
		r.Value = jitter(r.Value, 1)
		out.Temperatures = append(out.Temperatures, r)
	}
	for _, r := range s.base.Voltages {
		r.Value = jitter(r.Value, 0.5)
		out.Voltages = append(out.Voltages, r)
	}
	for _, r := range s.base.PowerDraws {
		r.Value = jitter(r.Value, 1)
		out.PowerDraws = append(out.PowerDraws, r)
	}
	for _, r := range s.base.ClockSpeeds {
		r.Value = jitter(r.Value, 1)
		out.ClockSpeeds = append(out.ClockSpeeds, r)
	}
	for _, r := range s.base.FanSpeeds {
		r.Value = jitter(r.Value, 1)
		out.FanSpeeds = append(out.FanSpeeds, r)
	}
	return out
}
