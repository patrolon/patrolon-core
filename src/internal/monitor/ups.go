package monitor

import (
	"maps"
	"math"
	"strconv"
	"strings"
	"unicode"

	"github.com/patrolon/patrolon-protocol/domain"
)

// What a UPS reports is chosen here by name; everything else, the serial number
// among it, is never stored. All of it is untrusted.

const (
	maxUPSNumber = 1e7
	maxUPSText   = 100
)

// upsMetrics are the variables that change over time.
var upsMetrics = map[string]string{
	"battery.charge":   domain.MetricBatteryPercent,
	"battery.runtime":  domain.MetricRuntimeSeconds,
	"battery.voltage":  domain.MetricBatteryVoltage,
	"ups.load":         domain.MetricLoadPercent,
	"ups.realpower":    domain.MetricRealPowerWatts,
	"ups.power":        domain.MetricApparentPowerVA,
	"input.voltage":    domain.MetricInputVoltage,
	"input.frequency":  domain.MetricInputFrequencyHz,
	"output.voltage":   domain.MetricOutputVoltage,
	"output.frequency": domain.MetricOutputFrequencyHz,
}

// upsNumbers are settings and ratings. A negative value, such as the timer -1
// of an idle unit, means there is none.
var upsNumbers = map[string]string{
	"battery.charge.low":       domain.UPSBatteryLowPercent,
	"input.voltage.nominal":    domain.UPSInputVoltageNominal,
	"output.voltage.nominal":   domain.UPSOutputVoltageNominal,
	"output.frequency.nominal": domain.UPSOutputFrequencyNominalHz,
	"ups.power.nominal":        domain.UPSApparentPowerNominalVA,
	"ups.realpower.nominal":    domain.UPSRealPowerNominalWatts,
	"ups.delay.shutdown":       domain.UPSShutdownDelaySeconds,
	"ups.delay.start":          domain.UPSStartDelaySeconds,
	"ups.timer.shutdown":       domain.UPSShutdownTimerSeconds,
	"ups.timer.start":          domain.UPSStartTimerSeconds,
}

// upsTexts lists for every attribute the variables that may name it, the
// preferred one first.
var upsTexts = map[string][]string{
	domain.UPSModel:        {"device.model", "ups.model"},
	domain.UPSManufacturer: {"device.mfr", "ups.mfr"},
	domain.UPSFirmware:     {"ups.firmware"},
	domain.UPSBatteryType:  {"battery.type"},
	domain.UPSBeeperStatus: {"ups.beeper.status"},
	domain.UPSStatusFlags:  {"ups.status"},
}

func upsNumber(s string) (float64, bool) {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return v, err == nil && !math.IsNaN(v) && v >= 0 && v <= maxUPSNumber
}

// upsText drops what cannot be shown and clips the rest.
func upsText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
	return strings.TrimSpace(clip(strings.TrimSpace(s), maxUPSText))
}

func upsValues(vars map[string]string) map[string]float64 {
	out := map[string]float64{}
	for name, metric := range upsMetrics {
		if v, ok := upsNumber(vars[name]); ok {
			out[metric] = v
		}
	}
	return out
}

// upsAttributes describes a unit from what it reports.
func upsAttributes(vars map[string]string) map[string]string {
	out := map[string]string{}
	for name, attribute := range upsNumbers {
		if v, ok := upsNumber(vars[name]); ok {
			out[attribute] = strconv.FormatFloat(v, 'f', -1, 64)
		}
	}
	for attribute, names := range upsTexts {
		for _, name := range names {
			if text := upsText(vars[name]); text != "" {
				out[attribute] = text
				break
			}
		}
	}
	return out
}

// lastKnown keeps the description of a unit that cannot be read, without the
// countdowns, which are stale.
func lastKnown(previous map[string]string) map[string]string {
	out := maps.Clone(previous)
	if out == nil {
		out = map[string]string{}
	}
	delete(out, domain.UPSShutdownTimerSeconds)
	delete(out, domain.UPSStartTimerSeconds)
	return out
}
