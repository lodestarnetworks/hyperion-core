package lcsap

// Universal geographical area description (3GPP TS 23.032): the encoding
// of location estimates in Diameter SLg and in LCS-AP coordinates.

import "math"

const (
	latScale = 1 << 23 // 23 bits for 0..90 degrees
	lonScale = 1 << 24 // 24 bits for 360 degrees
)

func encodeLatLon(lat, lon float64) (south bool, la uint32, lo int32) {
	if lat < 0 {
		south, lat = true, -lat
	}
	la = uint32(min(math.Floor(lat*latScale/90), latScale-1))
	l := math.Floor(lon * lonScale / 360)
	l = max(min(l, lonScale/2-1), -lonScale/2)
	return south, la, int32(l)
}

func decodeLatLon(south bool, la uint32, lo int32) (lat, lon float64) {
	lat = (float64(la) + 0.5) * 90 / latScale
	if south {
		lat = -lat
	}
	lon = (float64(lo) + 0.5) * 360 / lonScale
	return lat, lon
}

// UncertaintyCode returns the code for an uncertainty radius in metres
// (r = 10 * (1.1^k - 1), TS 23.032 6.2), rounding up.
func UncertaintyCode(metres float64) int {
	if metres <= 0 {
		return 0
	}
	k := math.Ceil(math.Log(metres/10+1) / math.Log(1.1))
	return int(min(max(k, 0), 127))
}

// UncertaintyMetres returns the radius for an uncertainty code.
func UncertaintyMetres(k int) float64 { return 10 * (math.Pow(1.1, float64(k)) - 1) }

// GAD encodes the estimate as a TS 23.032 shape: ellipsoid point (0) or
// ellipsoid point with uncertainty circle (1). This is the Location-Estimate
// AVP value on SLg.
func (e Estimate) GAD() []byte {
	south, la, lo := encodeLatLon(e.Latitude, e.Longitude)
	shape := byte(0x00)
	if e.Uncertainty >= 0 {
		shape = 0x10
	}
	b := []byte{shape, byte(la >> 16), byte(la >> 8), byte(la), byte(uint32(lo) >> 16), byte(uint32(lo) >> 8), byte(lo)}
	if south {
		b[1] |= 0x80
	}
	if e.Uncertainty >= 0 {
		b = append(b, byte(min(e.Uncertainty, 127)))
	}
	return b
}

// ParseGAD decodes an ellipsoid point with or without uncertainty circle.
func ParseGAD(b []byte) (Estimate, bool) {
	if len(b) < 7 {
		return Estimate{}, false
	}
	shape := b[0] >> 4
	if shape > 1 || (shape == 1 && len(b) < 8) {
		return Estimate{}, false
	}
	la := uint32(b[1]&0x7f)<<16 | uint32(b[2])<<8 | uint32(b[3])
	lo := int32(uint32(b[4])<<24|uint32(b[5])<<16|uint32(b[6])<<8) >> 8
	e := Estimate{Uncertainty: -1}
	e.Latitude, e.Longitude = decodeLatLon(b[1]&0x80 != 0, la, lo)
	if shape == 1 {
		e.Uncertainty = int(b[7] & 0x7f)
	}
	return e, true
}
