package smsc

import (
	"encoding/hex"
	"strings"
	"time"
)

type delivery struct {
	recipient        Address
	mt, reportPrefix string
	expires          time.Time
}

func swapped(digits string) []byte {
	if len(digits)%2 == 1 {
		digits += "f"
	}
	buf, _ := hex.DecodeString(digits)
	for i, b := range buf {
		buf[i] = b<<4 | b>>4
	}
	return buf
}

func Timestamp(t time.Time) []byte { return swapped(t.UTC().Format("060102150405") + "00") }
func wireAddress(a Address) []byte {
	return append([]byte{byte(len(a.Digits)), 0x80 | byte(a.TON<<4|a.NPI)}, swapped(a.Digits)...)
}

func relativeVP(n int) time.Duration {
	switch {
	case n < 144:
		return time.Duration(n+1) * 5 * time.Minute
	case n < 168:
		return 12*time.Hour + time.Duration(n-143)*30*time.Minute
	case n < 197:
		return time.Duration(n-166) * 24 * time.Hour
	default:
		return time.Duration(n-192) * 7 * 24 * time.Hour
	}
}

func absoluteVP(b []byte) (time.Time, error) {
	var v [7]int
	for i, raw := range b {
		if i == 6 {
			raw &^= 8
		}
		a, c := int(raw&15), int(raw>>4)
		if a > 9 || c > 9 {
			return time.Time{}, InvalidTPDU
		}
		v[i] = 10*a + c
	}
	if v[6] > 96 {
		return time.Time{}, InvalidTPDU
	}
	offset := v[6] * 900
	if b[6]&8 != 0 {
		offset = -offset
	}
	t := time.Date(2000+v[0], time.Month(v[1]), v[2], v[3], v[4], v[5], 0, time.FixedZone("", offset))
	if int(t.Month()) != v[1] || t.Day() != v[2] || t.Hour() != v[3] || t.Minute() != v[4] || t.Second() != v[5] {
		return time.Time{}, InvalidTPDU
	}
	return t.UTC(), nil
}

func decodeSubmission(raw string, sender Address, now time.Time, ttl time.Duration) (delivery, error) {
	var d delivery
	if len(raw) == 0 || len(raw) > 510 || raw != strings.ToLower(raw) {
		return d, Invalid
	}
	b, err := hex.DecodeString(raw)
	if err != nil {
		return d, Invalid
	}
	if len(b) < 8 {
		return d, InvalidTPDU
	}
	flags, n := b[0], int(b[2])
	if flags&3 != 1 {
		return d, Unsupported
	}
	end := 4 + (n+1)/2
	if n == 0 || n > 15 || len(b) < end+3 || b[3]&128 == 0 {
		return d, InvalidTPDU
	}
	ton := int(b[3] >> 4 & 7)
	if ton == 5 {
		return d, Unsupported
	}
	digits := make([]byte, 0, n)
	for i := 0; i < n; i++ {
		v := b[4+i/2] >> uint((i%2)*4) & 15
		if v > 9 {
			return d, InvalidTPDU
		}
		digits = append(digits, '0'+v)
	}
	if n%2 == 1 && b[end-1]>>4 != 15 {
		return d, InvalidTPDU
	}
	d.recipient = Address{string(digits), ton, int(b[3] & 15)}
	pos := end + 2
	d.expires = now.Add(ttl)
	switch (flags >> 3) & 3 {
	case 1:
		return d, Unsupported
	case 2:
		if pos+1 >= len(b) {
			return d, InvalidTPDU
		}
		d.expires = now.Add(relativeVP(int(b[pos])))
		pos++
	case 3:
		if pos+7 >= len(b) {
			return d, InvalidTPDU
		}
		d.expires, err = absoluteVP(b[pos : pos+7])
		if err != nil {
			return d, err
		}
		pos += 7
	}
	dcs := b[end+1]
	alpha := dcs >> 2 & 3
	if dcs >= 0xf0 && dcs < 0xf8 {
		alpha &= 1
	} else if dcs >= 0x20 || alpha == 3 {
		return d, Unsupported
	}
	udl := int(b[pos])
	ud := b[pos+1:]
	expected := udl
	if alpha == 0 {
		expected = (udl*7 + 7) / 8
	}
	if expected != len(ud) || expected > 140 {
		return d, InvalidTPDU
	}
	header := 0
	if flags&64 != 0 {
		if len(ud) == 0 {
			return d, InvalidTPDU
		}
		header = int(ud[0]) + 1
		if header > len(ud) || (alpha == 0 && (header*8+6)/7 > udl) {
			return d, InvalidTPDU
		}
		for i := 1; i < header; {
			if i+2 > header || i+2+int(ud[i+1]) > header {
				return d, InvalidTPDU
			}
			i += 2 + int(ud[i+1])
		}
	}
	if alpha == 2 && (len(ud)-header)%2 != 0 {
		return d, InvalidTPDU
	}
	mt := append([]byte{4 | flags&64}, wireAddress(sender)...)
	mt = append(mt, b[end:end+2]...)
	mt = append(mt, Timestamp(now)...)
	mt = append(mt, b[pos:]...)
	d.mt = hex.EncodeToString(mt)
	if flags&32 != 0 {
		prefix := append([]byte{6, b[1]}, b[2:end]...)
		d.reportPrefix = hex.EncodeToString(append(prefix, Timestamp(now)...))
	}
	return d, nil
}
