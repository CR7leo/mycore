package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"

	"smsc.local/centre/internal/smsc"
)

var plmnPattern = regexp.MustCompile("^[0-9]{5,6}$")

type Subscriber struct {
	Address  smsc.Address
	Gateways []string
}

type Home struct {
	SCAddress   smsc.Address
	Gateways    map[string]string // gateway ID to access domain
	Subscribers []Subscriber
}

type Config struct {
	MetricsListen                               string
	DBConnections                               int
	Listen, Certificate, PrivateKey, ClientCA   string
	LeaseSeconds, RetrySeconds, ValiditySeconds int
	Homes                                       map[string]*Home
}

func (c *Config) validate() error {
	if c.DBConnections == 0 {
		c.DBConnections = 32
	}
	if c.DBConnections < 4 || c.DBConnections > 1024 {
		return errors.New("invalid DBConnections")
	}
	if c.Listen == "" || c.Certificate == "" || c.PrivateKey == "" || c.ClientCA == "" || len(c.Homes) == 0 {
		return errors.New("incomplete listener or homes")
	}
	if c.LeaseSeconds <= 0 || c.LeaseSeconds > 3600 || c.RetrySeconds <= 0 || c.RetrySeconds > 86400 || c.ValiditySeconds <= 0 || c.ValiditySeconds > 63*7*86400 {
		return errors.New("invalid timer")
	}
	for home, h := range c.Homes {
		if !plmnPattern.MatchString(home) || h == nil || h.SCAddress.Digits == "" || len(h.Gateways) == 0 {
			return errors.New("invalid home configuration")
		}
		for g, d := range h.Gateways {
			if !smsc.ValidID(g) || (d != "ims" && d != "nas") {
				return errors.New("invalid gateway configuration")
			}
		}
		seen := make(map[smsc.Address]bool)
		for _, s := range h.Subscribers {
			if s.Address.Digits == "" || s.Address == h.SCAddress || len(s.Gateways) == 0 || seen[s.Address] {
				return errors.New("invalid or duplicate subscriber")
			}
			for i, g := range s.Gateways {
				if h.Gateways[g] == "" || slices.Contains(s.Gateways[:i], g) {
					return errors.New("unknown or duplicate subscriber gateway")
				}
			}
			seen[s.Address] = true
		}
	}
	return nil
}

func Decode(data []byte) (Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return c, fmt.Errorf("unexpected trailing Config data")
	}
	return c, c.validate()
}
