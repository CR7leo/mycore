package smsc

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

var digitsPattern = regexp.MustCompile("^[0-9]{1,15}$")

type Address struct {
	Digits string `json:"digits"`
	TON    int    `json:"ton"`
	NPI    int    `json:"npi"`
}

func exactFields(data []byte, required, optional string) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		return Invalid
	}
	allow := strings.Fields(required + " " + optional)
	for k, v := range obj {
		if !slices.Contains(allow, k) || string(v) == "null" {
			return Invalid
		}
	}
	for _, k := range strings.Fields(required) {
		if _, ok := obj[k]; !ok {
			return Invalid
		}
	}
	return nil
}

func (a *Address) UnmarshalJSON(data []byte) error {
	type plain Address
	if exactFields(data, "digits ton npi", "") != nil || json.Unmarshal(data, (*plain)(a)) != nil || !digitsPattern.MatchString(a.Digits) || a.TON < 0 || a.TON > 7 || a.NPI < 0 || a.NPI > 15 {
		return Invalid
	}
	return nil
}
