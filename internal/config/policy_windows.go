//go:build windows

package config

import (
	"errors"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// readPolicy reads the certssh values under PolicyKey; it returns nothing
// when the key does not exist.
func readPolicy() (map[string]any, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, strings.TrimPrefix(PolicyKey, `HKLM\`), registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer k.Close()
	values := map[string]any{}
	for _, name := range PolicyValues {
		_, typ, err := k.GetValue(name, nil)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		switch typ {
		case registry.SZ, registry.EXPAND_SZ:
			values[name], _, err = k.GetStringValue(name)
		case registry.DWORD, registry.QWORD:
			values[name], _, err = k.GetIntegerValue(name)
		default:
			values[name] = typ // reported as the wrong type by policyConfig
		}
		if err != nil {
			return nil, err
		}
	}
	return values, nil
}
